"""The map as one picture: an SVG file, or an HTML page with the same picture.

Every graph here is made up: invented names, and addresses in 192.0.2.0/24 (documentation use).
Nothing reads this machine, its network or its Bluetooth.
"""

import os
import stat
import xml.etree.ElementTree as ET

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import map_svg, netmap
from athena.tools.recon import map_data

runner = CliRunner()
SVG_NS_URL = "http://www.w3.org/2000/svg"
SVG_NS = "{" + SVG_NS_URL + "}"
ALLOWED_TAGS = {
    "svg", "title", "desc", "style", "rect", "path", "g", "text",
    "html", "head", "meta", "body", "main", "section", "h2", "details", "summary", "ul", "li",
}  # fmt: skip
ALLOWED_ATTRIBUTES = {
    "class", "x", "y", "width", "height", "viewBox", "rx", "d", "role", "aria-labelledby",
    "xmlns", "lang", "charset", "http-equiv", "content", "name", "open", "id",
}  # fmt: skip
NO_URL_TEXT = ("http", "url(", "<script")


def without_allowed(document: str) -> str:
    """The text with the two places "http" may appear: the SVG namespace, and the name of the
    Content-Security-Policy meta tag's attribute, which has to be spelt that way."""
    return document.replace(SVG_NS_URL, "").replace("http-equiv", "").lower()


HOSTILE = [
    "<script>alert(1)</script>",
    "\"quoted\" & <b>bold</b> 'single'",
    "]]> and ]]&gt;",
    "\x07\x1b[31mRed\x00\x0b",
    "\u202eEvil\u2066 RTL\u200f",
    "http://198.51.100.9/x url(javascript:x)",
    "A" * 5000,
]


def node(identifier, kind, label, under=(), facts=(), marks=(), **extra):
    return {
        "id": identifier,
        "type": kind,
        "label": label,
        "under": list(under),
        "facts": list(facts),
        "marks": list(marks),
        "details": [],
        **extra,
    }


def mark(severity, text):
    return {
        "sign": "!!" if severity == "high" else "!",
        "text": text,
        "severity": severity,
        "title": text,
        "rule": "recon.network.telnet",
    }


def made_up_graph(devices=12, bluetooth=0, orgs=3) -> dict:
    """A made-up map in the shape `netmap.merge` gives, with findings on some devices."""
    groups = [
        "Phones and tablets",
        "Computers and storage",
        "Smart home, cameras and printers (IoT)",
    ]
    kinds = ["Bluetooth headphones", "Bluetooth watch", "Bluetooth tag"]
    nodes = [
        node("this", "machine", "This machine", facts=["3 programs listen on every address"]),
        node("router", "router", "Router", facts=["Example Routers", "192.0.2.1"],
             marks=[mark("medium", "UPnP")], details=["Router: Example Routers"]),
        node("bluetooth", "adapter", "Bluetooth", facts=["on", "1 paired, 1 connected"]),
        node(
            "internet",
            "internet",
            "Internet",
            facts=[f"{orgs} connections to {orgs} organisations"],
        ),
        node("place:router", "place", "This machine talks to the router", facts=["1 connection"]),
    ]  # fmt: skip
    edges = [
        {"from": "this", "to": "router", "link": "wifi (wlan0)"},
        {"from": "this", "to": "bluetooth", "link": "radio"},
        {"from": "router", "to": "internet", "link": "internet"},
        {"from": "router", "to": "place:router", "link": "connections"},
    ]
    for number in range(orgs):
        nodes.append(node(f"org{number + 1}", "organisation", f"Example Hosting {number + 1}",
                          facts=["2 connections", "ssh, web"]))  # fmt: skip
        edges.append({"from": "internet", "to": f"org{number + 1}", "link": "connections"})
    for number in range(devices):
        found = number % 4 == 0
        nodes.append(node(
            f"net{number + 1}",
            "device",
            f'"Example device {number + 1}"',
            under=[groups[number % 3]],
            facts=[f"192.0.2.{20 + number}", "ports 80 443", "seen in 2 scans"],
            marks=[mark("high", "telnet open")] if found else [],
        ))  # fmt: skip
        edges.append({"from": "router", "to": f"net{number + 1}", "link": "same network"})
    for number in range(bluetooth):
        nodes.append(node(
            f"bt{number + 1}",
            "bluetooth",
            f'"Example radio {number + 1}"',
            under=["Only nearby", kinds[number % 3]],
            facts=["near (-55 dBm)"],
        ))  # fmt: skip
    return {
        "schema": netmap.SCHEMA,
        "nodes": nodes,
        "edges": edges,
        "notes": [
            "Names that devices gave about themselves are hidden, so each shows as its kind."
        ],
        "sources": {"network": "scan", "bluetooth": "none", "connections": "read"},
    }


def tags(document: str) -> set[str]:
    return {element.tag.split("}")[-1] for element in ET.fromstring(document).iter()}


# ---- Shape of the files


@pytest.mark.parametrize("devices", [0, 1, 7, 40, 250])
def test_both_files_parse_as_xml(devices):
    graph = made_up_graph(devices, bluetooth=25)
    for document in (map_svg.svg(graph), map_svg.html(graph)):
        assert ET.fromstring(document.encode("utf-8")) is not None


def test_the_svg_has_a_title_a_description_and_a_role():
    root = ET.fromstring(map_svg.svg(made_up_graph()).encode("utf-8"))
    assert root.get("role") == "img"
    assert root.find(f"{SVG_NS}title").text == "Athena map"
    assert "home network" in root.find(f"{SVG_NS}desc").text


def test_the_html_has_a_content_policy_and_plain_details_lists():
    page = map_svg.html(made_up_graph())
    assert '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; ' in page
    assert "style-src 'unsafe-inline'\"/>" in page
    assert page.count('<details open="open">') >= 12
    assert "<li>Router: Example Routers</li>" in page
    assert "prefers-color-scheme: dark" in page


def test_the_output_uses_only_known_tags_attributes_and_no_script_or_link():
    for document in (map_svg.svg(made_up_graph(40, 25)), map_svg.html(made_up_graph(40, 25))):
        assert tags(document) <= ALLOWED_TAGS
        for element in ET.fromstring(document).iter():
            assert {name.split("}")[-1] for name in element.attrib} <= ALLOWED_ATTRIBUTES
            assert not any(name.startswith("on") for name in element.attrib)
        lowered = document.lower()
        assert "<script" not in lowered and "<link" not in lowered and "<img" not in lowered
        assert "src=" not in lowered and "href" not in lowered


def test_the_only_http_is_the_svg_namespace():
    for document in (map_svg.svg(made_up_graph(40, 25)), map_svg.html(made_up_graph(40, 25))):
        rest = without_allowed(document)
        for word in NO_URL_TEXT:
            assert word not in rest, word


# ---- Untrusted text


def hostile_graph() -> dict:
    graph = made_up_graph(devices=0)
    for index, text in enumerate(HOSTILE):
        graph["nodes"].append(
            node(
                f"hostile{index}",
                "device",
                text,
                under=["Other and unknown"],
                facts=[text, "ports 80"],
                marks=[mark("low", text)],
            )
        )
        graph["edges"].append({"from": "router", "to": f"hostile{index}", "link": "same network"})
    graph["notes"].append(text)
    return graph


def test_hostile_text_is_text_and_never_markup():
    graph = hostile_graph()
    for document in (map_svg.svg(graph), map_svg.html(graph)):
        root = ET.fromstring(document.encode("utf-8"))
        texts = [element.text or "" for element in root.iter(f"{SVG_NS}text")]
        assert all(len(text) <= 200 for text in texts), max(map(len, texts))
        assert any("]]>" in text for text in texts)
        assert not any(tag.endswith("script") for tag in tags(document))
        for word in NO_URL_TEXT:
            assert word not in without_allowed(document), word
        for char in ("\x07", "\x1b", "\x00", "\x0b", "\u202e", "\u2066", "\u200f"):
            assert char not in document, repr(char)


def test_hostile_text_is_escaped_in_the_markup():
    document = map_svg.svg(hostile_graph())
    assert "&lt;script&gt;" in document
    assert "&quot;quoted&quot;" in document or "&#39;single&#39;" in document


def test_an_address_in_a_note_never_shows_as_a_link():
    graph = made_up_graph(devices=1)
    graph["notes"] = ["Open http://192.0.2.99/admin on 00:11:22:33:44:55 now"]
    text = map_svg.svg(graph)
    assert "hxxp://192.0.2.99/admin" in text
    assert "00:11:22:33:44:55" not in text
    assert "http://" not in without_allowed(text)


# ---- Layout


def _ancestors(shapes, index):
    found = set()
    while shapes[index].parent >= 0:
        index = shapes[index].parent
        found.add(index)
    return found


def _overlap(a, b) -> bool:
    return a.x < b.x + b.w and b.x < a.x + a.w and a.y < b.y + b.h and b.y < a.y + a.h


@pytest.mark.parametrize("devices", [0, 1, 7, 40, 250])
def test_no_boxes_overlap_and_all_sit_on_the_page(devices):
    graph = made_up_graph(devices, bluetooth=25)
    lay = map_svg.layout(graph)
    boxes = [(i, s) for i, s in enumerate(lay.shapes) if s.kind in ("box", "card", "chip")]
    assert boxes
    for _index, shape in boxes:
        assert shape.x >= 0 and shape.y >= 0, shape
        assert shape.x + shape.w <= lay.width and shape.y + shape.h <= lay.height, shape
        if shape.parent >= 0:
            parent = lay.shapes[shape.parent]
            assert shape.x >= parent.x and shape.y >= parent.y, (shape, parent)
            assert shape.x + shape.w <= parent.x + parent.w, (shape, parent)
            assert shape.y + shape.h <= parent.y + parent.h, (shape, parent)
    for position, (i, first) in enumerate(boxes):
        for j, second in boxes[position + 1 :]:
            if j in _ancestors(lay.shapes, i) or i in _ancestors(lay.shapes, j):
                continue
            assert not _overlap(first, second), (first, second)


def test_the_cap_says_how_many_more_past_twenty_in_one_group():
    text = map_svg.svg(made_up_graph(devices=250))
    assert "and 64 more: athena recon network devices" in text  # 84 devices in this group
    assert "and 63 more: athena recon network devices" in text  # 83 in each of the others
    assert text.count('class="chip"') == 60


def test_text_inside_a_box_stays_inside_it():
    lay = map_svg.layout(made_up_graph(devices=7, bluetooth=10))
    for shape in lay.shapes:
        if shape.kind == "text" and shape.parent >= 0:
            parent = lay.shapes[shape.parent]
            assert shape.y <= parent.y + parent.h and shape.x <= parent.x + parent.w


def test_marks_show_a_badge_and_words_and_the_worst_decides():
    graph = made_up_graph(devices=1)
    graph["nodes"][-1]["marks"] = [mark("medium", "UPnP"), mark("high", "telnet open")]
    document = map_svg.svg(graph)
    assert ">!! FIX SOON<" in document
    assert ">!! telnet open<" in document or "!! telnet open" in document
    assert 'class="badge high"' in document
    assert "UPnP" in document


def test_a_made_up_graph_with_bluetooth_groups_its_devices_by_section_and_kind():
    document = map_svg.html(made_up_graph(devices=0, bluetooth=5))
    assert "Only nearby (5)" in document
    assert "Example radio 1" in document


def test_the_legend_and_notes_are_in_the_picture():
    document = map_svg.svg(made_up_graph())
    assert "Legend:" in document and "Colours only repeat what the words say." in document
    assert "Notes" in document and "Names that devices gave" in document


# ---- Same input, same bytes; empty graphs


def test_the_same_graph_gives_the_same_bytes():
    assert map_svg.svg(made_up_graph(40, 10)) == map_svg.svg(made_up_graph(40, 10))
    assert map_svg.html(made_up_graph(40, 10)) == map_svg.html(made_up_graph(40, 10))
    assert map_svg.svg(made_up_graph(7)) != map_svg.svg(made_up_graph(8))


@pytest.mark.parametrize("graph", [{}, {"nodes": [], "edges": [], "notes": [], "sources": {}}])
def test_an_empty_graph_still_makes_valid_files(graph):
    for document in (map_svg.svg(graph), map_svg.html(graph)):
        ET.fromstring(document.encode("utf-8"))
    assert "Map: 0 devices on your network" in map_svg.svg(graph)


def test_the_real_merge_of_nothing_draws():
    graph = netmap.merge([], None, None)
    assert ET.fromstring(map_svg.svg(graph).encode("utf-8")) is not None
    assert "This machine" in map_svg.svg(graph)


# ---- The --save file on the command line


@pytest.fixture
def saved(monkeypatch):
    monkeypatch.setattr(map_data, "read", lambda **kwargs: made_up_graph(devices=7))


def _save(*args):
    return runner.invoke(build_app(discover()), ["recon", "map", *args])


def test_save_writes_a_private_svg(saved, tmp_path):
    target = tmp_path / "map.svg"
    result = _save("--save", str(target))
    assert result.exit_code == 0, result.output
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    assert target.read_text().startswith('<svg xmlns="http://www.w3.org/2000/svg"')
    assert "think before you share it" in result.output


def test_save_writes_an_html_page(saved, tmp_path):
    target = tmp_path / "map.html"
    result = _save("--save", str(target))
    assert result.exit_code == 0, result.output
    assert target.read_text().startswith("<!DOCTYPE html>")


def test_an_existing_file_is_kept_unless_forced(saved, tmp_path):
    target = tmp_path / "map.svg"
    target.write_text("my notes")
    result = _save("--save", str(target))
    assert result.exit_code == 1, result.output
    assert "already exists" in " ".join(result.output.split())
    assert target.read_text() == "my notes"
    forced = _save("--save", str(target), "--force")
    assert forced.exit_code == 0, forced.output
    assert target.read_text().startswith("<svg")
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600


def test_a_link_is_never_followed(saved, tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    link = tmp_path / "map.svg"
    link.symlink_to(victim)
    for args in (["--save", str(link)], ["--save", str(link), "--force"]):
        result = _save(*args)
        assert result.exit_code == 1, result.output
        assert victim.read_text() == "keep me"
        assert link.is_symlink()


def test_a_dangling_link_is_refused_too(saved, tmp_path):
    link = tmp_path / "map.svg"
    link.symlink_to(tmp_path / "nowhere.svg")
    result = _save("--save", str(link))
    assert result.exit_code == 1, result.output
    assert not (tmp_path / "nowhere.svg").exists()


@pytest.mark.parametrize("name", ["map.txt", "map", "map.png", "map.svg.bak"])
def test_a_bad_ending_is_a_usage_error_and_writes_nothing(saved, tmp_path, name):
    result = _save("--save", str(tmp_path / name))
    assert result.exit_code == 2, result.output
    assert not (tmp_path / name).exists()


def test_a_missing_folder_is_a_usage_error(saved, tmp_path):
    result = _save("--save", str(tmp_path / "no-such-folder" / "map.svg"))
    assert result.exit_code == 2, result.output


def test_save_and_json_cannot_be_combined(saved, tmp_path):
    result = _save("--save", str(tmp_path / "map.svg"), "--json")
    assert result.exit_code == 2, result.output
    assert not (tmp_path / "map.svg").exists()
