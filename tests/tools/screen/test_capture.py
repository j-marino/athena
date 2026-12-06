from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from jeepney import DBusAddress, HeaderFields, MessageType, new_signal
from PIL import Image

from athena.tools.screen import capture
from athena.tools.screen.capture import CaptureError, capture_fullscreen


class FakeConnection:
    """Stands in for the D-Bus connection, replaying a scripted portal conversation."""

    unique_name = ":1.42"

    def __init__(self, responses, call_type=MessageType.method_return):
        self.responses = list(responses)
        self.call_type = call_type
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def filter(self, _rule):
        return nullcontext("queue")

    def send(self, message):
        self.sent.append(message)

    def send_and_get_reply(self, _message, timeout=None):
        return SimpleNamespace(header=SimpleNamespace(message_type=self.call_type), body=("err",))

    def recv_until_filtered(self, _queue, timeout=None):
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return SimpleNamespace(body=response)


def use_connection(monkeypatch, conn):
    monkeypatch.setattr(capture, "open_dbus_connection", lambda bus: conn)


def success(path):
    return (0, {"uri": ("s", path.as_uri())})


def test_returns_image_and_deletes_file(monkeypatch, tmp_path):
    shot = tmp_path / "shot.png"
    Image.new("RGB", (32, 16), "red").save(shot)
    use_connection(monkeypatch, FakeConnection([success(shot)]))

    image = capture_fullscreen()

    assert image.size == (32, 16)
    assert image.getpixel((0, 0)) == (255, 0, 0)
    assert not shot.exists()


def test_file_is_deleted_when_it_cannot_be_loaded(monkeypatch, tmp_path):
    shot = tmp_path / "shot.png"
    shot.write_bytes(b"not an image")
    use_connection(monkeypatch, FakeConnection([success(shot)]))

    with pytest.raises(CaptureError, match="Couldn't read"):
        capture_fullscreen()
    assert not shot.exists()


def test_denied_request(monkeypatch):
    use_connection(monkeypatch, FakeConnection([(1, {})]))
    with pytest.raises(CaptureError, match="denied"):
        capture_fullscreen()


def test_other_failure_code(monkeypatch):
    use_connection(monkeypatch, FakeConnection([(2, {})]))
    with pytest.raises(CaptureError, match="response code 2"):
        capture_fullscreen()


def test_portal_error_reply(monkeypatch):
    use_connection(monkeypatch, FakeConnection([], call_type=MessageType.error))
    with pytest.raises(CaptureError, match="returned an error"):
        capture_fullscreen()


def test_no_reply_times_out_and_withdraws_request(monkeypatch):
    conn = FakeConnection([TimeoutError()])
    use_connection(monkeypatch, conn)
    with pytest.raises(CaptureError, match="didn't respond"):
        capture_fullscreen()
    assert conn.sent[0].header.fields[HeaderFields.member] == "Close"


def test_slow_reply_notifies_then_succeeds(monkeypatch, tmp_path):
    shot = tmp_path / "shot.png"
    Image.new("RGB", (4, 4)).save(shot)
    use_connection(monkeypatch, FakeConnection([TimeoutError(), success(shot)]))
    notified = []

    capture_fullscreen(on_slow=lambda: notified.append(True))

    assert notified == [True]
    assert not shot.exists()


def test_unreachable_bus(monkeypatch):
    def refuse(bus):
        raise ConnectionRefusedError("no bus")

    monkeypatch.setattr(capture, "open_dbus_connection", refuse)
    with pytest.raises(CaptureError, match="Couldn't connect"):
        capture_fullscreen()


@pytest.mark.parametrize("uri", ["https://example.com/a.png", "file://otherhost/a.png"])
def test_non_local_uri_is_rejected(monkeypatch, uri):
    use_connection(monkeypatch, FakeConnection([(0, {"uri": ("s", uri)})]))
    with pytest.raises(CaptureError, match="non-local"):
        capture_fullscreen()


def test_response_rule_matches_signal_from_portal_unique_name():
    handle = "/org/freedesktop/portal/desktop/request/1_42/token"
    signal = new_signal(DBusAddress(handle, interface=capture.REQUEST_INTERFACE), "Response")
    signal.header.fields[HeaderFields.sender] = ":1.54"
    assert capture._response_rule(handle).matches(signal)
    other = new_signal(DBusAddress(handle + "x", interface=capture.REQUEST_INTERFACE), "Response")
    assert not capture._response_rule(handle).matches(other)
