import base64
import codecs

from athena.domains.ctf import layers
from athena.tools.decode.detect import suggest


def onion(flag: str) -> str:
    text = codecs.encode(flag, "rot13").encode().hex()
    text = base64.b32encode(text.encode()).decode()
    return base64.b64encode(base64.b64encode(text.encode())).decode()


def test_layers_are_peeled_to_the_flag_and_explained():
    steps = layers.peel(onion("TRIAL{many_layers}"), "TRIAL")
    assert [step.how for step in steps] == ["base64", "base64", "base32", "hex", "ROT13"]
    assert layers.flag_in(steps, "TRIAL") == "TRIAL{many_layers}"
    assert "base64 -> base64 -> base32 -> hex -> ROT13" in layers.describe(steps)


def test_known_prefixes_need_no_hint():
    assert layers.flag_in(layers.peel(onion("flag{rot_inside}")), "") == "flag{rot_inside}"


def test_other_encodings():
    assert layers.peel("01100110 01101100 01100001 01100111")[0].how == "binary"
    assert layers.peel("102 108 97 103 123 120 125")[0].text == "flag{x}"
    assert layers.peel("}desrever_si_siht{galf")[0].how == "reversed"
    assert layers.peel("plain words, nothing encoded") == []


def test_a_shifted_flag_with_an_unknown_prefix_is_pointed_out():
    shifts = dict(layers.shifted_flag("GEVNY{y4l3ef}"))
    assert shifts[13] == "TRIAL{l4y3rs}"


def test_the_decode_tool_peels_every_layer_and_knows_base32():
    [layered, *_] = suggest(onion("TRIAL{x_y_z}"), "TRIAL")
    assert layered.payload == "TRIAL{x_y_z}" and "5 layers" in layered.title
    assert any(s.payload == "flag=foobar" for s in suggest("MZWGCZZ5MZXW6YTBOI======"))
    hints = [s for s in suggest(onion("TRIAL{x_y_z}")) if "shifted" in s.title]
    assert hints and hints[0].payload == "TRIAL{x_y_z}"
