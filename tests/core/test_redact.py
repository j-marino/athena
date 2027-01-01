import pytest

from athena.core.redact import contains_personal_leak, redact_secrets, redact_sensitive

# Built here, so no scanner mistakes this file for a leak.
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GITHUB = "ghp_" + "a1" * 18
OPENAI = "sk-" + "b2" * 16
JWT = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12
PEM = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----"


@pytest.mark.parametrize(
    "secret",
    [
        AWS,
        GITHUB,
        OPENAI,
        JWT,
        PEM,
        PEM.split("-----END")[0],
        "API_KEY=hunter2secret",
        "export DB_PASSWORD = hunter2secret",
        "Bearer abcdefghijklmnopqrstuvwxyz",
        "--password hunter2secret",
        "https://me:hunter2secret@example.org/x",
    ],
)
def test_secrets_are_hidden_and_noticed(secret):
    hidden = redact_secrets(f"before\n{secret}")
    assert hidden.startswith("before")
    for piece in (AWS, GITHUB, OPENAI, JWT, "AAAA", "hunter2secret", "abcdefghijkl"):
        assert piece not in hidden
    assert "secret" in contains_personal_leak(secret)


def test_who_and_where_are_taken_out():
    text = "/home/alice/x from 100.101.102.103 to box.tail1234.ts.net and fd7a:115c:a1e0::1"
    assert redact_sensitive(text) == (
        "/home/<user>/x from <tailscale-ip> to <tailnet-host> and <tailscale-ip>"
    )
    found = contains_personal_leak(text + " a@example.org")
    assert found == ["home_path", "tailscale_ip", "tailnet_host", "email"]


@pytest.mark.parametrize(
    "text", ["100.63.0.1 100.128.0.1 192.168.1.1", "/home/<user>/x", "plain words", "max_keys"]
)
def test_ordinary_text_is_left_alone(text):
    assert redact_sensitive(text) == text
    assert contains_personal_leak(text) == []
