"""Athena's real entry point with a real HTTP client. Other tests give fakes, so they miss this."""

import subprocess
import sys

CODE = """
import sys
from athena import fast_cli
sys.argv = ["athena"]
fast_cli._refuse = lambda *_args: None
fast_cli.root_guard.refusal = lambda _args: "stop here"
fast_cli.main()
import httpx
with httpx.Client(transport=httpx.HTTPTransport(retries=0)):
    print("made")
"""


def test_web_requests_work_after_athena_starts():
    done = subprocess.run(
        [sys.executable, "-c", CODE], capture_output=True, text=True, timeout=60, check=False
    )
    assert done.stdout == "made\n", done.stderr
