"""Full-screen capture through the XDG Screenshot desktop portal."""

import os
import secrets
from collections.abc import Callable
from pathlib import Path
from urllib.parse import unquote, urlparse

from jeepney import DBusAddress, MatchRule, MessageType, message_bus, new_method_call
from jeepney.io.blocking import open_dbus_connection
from PIL import Image

PORTAL_SERVICE = "org.freedesktop.portal.Desktop"
PORTAL_PATH = "/org/freedesktop/portal/desktop"
SCREENSHOT_INTERFACE = "org.freedesktop.portal.Screenshot"
REQUEST_INTERFACE = "org.freedesktop.portal.Request"

# Long enough for someone to answer KDE's first-run permission prompt.
RESPONSE_TIMEOUT = 60.0
# A silent capture takes well under a second, so a longer wait probably means a prompt is showing.
SLOW_AFTER = 2.0

_RESPONSE_CANCELLED = 1


class CaptureError(Exception):
    """The screen could not be captured."""


def capture_fullscreen(on_slow: Callable[[], None] | None = None) -> Image.Image:
    """Capture the whole screen and return it as an in-memory image.

    `on_slow` is called if the portal hasn't answered after a couple of seconds, which usually
    means it's waiting for the user to approve a permission prompt.
    """
    return _load_and_delete(_request_screenshot(on_slow))


def _request_screenshot(on_slow: Callable[[], None] | None) -> str:
    """Ask the portal for a screenshot and return the URI of the file it wrote."""
    token = f"athena_{secrets.token_hex(8)}"
    try:
        with open_dbus_connection(bus="SESSION") as conn:
            sender = conn.unique_name.removeprefix(":").replace(".", "_")
            handle = f"{PORTAL_PATH}/request/{sender}/{token}"
            rule = _response_rule(handle)
            # Subscribe before calling, so that a fast reply can't be missed.
            with conn.filter(rule) as responses:
                conn.send_and_get_reply(message_bus.AddMatch(rule), timeout=RESPONSE_TIMEOUT)
                reply = conn.send_and_get_reply(_screenshot_call(token), timeout=RESPONSE_TIMEOUT)
                if reply.header.message_type == MessageType.error:
                    raise CaptureError(f"The screenshot portal returned an error: {reply.body}")
                try:
                    signal = _wait_for_response(conn, responses, on_slow)
                except TimeoutError:
                    _close_request(conn, handle)
                    raise
    except TimeoutError as exc:
        raise CaptureError("The screenshot portal didn't respond in time.") from exc
    except (OSError, KeyError, ValueError) as exc:
        raise CaptureError(f"Couldn't connect to the screenshot portal: {exc}") from exc
    return _uri_from_response(*signal.body)


def _response_rule(handle: str) -> MatchRule:
    # No sender here: signals carry the portal's unique name (like ":1.54"), and jeepney compares
    # senders literally, so the well-known name would never match. The handle is already specific
    # to this request.
    return MatchRule(type="signal", interface=REQUEST_INTERFACE, member="Response", path=handle)


def _screenshot_call(token: str):
    portal = DBusAddress(PORTAL_PATH, bus_name=PORTAL_SERVICE, interface=SCREENSHOT_INTERFACE)
    options = {"handle_token": ("s", token), "interactive": ("b", False)}
    return new_method_call(portal, "Screenshot", "sa{sv}", ("", options))


def _wait_for_response(conn, responses, on_slow):
    if on_slow is None:
        return conn.recv_until_filtered(responses, timeout=RESPONSE_TIMEOUT)
    try:
        return conn.recv_until_filtered(responses, timeout=SLOW_AFTER)
    except TimeoutError:
        on_slow()
    return conn.recv_until_filtered(responses, timeout=RESPONSE_TIMEOUT - SLOW_AFTER)


def _close_request(conn, handle: str) -> None:
    """Withdraw a request that timed out, so it can't write a screenshot nobody will delete."""
    request = DBusAddress(handle, bus_name=PORTAL_SERVICE, interface=REQUEST_INTERFACE)
    try:
        conn.send(new_method_call(request, "Close"))
    except OSError:
        pass


def _uri_from_response(code: int, results: dict) -> str:
    if code == _RESPONSE_CANCELLED:
        raise CaptureError("Screen capture was denied or cancelled.")
    if code != 0:
        raise CaptureError(f"The screenshot portal failed (response code {code}).")
    try:
        return results["uri"][1]
    except KeyError as exc:
        raise CaptureError("The screenshot portal didn't return a file.") from exc


def _load_and_delete(uri: str) -> Image.Image:
    """Load the portal's file into memory and delete it.

    The portal saves a world-readable file in ~/Pictures, which shouldn't outlive the capture.
    """
    path = _local_path(uri)
    try:
        with Image.open(path) as image:
            image.load()
        return image
    except (OSError, Image.DecompressionBombError) as exc:
        raise CaptureError(f"Couldn't read the captured image: {exc}") from exc
    finally:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            raise CaptureError(f"Couldn't delete the temporary capture at {path}: {exc}") from exc


def _local_path(uri: str) -> Path:
    parsed = urlparse(uri)
    if parsed.scheme != "file" or parsed.netloc not in ("", "localhost"):
        raise CaptureError(f"The screenshot portal returned a non-local file: {uri}")
    path = unquote(parsed.path)
    if not os.path.isabs(path):
        raise CaptureError(f"The screenshot portal returned an invalid path: {uri}")
    return Path(path)
