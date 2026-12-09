"""What the steg tool offers the assistant: copied paths to media files."""

from pathlib import Path

from athena.core.suggestion import Suggestion

TOOL_NAME = "steg"
ANALYZE = "analyze"
MEDIA_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".mp3", ".wav", ".mp4", ".mov", ".m4a", ".mkv",
    ".webm", ".avi",
}  # fmt: skip


def suggest(text: str) -> list[Suggestion]:
    text = text.strip()
    if "\n" in text or len(text) > 1024 or not text.startswith(("/", "~", "./", "../")):
        return []
    try:
        path = Path(text).expanduser()
        is_media = path.suffix.casefold() in MEDIA_EXTENSIONS and path.is_file()
    except (OSError, ValueError, RuntimeError):
        return []
    if not is_media:
        return []
    note = "Reads it for hidden data. Nothing is run, played or extracted."
    return [Suggestion(TOOL_NAME, "Look for hidden data", ANALYZE, str(path), note)]
