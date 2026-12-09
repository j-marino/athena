"""Shared knowledge for one area, like the system. A domain never imports another, or a tool."""

from pkgutil import extend_path

# Parts are installed separately, and each adds its own folders here.
__path__ = extend_path(__path__, __name__)
