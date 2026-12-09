"""Each folder here describes one installable part of Athena."""

from pkgutil import extend_path

# Parts are installed separately, and each adds its own folders here.
__path__ = extend_path(__path__, __name__)
