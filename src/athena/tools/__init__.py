"""Athena's tools. Each folder here is a self-contained tool, found automatically.

See "Adding a tool" in the README.
"""

from pkgutil import extend_path

# Parts are installed separately, and each adds its own folders here.
__path__ = extend_path(__path__, __name__)
