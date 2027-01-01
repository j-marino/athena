"""The recon sections, in the order they're shown. Adding one means adding a line here."""

from athena.domains.recon import connections, hardware, here, public, radio

SECTIONS = {module.NAME: module for module in (hardware, connections, radio, public, here)}
# What `athena recon` with no section shows. Public is left out: it contacts a service, so it only
# ever runs when a person asks for it that time (decision 54). Here is left out too: it's a
# check a person asks for, not part of the one-screen overview.
DEFAULT = ("hardware", "connections", "radio")
# Sections with no card on the Recon page. `here` is a check a person runs on purpose, like the
# default screen, so the page doesn't show it. It still runs from `athena recon here`.
NOT_ON_PAGE = frozenset({"here"})
