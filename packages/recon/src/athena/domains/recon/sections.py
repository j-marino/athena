"""The recon sections, in the order they're shown. Adding one means adding a line here."""

from athena.domains.recon import connections, hardware, public, radio

SECTIONS = {module.NAME: module for module in (hardware, connections, radio, public)}
# What `athena recon` with no section shows. Public is left out: it contacts a service, so it only
# ever runs when a person asks for it that time (decision 54).
DEFAULT = ("hardware", "connections", "radio")
