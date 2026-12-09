"""Recon: what's plugged in, what this machine talks to, and what's around it.

Each section is one module: `hardware`, `connections`, `radio` and `public`. Every section module
has the same shape (see `section.py`): a `collect()` that reads the machine through
`athena.safety.probe` and plain file reads only, and a pure `judge()` and `card()`. `sections.py`
lists them, and `report.py` joins them into one report. See docs/recon-plan.md.

Recon only listens. Nothing here may transmit on a radio, scan a network or contact the internet,
and other people's names and addresses are never kept. The public lookup's network code lives only
in `tools/recon/public.py`, never in this domain.
"""
