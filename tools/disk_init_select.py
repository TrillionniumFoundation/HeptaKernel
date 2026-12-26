# SPDX-License-Identifier: GPL-2.0-only
"""Add regular-file select and pselect6 to the poll bridge."""
from pathlib import Path
from build_disk_init_credential_queries import require
import disk_init_poll

SOURCE = Path(__file__).resolve().parents[1] / "src/disk_init_select.inc.hepta"
ANCHOR = b"  branch po_any poll_timeout(po_r,po_u,po_c,po_simple) uname_number(po_r,po_u,po_c,po_n)\n"


def compose():
    data = disk_init_poll.compose()
    require(data.count(ANCHOR) == 1, "unexpected poll bridge")
    routes, tail = SOURCE.read_bytes().split(b"fn disk_init_select(", 1)
    return data.replace(ANCHOR, routes) + b"fn disk_init_select(" + tail
