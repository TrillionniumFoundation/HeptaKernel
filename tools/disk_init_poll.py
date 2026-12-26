# SPDX-License-Identifier: GPL-2.0-only
"""Compose the immediate poll and ppoll paths with the compatibility frame."""
from pathlib import Path
from build_disk_init_credential_queries import digest, require

SOURCE = Path(__file__).resolve().parents[1] / "src/disk_init_poll.inc.hepta"
ANCHOR = b"  branch cf_lookup dir_fd(cf_r,cf_c,cf_fd) uname_number(cf_r,cf_u,cf_c,cf_n)\n"


def compose():
    from build_disk_init_compat import compose as base
    data = base()
    require(digest(data) == "3dafa5d369418fa1594189eb191df15f436e6786085c585de23598f1f7564e3a"
            and data.count(ANCHOR) == 1, "unexpected compatibility frame")
    routes, tail = SOURCE.read_bytes().split(b"fn disk_init_poll_ready(", 1)
    return data.replace(ANCHOR, routes) + b"fn disk_init_poll_ready(" + tail
