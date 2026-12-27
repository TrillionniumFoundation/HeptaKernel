#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Short address and direct edge modes for the two exact VM terminal imports."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_short_views_overlay as short
import hia_viewedge_overlay as parent
import hia_vm_views_overlay as views

HEADERS = {"vmviews": "shortvm", "vmedge": "shortvmedge"}


if __name__ == "__main__":
    with patch.multiple(parent, views=views, PROFILE="hepta.hia.program.vmedge.v1",
                        COMPILER_PROFILE="hepta.hia.vmedge-compiler.v1"), \
            patch.object(short, "HEADERS", HEADERS), patch.object(parent.edges, "source", short.source):
        parent.main()
