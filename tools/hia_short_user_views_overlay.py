#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse short displacement and immediate lowering in the exact import UserViews compiler."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_short_views_overlay as short
import hia_viewedge_overlay as parent

HEADERS = {"userviews": "shortuser", "viewedge": "shortuedge"}


if __name__ == "__main__":
    with patch.object(short, "HEADERS", HEADERS), patch.object(parent.edges, "source", short.source):
        parent.main()
