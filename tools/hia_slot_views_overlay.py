#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply block-local HIA addressing to ordinary borrowed-view programs."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_edge_overlay as edges
import hia_slot_user_views_overlay as slots

HEADERS = {"disjoint": "slotdis", "edge": "slotedge"}


if __name__ == "__main__":
    with patch.object(slots.short, "HEADERS", HEADERS), patch.object(edges, "source", slots.source):
        edges.main()
