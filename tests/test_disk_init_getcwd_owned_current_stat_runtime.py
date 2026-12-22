#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit current102 entry for the original four-case owned-stat oracle."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from disk_init_getcwd_owned_current_stat_runtime_support import main

if __name__ == '__main__':
    main()
