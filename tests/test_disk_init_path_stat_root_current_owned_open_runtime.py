#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run or replay the unchanged owned-open cohort on a fully verified current103 image."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from disk_init_path_stat_root_current_owned_open_runtime_support import main
if __name__ == '__main__':
    main()
