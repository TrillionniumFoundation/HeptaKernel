#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify import preparation and the retained descriptor campaigns together."""
from pathlib import Path
import runpy

if __name__ == '__main__':
    checker = Path(__file__).resolve().with_name('qualify_disk_init_descriptor_start.py')
    runpy.run_path(str(checker), run_name='heptakernel_runtime_qualification')['main'](import_prepare=True)
