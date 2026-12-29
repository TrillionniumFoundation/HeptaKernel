#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse the exact existing numerical read/write-only alternate author."""
from pathlib import Path
from author_linux_sched_supplied_word_vector_shift_alt_v1 import generate
if __name__=='__main__':
    r=Path(__file__).resolve().parents[1]/'src';n='linux_sched_supplied_word_vector_not_blend'
    (r/(n+'_stack_alt_v1.hepta')).write_bytes(generate((r/(n+'_v1.hepta')).read_bytes()))
