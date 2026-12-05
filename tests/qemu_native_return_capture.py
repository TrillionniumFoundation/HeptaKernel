#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep existing guest oracles intact and capture an independent debug channel."""
import os
from pathlib import Path
import re
import sys

args = sys.argv[1:]
assert '-debugcon' not in args and '-kernel' in args and '-machine' in args
image = Path(args[args.index('-kernel') + 1])
machine = args[args.index('-machine') + 1]
assert image.is_file() and machine in ('pc', 'q35')
assert re.fullmatch(r'[a-zA-Z0-9_-]+', image.stem)
directory = Path(os.environ['HEPTAKERNEL_RETURN_RECORDS'])
assert directory.is_dir()
capture = directory / (image.stem + '-' + machine + '.frames')
real = Path(os.environ['HEPTAKERNEL_RETURN_QEMU'])
assert real.is_file()
os.execv(str(real), [str(real), *args, '-debugcon', 'file:' + str(capture)])
