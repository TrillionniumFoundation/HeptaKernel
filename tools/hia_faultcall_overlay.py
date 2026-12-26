#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an isolated fault capture and stop reporting profile."""
from contextlib import contextmanager
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_bootcall_overlay as boot
from hia_imagecall_overlay import compact_private

PROFILE = "hepta.hia.program.faultcall.v1"
COMPILER_PROFILE = "hepta.hia.faultcall-compiler.v1"
MAGIC, SECTION, CONTRACT = b"HIAFTW01", ".hia.qabi", 22
CAPTURE = "native_disk_init_fault_capture"
REPORT = "native_disk_init_stop_report"
IMPORTS = {CAPTURE: (1, 1, 1), REPORT: (1, 1)}
EFFECTS = {CAPTURE: 30, REPORT: 24}


@contextmanager
def configuration():
    with patch.multiple(boot, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE,
                        MAGIC=MAGIC, SECTION=SECTION, CONTRACT=CONTRACT,
                        PRIVILEGED_IMPORTS=IMPORTS, PRIVILEGED_RESULTS={CAPTURE: 1, REPORT: 1},
                        PRIVILEGED_EFFECTS=EFFECTS):
        yield


def source(gen, byte_author, *, bridge=False):
    with configuration():
        text, words, mapping, rows = boot.source(gen, byte_author, bridge=bridge)
    if not bridge:
        text = boot.base.once(text, "    if get(w, 200) == 9:\n        emit8(o, w, 6)\n",
                              "    if get(w, 200) == 9:\n        emit8(o, w, 22)\n")
        text = compact_private(text)
    return text, words, mapping, rows


def main():
    with configuration(), boot.configuration(), patch.object(boot.base, "source", source):
        boot.base.main()


if __name__ == "__main__":
    main()
