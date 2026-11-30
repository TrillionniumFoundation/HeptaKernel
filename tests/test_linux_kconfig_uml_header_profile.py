#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from linux_kconfig_uml_header_profile import (
    ARCH_X86_UML, MAKEFILE, UM_KCONFIG, extract_router, header_arch, replay, wants,
)

BLOCK = b"""HEADER_ARCH 	:= $(SUBARCH)

ifneq ($(filter $(SUBARCH),x86 x86_64 i386),)
	HEADER_ARCH := x86
endif
"""


class UMLHeaderProfileTests(unittest.TestCase):
    def test_pinned_shape_and_isolated_gnu_make(self):
        exact, line = extract_router(b"# copyright\n\n" + BLOCK + b"# unrelated\n")
        self.assertEqual(exact, BLOCK)
        self.assertEqual(line, 3)
        self.assertEqual([header_arch(exact, host) for host in ("x86", "x86_64", "i386")], ["x86"] * 3)

    def test_reject_mixed_or_unknown_make_input(self):
        with self.assertRaisesRegex(ValueError, "shape changed"):
            extract_router(BLOCK + b"HEADER_ARCH := other\n")
        with self.assertRaisesRegex(ValueError, "refusing arbitrary"):
            header_arch(BLOCK + b"include outside-scope.mk\n", "x86")
        with self.assertRaisesRegex(ValueError, "x86-family"):
            header_arch(BLOCK, "arm64")

    def test_hyphenated_kconfig_is_in_body_scope(self):
        self.assertTrue(wants(b"arch/arm/Kconfig-nommu"))

    def test_replay_composition_and_negative_profile(self):
        blobs = {MAKEFILE: BLOCK, b"Kconfig": b'source "arch/$(SRCARCH)/Kconfig"\n',
                 UM_KCONFIG: b'source "arch/$(HEADER_ARCH)/um/Kconfig"\n',
                 ARCH_X86_UML: b"config UML_HOST_FIXTURE\n"}
        paths = {p: {"mode": "100644", "type": "blob", "oid": f"{i:040x}"}
                 for i, p in enumerate(sorted(blobs))}
        result = replay(paths, blobs)
        self.assertEqual(result["extra_lexically_reached_paths"], ["arch/x86/um/Kconfig"])
        diff = result["profile_lexical_reachability"]
        self.assertEqual(diff["um"]["files"], 2)
        self.assertEqual(diff["x86"]["files"], 3)
        self.assertEqual(diff["um"]["header_include"]["profile_resolution"], "REQUIRED_UNTRACKED_LITERAL")
        self.assertEqual(diff["x86"]["header_include"]["profile_resolution"], "TRACKED_REGULAR_LITERAL")
        # No false success if the physical x86 header node is dropped.
        del blobs[ARCH_X86_UML]
        with self.assertRaisesRegex(ValueError, "outside the authenticated"):
            replay(paths, blobs)


if __name__ == "__main__":
    unittest.main()
