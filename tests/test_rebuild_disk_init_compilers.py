#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the disk-init compiler receipt and reject changes to inputs and outputs."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import rebuild_disk_init_compilers as rebuild


def suite(args):
    class CompilerTests(unittest.TestCase):
        def setUp(self):
            temp = tempfile.TemporaryDirectory()
            self.addCleanup(temp.cleanup)
            base = Path(temp.name)
            self.root, self.kernel, self.output = base / "upstream", base / "kernel", base / "output"
            manifest = json.loads(rebuild.checked(rebuild.MANIFEST, rebuild.MANIFEST_SHA))
            for relative in manifest["hepta"]:
                path = self.root / relative
                path.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(args.root / relative, path)
            shutil.copyfile(args.kernel_compiler, self.kernel)
            shutil.copytree(args.output, self.output)
            self.verify()

        def verify(self):
            result = rebuild.restore(self.root, self.kernel, self.output, verify=True, with_timer=args.with_timer, with_anon=args.with_anon,
                            with_loader=args.with_loader, with_snapcall=args.with_snapcall,
                            with_launchcall=args.with_launchcall, with_framecall=args.with_framecall,
                            with_readycall=args.with_readycall, with_admitcall=args.with_admitcall)
            self.assertEqual(result["fresh_native_runs"], 0)
            profiles = {"bootcall", "userviews"}
            if args.with_timer:
                profiles.add("timercall")
            if args.with_anon:
                profiles.add("anoncall")
            if args.with_loader:
                profiles.add("loadcall")
            if args.with_snapcall:
                profiles.add("snapcall")
            if args.with_launchcall:
                profiles.add("launchcall")
            if args.with_framecall:
                profiles.add("framecall")
            if args.with_readycall:
                profiles.add("readycall")
            if args.with_admitcall:
                profiles.add("admitcall")
            self.assertEqual(set(result["compiler_sha256"]), profiles)

        def test_inputs_and_stages(self):
            files = [self.kernel]
            for root in (self.root, self.output):
                files.extend(sorted(p for p in root.rglob("*") if p.is_file()))
            self.assertEqual(len(files), 58 + 11 * (args.with_timer + args.with_anon + args.with_loader + args.with_snapcall + args.with_launchcall + args.with_framecall + args.with_readycall + args.with_admitcall))
            for path in files:
                with self.subTest(path=path):
                    original = path.read_bytes()
                    path.write_bytes(original + b"!")
                    with self.assertRaises(ValueError):
                        self.verify()
                    path.write_bytes(original)
            self.verify()

        def test_mode_link_inventory_and_reuse(self):
            compiler = self.output / "bootcall/compiler-rebuilt-2"
            compiler.chmod(0o644)
            with self.assertRaises(ValueError):
                self.verify()
            compiler.chmod(0o755)
            extra = self.output / "extra"
            extra.write_bytes(b"")
            with self.assertRaises(ValueError):
                self.verify()
            extra.unlink()
            original = compiler.read_bytes()
            compiler.unlink()
            compiler.symlink_to("compiler-rebuilt-1")
            with self.assertRaises(ValueError):
                self.verify()
            compiler.unlink()
            compiler.write_bytes(original)
            compiler.chmod(0o755)
            with self.assertRaises(FileExistsError):
                rebuild.restore(self.root, self.kernel, self.output, with_timer=args.with_timer, with_anon=args.with_anon,
                            with_loader=args.with_loader, with_snapcall=args.with_snapcall,
                            with_launchcall=args.with_launchcall, with_framecall=args.with_framecall,
                            with_readycall=args.with_readycall, with_admitcall=args.with_admitcall)
            self.verify()

    return unittest.defaultTestLoader.loadTestsFromTestCase(CompilerTests)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--kernel-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--with-timer", action="store_true")
    parser.add_argument("--with-anon", action="store_true")
    parser.add_argument("--with-loader", action="store_true")
    parser.add_argument("--with-snapcall", action="store_true")
    parser.add_argument("--with-launchcall", action="store_true")
    parser.add_argument("--with-framecall", action="store_true")
    parser.add_argument("--with-readycall", action="store_true")
    parser.add_argument("--with-admitcall", action="store_true")
    if not unittest.TextTestRunner().run(suite(parser.parse_args())).wasSuccessful():
        raise SystemExit(1)
