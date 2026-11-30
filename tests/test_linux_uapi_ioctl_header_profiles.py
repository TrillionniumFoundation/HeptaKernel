#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regression controls for fixed-size ioctl header assertions."""
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
TOOL = runpy.run_path(str(ROOT / "tools/linux_uapi_ioctl_header_profiles.py"))
GENERIC_FIXTURE = """#define _IOC_NRBITS 8
#define _IOC_TYPEBITS 8
#ifndef WIDTH
#define WIDTH 14
#define DIR 2
#define NONE 0u
#define READ 2u
#define WRITE 1u
#endif
#define _IOC_SIZEBITS WIDTH
#define _IOC_DIRBITS DIR
#define _IOC_NONE NONE
#define _IOC_READ READ
#define _IOC_WRITE WRITE
#define _IOC_NRSHIFT 0
#define _IOC_TYPESHIFT 8
#define _IOC_SIZESHIFT 16
#define _IOC_DIRSHIFT (WIDTH+16)
#define PACK(d,t,n,s) (((d)<<_IOC_DIRSHIFT)|((s)<<16)|((t)<<8)|(n))
#define _IO(t,n) PACK(NONE,t,n,0)
#define _IOR(t,n,s) PACK(READ,t,n,sizeof(s))
#define _IOW(t,n,s) PACK(WRITE,t,n,sizeof(s))
#define _IOWR(t,n,s) PACK(READ|WRITE,t,n,sizeof(s))
#define _IOC_NR(v) ((v)&255)
#define _IOC_TYPE(v) (((v)>>8)&255)
#define FIELD(v,w) (((v)>>16)&((1u<<(w))-1))
#define RAW_DIR(v) (((v)>>_IOC_DIRSHIFT)&((1u<<DIR)-1))
#ifdef SPARC_OVERLAP
#define _IOC_DIR(v) ((RAW_DIR(v)&6) ? (RAW_DIR(v)&6) : RAW_DIR(v))
#define _IOC_SIZE(v) ((RAW_DIR(v)&6) ? FIELD(v,14) : 0)
#else
#define _IOC_DIR(v) RAW_DIR(v)
#define _IOC_SIZE(v) FIELD(v,WIDTH)
#endif
"""
ARCH_FIXTURE = {
    "alpha": "#define WIDTH 13\n#define DIR 3\n#define NONE 1u\n#define READ 2u\n#define WRITE 4u\n",
    "mips": "#define WIDTH 13\n#define DIR 3\n#define NONE 1u\n#define READ 2u\n#define WRITE 4u\n",
    "powerpc": "#define WIDTH 13\n#define DIR 3\n#define NONE 1u\n#define READ 2u\n#define WRITE 4u\n",
    "parisc": "#define WIDTH 14\n#define DIR 2\n#define NONE 0u\n#define READ 1u\n#define WRITE 2u\n",
    "sparc": "#define WIDTH 13\n#define DIR 3\n#define NONE 1u\n#define READ 2u\n#define WRITE 4u\n"
             "#define SPARC_OVERLAP\n",
}


def put(root, path, data):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(data)


def record(root, lock):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args]).strip()
    git("add", "-A")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-qm", "fixture")
    lock.write_text(json.dumps({"linux": {"commit": git("rev-parse", "HEAD").decode()}}))


class HeaderProfiles(unittest.TestCase):
    def test_pinned_headers_and_falsifiers(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            lock = Path(tmp) / "lock.json"
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            put(repo, "include/uapi/asm-generic/ioctl.h", GENERIC_FIXTURE)
            for arch, source in ARCH_FIXTURE.items():
                put(repo, f"arch/{arch}/include/uapi/asm/ioctl.h",
                    source + "#include <asm-generic/ioctl.h>\n")
            record(repo, lock)
            clean = TOOL["check"](repo, lock, "cc")
            self.assertEqual(clean["assertions"], 219)
            self.assertEqual(len(clean["profiles"]), 6)
            self.assertFalse(clean["architecture_abi_complete"])
            self.assertFalse(clean["typed_argument_layouts_checked"])

            # An uncommitted change is immaterial; a known newly pinned
            # commit missing the real overlap behavior must not pass.
            sparc = "arch/sparc/include/uapi/asm/ioctl.h"
            wrong = ARCH_FIXTURE["sparc"].replace("#define SPARC_OVERLAP\n", "")
            put(repo, sparc, wrong + "#include <asm-generic/ioctl.h>\n")
            self.assertEqual(TOOL["check"](repo, lock, "cc"), clean)
            record(repo, lock)
            with self.assertRaisesRegex(ValueError, "sparc ioctl assertions failed"):
                TOOL["check"](repo, lock, "cc")

            # Unknown header override cannot silently disappear from the set.
            put(repo, "arch/mock/include/uapi/asm/ioctl.h", "\n")
            record(repo, lock)
            with self.assertRaisesRegex(ValueError, "differ from the explicit profile set"):
                TOOL["check"](repo, lock, "cc")


if __name__ == "__main__":
    unittest.main()
