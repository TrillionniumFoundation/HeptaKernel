#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build three explicitly identified emulators for the isolated RF experiment."""
from __future__ import annotations
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import time
import urllib.request

URL = "https://download.qemu.org/qemu-10.0.13.tar.xz"
ARCHIVE_SHA = "4a59b74dac7ead8b162a7c4595dcbbeebe989b90c89cfe6bb4dec5447342f6fa"
HELPER_SHA = "592c2bacf24207bfbb5f27dc280b360514d41d323a32528d9cc28c20a81ea9d4"
OLD = b"set_rf = exception_is_fault(intno);"
FIXED = b"set_rf = !is_hw && exception_is_fault(intno);"
MUTANT = b"set_rf = false && exception_is_fault(intno);"
EDK2_X11_LINK = "qemu-10.0.13/roms/edk2/EmulatorPkg/Unix/Host/X11IncludeHack"
EDK2_X11_TARGET = "/opt/X11/include"


def release_member_filter(member, destination, omitted):
    # This pinned release contains one host-specific link in unused EDK2 source.
    # The experiment uses the supplied pc-bios images, never an EDK2 rebuild.
    # Omit only that exact member; retain data_filter for every other entry.
    if member.name == EDK2_X11_LINK:
        assert member.issym() and member.linkname == EDK2_X11_TARGET
        omitted.append({"name": member.name, "target": member.linkname,
                        "reason": "unused EDK2 host X11 include symlink"})
        return None
    return tarfile.data_filter(member, destination)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()
    assert 1 <= a.jobs <= 8
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    logs = out / "logs"
    logs.mkdir()
    binaries = out / "emulators"
    binaries.mkdir()
    rec = {"schema": "heptakernel.qemu-rf-build.v1", "status": "FAIL",
           "release_url": URL, "release_sha256": ARCHIVE_SHA,
           "builder_sha256": sha(Path(__file__)), "commands": [],
           "emulators": {}, "omitted_archive_members": [],
           "kernel_contract_changed": False}

    def run(command, cwd, name):
        command = [str(x) for x in command]
        row = {"command": command, "cwd": str(cwd), "log": str(logs / name)}
        rec["commands"].append(row)
        start = time.monotonic()
        with (logs / name).open("wb") as log:
            p = subprocess.run(command, cwd=cwd, stdout=log,
                               stderr=subprocess.STDOUT, timeout=2400)
        row.update(exit=p.returncode, seconds=time.monotonic() - start,
                   log_sha256=sha(logs / name))
        if p.returncode:
            print((logs / name).read_text(errors="replace")[-16000:], flush=True)
            raise RuntimeError(row)

    try:
        archive = out / "qemu-10.0.13.tar.xz"
        with urllib.request.urlopen(URL, timeout=180) as response, archive.open("wb") as f:
            shutil.copyfileobj(response, f)
        assert sha(archive) == ARCHIVE_SHA
        with tarfile.open(archive) as f:
            f.extractall(out, filter=lambda member, destination:
                         release_member_filter(member, destination,
                                               rec["omitted_archive_members"]))
        assert len(rec["omitted_archive_members"]) == 1
        source = out / "qemu-10.0.13"
        helper = source / "target/i386/tcg/seg_helper.c"
        assert sha(helper) == HELPER_SHA
        original = helper.read_bytes()
        assert original.count(OLD) == 2
        fixed = original.replace(OLD, FIXED)
        mutant = original.replace(OLD, MUTANT)
        patch = "".join(difflib.unified_diff(original.decode().splitlines(True),
                    fixed.decode().splitlines(True),
                    fromfile="a/target/i386/tcg/seg_helper.c",
                    tofile="b/target/i386/tcg/seg_helper.c"))
        (out / "external-interrupt-rf.patch").write_text(patch)
        build = out / "build"
        build.mkdir()
        configure = [source / "configure", "--target-list=x86_64-softmmu",
                     "--without-default-features", "--enable-tcg", "--enable-system",
                     "--disable-user", "--disable-docs", "--disable-guest-agent",
                     "--disable-tools", "--disable-debug-info", "--disable-werror"]
        run(configure, build, "configure.log")
        for name, subject in (("stock", original), ("fixed", fixed), ("no-fault-rf", mutant)):
            helper.write_bytes(subject)
            run(["ninja", "-j", a.jobs, "qemu-system-x86_64"], build, name + ".log")
            assert helper.read_bytes() == subject
            dest = binaries / ("qemu-system-x86_64-" + name)
            shutil.copy2(build / "qemu-system-x86_64", dest)
            rec["emulators"][name] = {"path": str(dest), "sha256": sha(dest),
                    "seg_helper_sha256": sha(helper),
                    "version": subprocess.check_output([dest, "--version"], text=True).splitlines()[0]}
        assert len({v["sha256"] for v in rec["emulators"].values()}) == 3
        assert sha(archive) == ARCHIVE_SHA and sha(Path(__file__)) == rec["builder_sha256"]
        rec.update(status="PASS", firmware=str(source / "pc-bios"),
                   patch_sha256=sha(out / "external-interrupt-rf.patch"))
    except Exception as error:
        rec["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        (out / "build-report.json").write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": rec["status"], "output": str(out)}))


if __name__ == "__main__":
    main()
