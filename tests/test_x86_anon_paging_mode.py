#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real CPU mode admission for the HIA anonymous-page publisher.

The historical source is reconstructed byte-for-byte and checked against its
recorded hash. Both native objects run in actual four/five-level QEMU guests.
The independent assembly fixture only supplies CPU state and observes bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler
from test_pmm_multi_arena import compile_hia, text_bytes
from test_pmm_multi_arena_qemu import symbol
from test_pinned_linux_open_order import QEMU_SHA256

SOURCE = ROOT / "src/x86_guest_anon_publish.hepta"
FIXTURE = ROOT / "tests/fixtures/x86_anon_paging_mode.S"
LINKER = ROOT / "tests/fixtures/x86_apic_self_ipi.ld"
PARENT_SHA = "dc4dda35e84d420600077ffec1091e47844e305be16b7a464bef3eda02f15e19"
CASES = {
    "four-level": (None, 0, 0, 0),
    "write-protection-off": ("MODE_NO_WP", 6, 0, 0),
    "pcid-zero": ("MODE_PCID", 6, 0, 0x20000),
    "five-level": ("MODE_LA57", 6, 0, 0x1000),
    "global-pages-enabled": ("MODE_PGE", 0, 0, 0x80),
    "smep-smap-global": ("MODE_OTHER", 0, 0, 0x300080),
    "nx-disabled": ("MODE_NO_NXE", 6, 6, 0),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(command):
    return subprocess.run([str(x) for x in command], capture_output=True,
                          check=True, timeout=30, env={**os.environ, "LC_ALL": "C"}).stdout


def historical_source(source):
    text = source.decode()
    old = "branch f0__start__quiet modes("
    assert text.count(old) == 1
    text = text.replace(old, "branch f0__start__quiet geometry(")
    text, removed_block = re.subn(r"^block modes\([^\n]*\)\n.*?(?=^block geometry\()",
                                 "", text, flags=re.M | re.S)
    text, removed_helper = re.subn(r"^fn paging_mode\(\).*?^end\n", "", text,
                                  flags=re.M | re.S)
    assert removed_block == removed_helper == 1
    result = text.encode()
    assert sha(result) == PARENT_SHA, "Historical source reconstruction changed"
    return result


def observe(raw, case, subject):
    assert len(raw) == 136 + 2 * 7 * 4096 and raw[:8] == b"HKMODE01"
    result, cr0, cr3, cr4, efer, flags, after0, after3, after4, *pages = (
        struct.unpack_from("<16Q", raw, 8))
    macro, expected, parent_expected, extra_cr4 = CASES[case]
    wanted = parent_expected if subject == "historical" else expected
    assert result == wanted, (case, subject, result, wanted)
    assert flags & 0x600 == 0
    assert cr0 & 0x80000001 == 0x80000001
    assert bool(cr0 & 0x10000) == (macro != "MODE_NO_WP")
    assert cr4 == 0x20 | extra_cr4
    assert efer & 0xd00 == (0x500 if macro == "MODE_NO_NXE" else 0xd00)
    assert (after0, after3, after4) == (cr0, cr3, cr4)
    assert cr3 == pages[0] and len(set(pages)) == 7
    assert all(4096 <= page < 0x400000 and page % 4096 == 0 for page in pages)
    assert pages == list(range(pages[0], pages[0] + 7 * 4096, 4096))
    before = list(struct.unpack_from("<3584Q", raw, 136))
    after = list(struct.unpack_from("<3584Q", raw, 136 + 7 * 4096))
    # Independent page walk geometry: LA57 has one additional identity level.
    assert before[0] & ~0x60 == pages[1] | 7
    assert before[512] & ~0x60 == pages[2] | 3
    assert before[513] & ~0x60 == pages[3] | 7
    if macro == "MODE_LA57":
        assert before[1024] & ~0x60 == pages[6] | 3
        assert before[3072] & ~0x60 == 0x83
    else:
        assert before[1024] & ~0x60 == 0x83
    assert before[1536] == pages[4] | 7
    expected_tables = before[:]
    if result == 0:
        expected_tables[1536] = pages[5] | 7
    for index, (actual, expected_word) in enumerate(zip(after, expected_tables)):
        # Only hardware-maintained A/D bits in active upper/identity tables
        # may change. Both complete leaf tables and the publication PD remain
        # exact, including every unused entry.
        mask = ~0x60 if index < 1536 or index >= 3072 else -1
        assert actual & mask == expected_word & mask, (case, subject, index,
                                                       actual, expected_word)
    changed = before[1536] != after[1536]
    assert changed == (result == 0)
    return dict(result=result, cr0=cr0, cr3=cr3, cr4=cr4, efer=efer,
                parent_before=before[1536], parent_after=after[1536],
                mapping_published=changed, table_bytes_observed=2 * 7 * 4096,
                complete_table_comparison=True,
                historical_counterexample=subject == "historical" and expected != parent_expected,
                before_sha256=sha(raw[136:136 + 7 * 4096]),
                after_sha256=sha(raw[136 + 7 * 4096:]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "qemu", "qemu-binary", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler_dir.resolve() / "compiler-rebuilt-2"
    identities = validate_compiler(args.compiler_dir.resolve())
    assert sha(args.qemu_binary.read_bytes()) == QEMU_SHA256
    inputs = (SOURCE, FIXTURE, LINKER, Path(__file__).resolve(),
              ROOT / "compatibility/hia-kernel-toolchain-lock.json",
              ROOT / "tools/bootstrap_hia_kernel.py",
              ROOT / "tests/test_pmm_multi_arena.py",
              ROOT / "tests/test_pmm_multi_arena_qemu.py",
              ROOT / "tests/test_pinned_linux_open_order.py",
              ROOT / "tools/anon_paging_mode.mk")
    frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs}
    for path in inputs:
        target = out / "inputs" / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    launcher_sha = sha(args.qemu.read_bytes())
    report = dict(schema="heptakernel.anon-paging-mode.v1", status="FAIL",
                  full_linux_acceptance="HOLD", source_inputs=frozen,
                  compiler=identities, qemu_sha256=QEMU_SHA256,
                  qemu_launcher_sha256=launcher_sha,
                  qemu_version=run([args.qemu, "--version"]).decode(),
                  objects={}, cases=[])
    def save():
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    try:
        source = SOURCE.read_bytes()
        objects = {}
        for name, text in (("current", source), ("historical", historical_source(source))):
            (out / (name + ".hepta")).write_bytes(text)
            first, second = (compile_hia(compiler, text) for _ in range(2))
            assert first == second
            obj, linked = out / (name + ".o"), out / (name + "-link.o")
            obj.write_bytes(first)
            assert not run(["nm", "-u", obj]).strip()
            assert b"There are no relocations" in run(["readelf", "-Wr", obj])
            run(["objcopy", "--redefine-sym=f0=hia_anon_publish", obj, linked])
            assert text_bytes(obj) == text_bytes(linked)
            objects[name] = linked
            report["objects"][name] = dict(source_sha256=sha(text), object_sha256=sha(first),
                                            text_sha256=sha(text_bytes(obj)), empty_path_rebuilds=2)
        for case, (macro, _, _, _) in CASES.items():
            directory = out / case
            directory.mkdir()
            observer = directory / "observer.o"
            run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie",
                 *(["-D" + macro] if macro else []), FIXTURE, "-o", observer])
            for name, obj in objects.items():
                guest, image = directory / (name + ".elf"), directory / (name + "32.elf")
                run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
                     "-T", LINKER, "-o", guest, observer, obj])
                run(["objcopy", "-O", "elf32-i386", guest, image])
                sections = run(["objdump", "-h", guest]).decode().splitlines()
                base = int(next(row.split()[3] for row in sections
                                if len(row.split()) >= 6 and row.split()[1] == ".text"), 16)
                offset = symbol(guest, "hia_anon_publish") - base - symbol(obj, "hia_anon_publish")
                linked_text = text_bytes(guest)
                native_text = text_bytes(obj)
                assert linked_text[offset:offset + len(native_text)] == native_text
                assert text_bytes(image) == linked_text
                for board in ("pc", "q35"):
                    command = [str(args.qemu), "-machine", board, "-cpu", "max", "-smp", "1",
                               "-m", "32M", "-accel", "tcg", "-display", "none", "-serial", "none",
                               "-monitor", "none", "-no-reboot", "-device",
                               "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "stdio",
                               "-global", "isa-debugcon.iobase=0xe9", "-kernel", str(image)]
                    process = subprocess.run(command, capture_output=True, timeout=20)
                    (directory / (name + "-" + board + ".raw")).write_bytes(process.stdout)
                    (directory / (name + "-" + board + ".stderr")).write_bytes(process.stderr)
                    assert process.returncode == 33 and not process.stderr, (
                        case, name, board, process.returncode, process.stderr.decode())
                    row = dict(case=case, subject=name, board=board, status="PASS", command=command,
                               image_sha256=sha(image.read_bytes()), raw_sha256=sha(process.stdout),
                               **observe(process.stdout, case, name))
                    report["cases"].append(row)
                    save()
                    print(json.dumps({k: row[k] for k in ("case", "subject", "board", "result")}), flush=True)
        assert {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs} == frozen
        assert validate_compiler(args.compiler_dir.resolve()) == identities
        assert sha(args.qemu_binary.read_bytes()) == QEMU_SHA256
        assert sha(args.qemu.read_bytes()) == launcher_sha
        report["inputs_reread_unchanged"] = True
        report["historical_counterexamples"] = sum(row["historical_counterexample"] for row in report["cases"])
        assert report["historical_counterexamples"] == 6
        report["status"] = "PASS"
    finally:
        save()


if __name__ == "__main__":
    main()
