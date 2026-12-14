#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate kernel profile with typed buffer exports.

This file authors HIA source only. It does not compile, link or execute subjects.
The old kernel-seg and Core paths retain their existing emitted object formats.
The new export-only metadata is a distinct structural contract, not an ordinary
native prelink gate and not physical or task authority.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hia_kernel_segments_overlay as segments
import hia_link_views_overlay as views

PROFILE = "hepta.hia.program.kernel-buf.v1"
SECTION = ".hia.kbuf"
MAGIC = b"HIAKBF01"
CONTRACT = 7
FLAG = 208
INSTRUCTION_CAPACITY = segments.INSTRUCTION_CAPACITY
VIEW_HELPERS = ("view_parameter", "view_signature",
                "view_from_register", "view_export_wrapper")
SECTION_NAMES = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
PINNED_BLOBS = {
    "tools/hia_kernel_segments_overlay.py": "bb6f50d3945e1f2e98299c7b6632a0501f57e430",
    "tools/hia_link_views_overlay.py": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
    "tools/hia_link_scalar_overlay.py": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
}
once = views.once


def _function(source, name):
    marker = "\ndef " + name + "("
    assert source.count(marker) == 1, name
    begin = source.index(marker) + 1
    end = source.find("\ndef ", begin)
    return source[begin:] if end < 0 else source[begin:end]


def _emissions(raw):
    return "\n".join(
        f"    emit_bytes(o, w, {int.from_bytes(raw[i:i+8], 'little')}, {len(raw[i:i+8])})"
        for i in range(0, len(raw), 8)) + "\n"


def reused_helpers():
    """Return exact existing HIA authoring bodies and their byte identities."""
    selected = {name: _function(views.HELPERS, name) for name in VIEW_HELPERS}
    selected["link_abi_record"] = _function(views.scalar.HELPERS, "link_abi_record")
    bindings = {
        name: dict(bytes=len(body.encode()), sha256=hashlib.sha256(body.encode()).hexdigest())
        for name, body in selected.items()
    }
    return selected, bindings


def _check_inputs():
    for relative, expected in PINNED_BLOBS.items():
        raw = (ROOT / relative).read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        assert actual == expected, (relative, actual, expected)


def extend_source(source, export_base):
    """Add one mode while leaving the predecessor instruction emitters intact."""
    # FLAG lies in the existing full 0..255 clear, before every semantic pass.
    # Refuse reuse rather than borrowing an already occupied private state word.
    assert not re.search(r"\b(?:get|put|byte|store|state_get32|state_put32)\(w,\s*208\b", source)
    assert source.count("        fill_range(w, 0, 256, 0)\n") == 1
    helpers, _ = reused_helpers()
    for name in (*VIEW_HELPERS, "kernel_buffer_abi_record", "kernel_buffer_metadata"):
        assert "\ndef " + name + "(" not in source
    previous = """        if get(w, 8) == @hepta.hia.program.kernel-seg.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-seg.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)
"""
    replacement = f"""        put(w, {FLAG}, 0)
        if get(w, 8) == @{PROFILE}@:
            put(w, {FLAG}, 1)
            put(w, 200, 1)
            expect(s, w, @{PROFILE}@)
        else:
""" + "".join("    " + line for line in previous.splitlines(keepends=True))
    source = once(source, previous, replacement)
    # The old kernel gate already requires selfhost_elf and explicit exports.
    # Its raw IRET/IRQ entries change mode 200 to 2..8; no such special calling
    # convention is represented by this normal SysV typed-buffer contract.
    # A scheduled chain destructor emits its allocator imports only after
    # validate_exports. Refuse that pending dependency as well as imports
    # already counted; no destructor or subject needs to be executed here.
    source = once(source, "def validate_exports(s:readbuf, w:mutbuf) -> u64:\n",
                  f"""def validate_exports(s:readbuf, w:mutbuf) -> u64:
    if get(w, {FLAG}) == 1:
        if get(w, 200) != 1 or get(w, 344) != 0 or get(w, 360) != 0:
            return fail(w, 68)
""")
    previous = """        j = 0
        while j < get(w, fb + 24):
            if scalar_type(get(w, fb + 48 + j * 8)) == 0 or get(w, fb + 48 + j * 8) == 16:
                return fail(w, 68)
            j = j + 1
"""
    replacement = f"""        if get(w, {FLAG}) == 1:
            if (get(w, fb + 176) & 1) != 0:
                return fail(w, 68)
            view_signature(w, fb + 48, get(w, fb + 24))
        else:
""" + "".join("    " + line for line in previous.splitlines(keepends=True))
    source = once(source, previous, replacement)
    source = once(source, "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:\n",
                  f"""def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:
    if get(w, {FLAG}) == 1:
        return view_export_wrapper(o, w, record)
""")
    # Retain exports_finish's text, symbol and empty relocation production.
    # Only the new mode adds a name, metadata bytes and the eighth section.
    original_finish = _function(source, "exports_finish")
    finish = original_finish
    new_names = SECTION_NAMES + SECTION.encode() + b"\0"
    assert len(SECTION_NAMES) == new_names.index(SECTION.encode()) == 60
    previous = _emissions(SECTION_NAMES)
    replacement = f"    names_size = {len(SECTION_NAMES)}\n    if get(w, {FLAG}) == 1:\n"
    replacement += f"        names_size = {len(new_names)}\n"
    replacement += "".join("    " + line for line in _emissions(new_names).splitlines(keepends=True))
    replacement += "    else:\n"
    replacement += "".join("    " + line for line in previous.splitlines(keepends=True))
    finish = once(finish, previous, replacement)
    finish = once(finish, "    owned_elf_relocations(o, w)\n", f"""    owned_elf_relocations(o, w)
    abi = 0
    if get(w, {FLAG}) == 1:
        abi = kernel_buffer_metadata(s, o, w)
""")
    finish = once(finish, "        write4(o, 60, 262151)\n", f"""        if get(w, {FLAG}) == 1:
            write4(o, 60, 262152)
        else:
            write4(o, 60, 262151)
""")
    finish = once(finish,
                  "    elf_section(o, w, 12884901911, 0, names, 60, 0, 1, 0)\n",
                  "    elf_section(o, w, 12884901911, 0, names, names_size, 0, 1, 0)\n")
    finish = once(finish,
                  "    elf_section(o, w, 4294967329, 0, names + 60, 0, 0, 1, 0)\n",
                  "    elf_section(o, w, 4294967329, 0, names + names_size, 0, 0, 1, 0)\n")
    previous = "    elf_section(o, w, 17179869233, 0, relocs, get(w, 344) * 24, 4294967298, 8, 24)\n"
    finish = once(finish, previous, previous + f"""    if get(w, {FLAG}) == 1:
        elf_section(o, w, 4294967356, 0, abi, 32 + count * 320, 0, 8, 0)
""")
    source = once(source, original_finish, finish)
    # The existing 320-byte layout is unchanged. The only helper changes are
    # the private authoring function name and the final distinct contract id.
    record = helpers["link_abi_record"].replace(
        "def link_abi_record(", "def kernel_buffer_abi_record(", 1)
    record = once(record, "    emit8(o, w, calls)\n    emit8(o, w, 0)\n",
                  f"    emit8(o, w, calls)\n    emit8(o, w, {CONTRACT})\n")
    metadata = f"""
def kernel_buffer_metadata(s:readbuf, o:mutbuf, w:mutbuf) -> u64:
    abi = get(w, 56)
    count = get(w, 648)
    emit8(o, w, {int.from_bytes(MAGIC, 'little')})
    emit8(o, w, 1)
    emit8(o, w, count)
    emit8(o, w, 320)
    i = 0
    while i < count:
        kernel_buffer_abi_record(s, o, w, 2, {export_base} + i * 48, i + 2)
        i = i + 1
    return abi
"""
    source += "\n" + "\n".join(helpers[name] for name in VIEW_HELPERS)
    source += "\n" + record + metadata
    return source


def candidate_source(upstream):
    """Return candidate HIA bytes and measured authoring shape; do not compile."""
    _check_inputs()
    gen = upstream.gen
    original_document = gen.document
    # Use the same capacity scope for the preliminary layout and the actual
    # kernel-seg author. At the fixed upstream pin, instruction count changes
    # only the relocation-bound assertion, not table offsets; sharing the scope
    # makes that obligation explicit instead of relying on the current formula.
    with patch.object(upstream, "CANDIDATE_INSTRUCTIONS", INSTRUCTION_CAPACITY):
        _, names, _, _ = upstream.candidate_layout()
        export_base = names[1010448]

        def document(*args, **kwargs):
            # segments.candidate_source calls this only after assembling all original
            # kernel operations and both selector reads, with stable old token ids.
            words = dict(gen.W)
            assert segments.PROFILE in words and PROFILE not in words and len(PROFILE) <= 32
            words[PROFILE] = max(words.values()) + 1
            text = extend_source(gen.SOURCE, export_base)
            with patch.multiple(gen, SOURCE=text, W=words):
                return original_document(*args, **kwargs)

        with patch.object(gen, "document", document):
            return segments.candidate_source(upstream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.upstream.resolve()))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    wire, shape = candidate_source(upstream)
    assert wire.startswith(upstream.HEADER)
    seed = wire.replace(upstream.HEADER,
                        upstream.HEADER.replace(b"selfhost\n", b"selfhost_exec\n"), 1)
    # No new compiler-mode token is needed: the retained Core path self-builds.
    _, bindings = reused_helpers()
    report = dict(schema="heptakernel.kernel-buffer-authoring.v1", status="AUTHORED",
                  profile=PROFILE, section=SECTION, magic=MAGIC.decode(), contract=CONTRACT,
                  **shape, source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
                  seed_sha256=hashlib.sha256(seed).hexdigest(), reused_helpers=bindings,
                  pinned_input_blobs=PINNED_BLOBS, private_flag_word=FLAG,
                  native_compiler_generations=0, native_subject_calls=0, guest_executions=0,
                  native_prelink_gate=False, physical_ownership_proved=False,
                  runtime_qualified=False, old_production_locks_changed=False)
    # candidate_source already enforces every old layout/capacity gate.
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "candidate-core.hepta").write_bytes(wire)
    (args.output / "candidate-seed.hepta").write_bytes(seed)
    (args.output / "authoring-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
