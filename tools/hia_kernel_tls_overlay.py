#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an isolated typed kernel profile with constant-zero selector operations.

This module changes no released producer, source, lock or checker. It authors
Core HIA only; a separate qualification must establish native generations,
old-object equality, ordinary ABI behavior and normal CPL0 observations.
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
import hia_kernel_buffer_overlay as buffer

PROFILE = "hepta.hia.program.kernel-tls.v1"
WORDS = ("x86.fs.selector.clear_zero", "x86.gs.inactive.clear_zero")
SECTION, MAGIC, CONTRACT = ".hia.ktls", b"HIAKTL01", 8
FLAG = 216
INSTRUCTION_CAPACITY = buffer.INSTRUCTION_CAPACITY
PINNED_PROJECT_BLOBS = {
    "tools/hia_kernel_buffer_overlay.py": "29cafe80d9ad045e5ed1e07d1bbea82246599b9d",
}
PINNED_UPSTREAM_BLOBS = {
    "tools/qualify_hia_kernel_selfhost_invlpg.py": "b11dd0d02a5b3442d151289a3fd4fda35f7fcbe6",
    "tools/generate_hia_selfhost.py": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "tools/hia_kernel_selfhost_msr.py": "fb5b548a1b45426aae870041b91dc2b273e434f8",
    "tools/hia_kernel_selfhost_idtr.py": "07f31ce79ee0844eb812015b3c6e449c5efad3df",
    "tools/hia_kernel_selfhost_iretq.py": "10c8da1ff55e13f876016e495578b918baf1e2f3",
    "tools/hia_kernel_selfhost_tr.py": "b853d5563b923107fc26e471a2c0974501ee4378",
    "tools/hia_kernel_selfhost_kernel_frame.py": "1c877753070d215408c7f58d588f58abe39e5a45",
    "tools/hia_kernel_selfhost_kernel_irq.py": "10e9cff18b718ac3fd6a2ecb053b66b9694d6fbe",
    "tools/hia_kernel_selfhost_irq_stack.py": "ee8bfad1b1626def40a4f18ca3cc472dd702d755",
}
once = buffer.once

LOWERING = r'''
def kernel_tls_zero_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, t:u64) -> u64:
    if get(w, 216) != 1 or get(w, 208) != 1 or get(w, 200) != 1:
        return fail(w, 65)
    if (n | t | get(w, 288)) != 0:
        return fail(w, 65)
    expect(s, w, 10)
    if get(w, 40) != 0:
        return 0
    # XOR EAX,EAX. The source cannot provide an arbitrary selector.
    emit(o, w, 49)
    emit(o, w, 192)
    if op == @x86.fs.selector.clear_zero@:
        # MOV FS,AX. A subsequent explicit FS_BASE write supplies its base.
        emit(o, w, 142)
        emit(o, w, 224)
    else:
        # This is one indivisible compiler lowering: no memory reference,
        # call, spill, stack mutation or generated branch inside the pair.
        # The external caller must exclude asynchronous entry/interference.
        # SWAPGS selects user GS; MOV GS,AX installs the constant null index.
        emit(o, w, 15)
        emit(o, w, 1)
        emit(o, w, 248)
        emit(o, w, 142)
        emit(o, w, 232)
        # MFENCE before the second SWAPGS, conservatively requiring atomic.
        emit(o, w, 15)
        emit(o, w, 174)
        emit(o, w, 240)
        emit(o, w, 15)
        emit(o, w, 1)
        emit(o, w, 248)
    return 0
'''


def _check(root, bindings):
    for relative, wanted in bindings.items():
        raw = (root / relative).read_bytes()
        observed = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        assert observed == wanted, (relative, observed, wanted)


def extend_source(source):
    assert not re.search(r"\b(?:get|put|byte|store|state_get32|state_put32)\(w,\s*216\b", source)
    assert source.count("        fill_range(w, 0, 256, 0)\n") == 1
    assert "\ndef kernel_tls_zero_instruction(" not in source
    source = once(source, "        put(w, 208, 0)\n",
                  "        put(w, 216, 0)\n        put(w, 208, 0)\n")
    source = once(source,
        "        if get(w, 8) == @hepta.hia.program.kernel-buf.v1@:\n",
        "        if get(w, 8) == @hepta.hia.program.kernel-buf.v1@ or get(w, 8) == @hepta.hia.program.kernel-tls.v1@:\n")
    source = once(source,
        "            expect(s, w, @hepta.hia.program.kernel-buf.v1@)\n",
        """            if get(w, 8) == @hepta.hia.program.kernel-tls.v1@:
                put(w, 216, 1)
                expect(s, w, @hepta.hia.program.kernel-tls.v1@)
            else:
                expect(s, w, @hepta.hia.program.kernel-buf.v1@)
""")
    source = once(source, "def instruction_effects(op:u64) -> u64:\n",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.fs.selector.clear_zero@:
        return 24
    if op == @x86.gs.inactive.clear_zero@:
        return 56
""")
    source = once(source,
        "    if (op >= @x86.cr0.read@ and op <= @x86.rflags.read@) or op == @x86.fs.selector.read@ or op == @x86.gs.selector.read@:\n",
        """    if op == @x86.fs.selector.clear_zero@ or op == @x86.gs.inactive.clear_zero@:
        return kernel_tls_zero_instruction(s, o, w, op, n, t)
    if (op >= @x86.cr0.read@ and op <= @x86.rflags.read@) or op == @x86.fs.selector.read@ or op == @x86.gs.selector.read@:
""")
    # Preserve the original .hia.kbuf names byte-for-byte when FLAG is zero.
    old_names = buffer.SECTION_NAMES + buffer.SECTION.encode() + b"\0"
    new_names = buffer.SECTION_NAMES + SECTION.encode() + b"\0"
    assert len(old_names) == len(new_names) == 70
    old_body = "".join("    " + line for line in buffer._emissions(old_names).splitlines(keepends=True))
    new_body = "        if get(w, 216) == 1:\n"
    new_body += "".join("        " + line for line in buffer._emissions(new_names).splitlines(keepends=True))
    new_body += "        else:\n"
    new_body += "".join("    " + line for line in old_body.splitlines(keepends=True))
    source = once(source, old_body, new_body)
    original = buffer._function(source, "kernel_buffer_metadata")
    replacement = once(original,
        f"    emit8(o, w, {int.from_bytes(buffer.MAGIC, 'little')})\n",
        f"""    if get(w, 216) == 1:
        emit8(o, w, {int.from_bytes(MAGIC, 'little')})
    else:
        emit8(o, w, {int.from_bytes(buffer.MAGIC, 'little')})
""")
    source = once(source, original, replacement)
    original = buffer._function(source, "kernel_buffer_abi_record")
    replacement = once(original,
        "    emit8(o, w, calls)\n    emit8(o, w, 7)\n",
        """    emit8(o, w, calls)
    if get(w, 216) == 1:
        emit8(o, w, 8)
    else:
        emit8(o, w, 7)
""")
    source = once(source, original, replacement)
    return source + LOWERING


def candidate_source(upstream):
    _check(ROOT, PINNED_PROJECT_BLOBS)
    _check(upstream.ROOT, PINNED_UPSTREAM_BLOBS)
    gen = upstream.gen
    original_document = gen.document

    def document(*args, **kwargs):
        words = dict(gen.W)
        assert buffer.PROFILE in words
        for token in (PROFILE, *WORDS):
            assert token not in words and len(token) <= 32
            words[token] = max(words.values()) + 1
        source = extend_source(gen.SOURCE)
        with patch.multiple(gen, SOURCE=source, W=words):
            return original_document(*args, **kwargs)

    # The old author keeps its 2 MiB workspace, 192 functions, 2048 blocks,
    # 11000 instructions, 16000 relocations and 1 MiB source/output bounds.
    with patch.object(gen, "document", document):
        return buffer.candidate_source(upstream)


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
    report = dict(schema="heptakernel.kernel-tls-authoring.v1", status="AUTHORED",
        profile=PROFILE, section=SECTION, magic=MAGIC.decode(), contract=CONTRACT,
        **shape, source_bytes=len(wire), source_sha256=hashlib.sha256(wire).hexdigest(),
        seed_sha256=hashlib.sha256(seed).hexdigest(),
        private_flag_word=FLAG, old_mode_words=[200, 208],
        operations={WORDS[0]: dict(parameters=[], result="void", effects=24),
                    WORDS[1]: dict(parameters=[], result="void", effects=56)},
        pinned_project_blobs=PINNED_PROJECT_BLOBS,
        pinned_upstream_blobs=PINNED_UPSTREAM_BLOBS,
        native_compiler_generations=0, native_subject_calls=0, guest_executions=0,
        original_production_locks_changed=False, capacities_changed=False,
        old_object_byte_equality_observed=False, native_prelink_gate=False,
        asynchronous_or_task_authority_proved=False, runtime_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "candidate-core.hepta").write_bytes(wire)
    (args.output / "candidate-seed.hepta").write_bytes(seed)
    (args.output / "authoring-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
