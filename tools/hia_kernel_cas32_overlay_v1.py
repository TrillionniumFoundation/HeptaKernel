"""Author an isolated native CAS32 compiler profile without changing the kernel lock.

The wire ABI deliberately remains u64 for address, expected, desired and result.
Only low 32-bit expected/desired values participate. The target instruction is a
real dword LOCK CMPXCHG; the returned observed value is explicitly zero extended.
Raw-address ownership is a caller obligation, not a borrowed-buffer proof.
"""
from __future__ import annotations

from unittest.mock import patch

PROFILE = "hepta.hia.program.kcas32.v1"
WORD = "x86.atomic.cmpxchg32"
PROFILE_TAG = 32
EFFECTS = ("privilege", "atomic", "read", "write", "trap")
GUARD_HEX = "f6c20374020f0b"
OPCODE_HEX = "f00fb10a"
NORMALIZE_HEX = "89c0"
UPSTREAM_COMMIT = "565ee9bb13c06e6aaf748611747617379b76c4c2"
BASELINE_BYTES = 595180
BASELINE_SHA256 = "9f4133795f113033bd5fd2ad7ed331989c2aafb7be7ff7fefb0ec53850e3baa6"


def extend_source(source, replace_once):
    old = """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)"""
    new = """        if get(w, 8) == @hepta.hia.program.kcas32.v1@:
            put(w, 200, 32)
            expect(s, w, @hepta.hia.program.kcas32.v1@)
        else:
            if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
                put(w, 200, 1)
                expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
            else:
                expect(s, w, @hepta.hia.program.v8@)"""
    source = replace_once(source, old, new)
    for offset in (232, 640):
        source = replace_once(
            source, f"        if get(w, 200) == 1 and get(w, {offset}) != 1:",
            f"        if (get(w, 200) == 1 or get(w, 200) == 32) and get(w, {offset}) != 1:")
    source = replace_once(source,
        """        if token == @privilege@ or token == @atomic@:
            if get(w, 200) != 1:""",
        """        if token == @privilege@ or token == @atomic@:
            if get(w, 200) != 1 and get(w, 200) != 32:""")
    # Tags 2..8 remain the original terminal IRQ profiles. This ordinary
    # scalar-returning profile must not inherit their global terminal shape.
    source = replace_once(source, "        if get(w, 200) >= 2:",
                          "        if get(w, 200) >= 2 and get(w, 200) != 32:")
    source = replace_once(source, "    if get(w, 200) >= 2 and code != @user@:",
                          "    if get(w, 200) >= 2 and get(w, 200) != 32 and code != @user@:")
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.atomic.cmpxchg32@:
        return 62""")
    anchor = """    if op == @x86.atomic.cmpxchg64@:
        if get(w, 200) != 1 or n != 3"""
    source = replace_once(source, anchor,
        """    if op == @x86.atomic.cmpxchg32@:
        return cas32_instruction(s, o, w, n, at, bt, t, v, a, b)
""" + anchor)
    return source + LOWERING


LOWERING = r'''
def cas32_instruction(s:readbuf, o:mutbuf, w:mutbuf, n:u64, at:u64, bt:u64, t:u64, v:u64, a:u64, b:u64) -> u64:
    if get(w, 200) != 32 or n != 3 or at != 1 or bt != 1 or t != 1 or get(w, 288) != 1:
        return fail(w, 65)
    c = get(w, ARGS + 16)
    if variable(w, c) != 1:
        return fail(w, 65)
    expect(s, w, 10)
    define(w, v, t)
    if get(w, 40) != 0:
        return 0
    # Raw coherent WB RAM: caller supplies a live writable aligned 4-byte
    # object. No target byte is read before this alignment guard.
    load_var(o, w, 2, a, 0)
    emit(o, w, 0xf6)
    emit(o, w, 0xc2)
    emit(o, w, 3)
    emit(o, w, 0x74)
    emit(o, w, 2)
    emit(o, w, 0x0f)
    emit(o, w, 0x0b)
    load_var(o, w, 0, b, 0)
    load_var(o, w, 1, c, 0)
    # LOCK CMPXCHG %ecx,(%rdx): no REX.W, no target qword access.
    emit(o, w, 0xf0)
    emit(o, w, 0x0f)
    emit(o, w, 0xb1)
    emit(o, w, 0x0a)
    # The successful cmpxchgl path need not replace RAX. Explicit mov eax,eax
    # removes a caller-supplied expected high half on BOTH comparison paths.
    normalize(o, w, 3)
    store_var(o, w, v, 0)
    return 0
'''


def pack_literal_emits(source):
    """Pack consecutive literal output-byte calls through the existing helper.

    Each admitted run uses the same o/w variables and lexical indentation.
    Only complete expression statements are replaced. Existing emit_bytes
    preserves the per-byte prefix and counter when output capacity traps.
    """
    import re
    lines = source.splitlines(keepends=True)
    number = r"(0[xX][0-9a-fA-F]+|[0-9]+)"
    simple = re.compile(r"^( +)(emit|emit4|emit8)\(o, w, " + number + r"\)\n$")
    bulk = re.compile(r"^( +)emit_bytes\(o, w, " + number + r", " + number + r"\)\n$")

    def decode(line):
        match = simple.fullmatch(line)
        if match:
            indent, name, value = match.groups()
            value = int(value, 0)
            width = {"emit": 1, "emit4": 4, "emit8": 8}[name]
            if not 0 <= value < (1 << 64) or (name == "emit" and value > 255):
                return None
            return indent, value.to_bytes(8, "little")[:width]
        match = bulk.fullmatch(line)
        if match:
            indent, value, width = match.groups()
            value, width = int(value, 0), int(width, 0)
            if 0 <= value < (1 << 64) and 1 <= width <= 8:
                return indent, value.to_bytes(8, "little")[:width]
        return None

    output, rewrites = [], []
    at = 0
    while at < len(lines):
        first = decode(lines[at])
        if first is None:
            output.append(lines[at]); at += 1
            continue
        stop, parts = at + 1, [first[1]]
        while stop < len(lines):
            next_value = decode(lines[stop])
            if next_value is None or next_value[0] != first[0]:
                break
            parts.append(next_value[1]); stop += 1
        combined = b"".join(parts)
        chunks = [combined[i:i + 8] for i in range(0, len(combined), 8)]
        # Do not rewrite already optimally packed runs or single calls.
        if len(chunks) >= len(parts):
            output.extend(lines[at:stop])
        else:
            replacement = "".join(
                first[0] + f"emit_bytes(o, w, {int.from_bytes(chunk, 'little')}, {len(chunk)})\n"
                for chunk in chunks)
            output.append(replacement)
            rewrites.append({"first_source_line": at + 1, "last_source_line": stop,
                             "original_calls": len(parts), "replacement_calls": len(chunks),
                             "output_bytes_hex": combined.hex(),
                             "original_source": "".join(lines[at:stop]),
                             "replacement_source": replacement})
        at = stop

    changed = "".join(output)
    # These established helpers, including the short-capacity fallback, are
    # preserved byte for byte. There is no new target-byte implementation.
    for name in ("emit", "emit4", "emit8", "emit_bytes"):
        anchor = "\ndef " + name + "("
        begin = source.index(anchor)
        end = source.find("\ndef ", begin + len(anchor))
        original = source[begin:] if end < 0 else source[begin:end]
        if changed.count(original) != 1:
            raise ValueError("literal packing changed the existing " + name + " helper")
    return changed, {"schema": "heptakernel.cas32-author-literal-emitter-packing.v1",
                     "scope": "consecutive literal o/w expression calls only",
                     "runs_packed": len(rewrites),
                     "original_calls": sum(x["original_calls"] for x in rewrites),
                     "replacement_calls": sum(x["replacement_calls"] for x in rewrites),
                     "existing_emit_helpers_unchanged": True,
                     "short_capacity_per_byte_prefix_preserved": True,
                     "capacity_limits_changed": False, "rewrites": rewrites}


def candidate_source(upstream, *, audit=None):
    """Invoke the exact pinned author with a temporary document-only overlay."""
    gen = upstream.gen
    original_document = gen.document
    saved_source = gen.SOURCE
    saved_words = dict(gen.W)

    def document(*args, **kwargs):
        words = dict(gen.W)
        for word in (PROFILE, WORD):
            if word in words or len(word) > 32:
                raise ValueError("CAS32 keyword collision or length")
            words[word] = max(words.values()) + 1
        source = extend_source(gen.SOURCE, upstream.replace_once)
        packed, trace = pack_literal_emits(source)
        with patch.multiple(gen, SOURCE=source, W=words):
            before_document, _ = original_document(*args, **kwargs)
        with patch.multiple(gen, SOURCE=packed, W=words):
            after_document, names = original_document(*args, **kwargs)
        before = upstream.render_assembly(before_document).encode()
        after = upstream.render_assembly(after_document).encode()
        trace['before_operations'] = sum(len(b['ops']) for f in before_document['functions'] for b in f['blocks'])
        trace['after_operations'] = sum(len(b['ops']) for f in after_document['functions'] for b in f['blocks'])
        if audit is not None:
            audit.update(before_source=before, after_source=after,
                         before_author_source=source.encode(), after_author_source=packed.encode(),
                         emitter_packing=trace)
        return after_document, names

    try:
        # Keep every upstream capacity unchanged. The upstream author itself
        # rejects source, function, SSA, block or instruction overflow.
        with patch.object(gen, "document", document):
            return upstream.candidate_source()
    finally:
        if gen.SOURCE != saved_source or gen.W != saved_words or gen.document is not original_document:
            raise RuntimeError("CAS32 author failed to restore upstream generator")


def program(*, profile=PROFILE, effects=EFFECTS, address="u64", expected="u64",
            desired="u64", result="u64", operation=None, module="selfhost_elf",
            exports="exports(f0)\n", return_value="v3"):
    args = f"v0:{address},v1:{expected},v2:{desired}"
    if operation is None:
        operation = f"  v3:{result} = {WORD}(v0,v1,v2)\n"
    return (f"hia-asm.v1 {profile} {module}\n" + exports +
            f"fn f0({args}) -> ({result}) effects({','.join(effects)}) entry(b0)\n"
            f"block b0({args})\n" + operation + f"  ret({return_value})\nend\n").encode("ascii")


def refusal_sources():
    """Each fixture has one explicit non-admitted contract choice."""
    bad = {
        "old-kernel-profile": program(profile="hepta.hia.program.kernel-tlb.v1"),
        "legacy-profile": program(profile="hepta.hia.program.v8", effects=()),
        "legacy-with-effects": program(profile="hepta.hia.program.v8"),
        "wrong-module-flat": program(module="selfhost"),
        "wrong-module-executable": program(module="selfhost_exec"),
        "missing-exports": program(exports=""),
        "wrong-export": program(exports="exports(f1)\n"),
        "duplicate-effect": program(effects=(*EFFECTS, "atomic")),
        "wrong-address-u32": program(address="u32"),
        "wrong-expected-u32": program(expected="u32"),
        "wrong-desired-u32": program(desired="u32"),
        "wrong-result-u32": program(result="u32"),
        "zero-operands": program(operation=f"  v3:u64 = {WORD}()\n"),
        "one-operand": program(operation=f"  v3:u64 = {WORD}(v0)\n"),
        "two-operands": program(operation=f"  v3:u64 = {WORD}(v0,v1)\n"),
        "four-operands": program(operation=f"  v3:u64 = {WORD}(v0,v1,v2,v2)\n"),
        "no-result": program(operation=f"  _ = {WORD}(v0,v1,v2)\n", return_value="v0"),
        "two-results": program(operation=f"  v3:u64,v4:u64 = {WORD}(v0,v1,v2)\n"),
        "attribute": program(operation=f'  v3:u64 = {WORD}(v0,v1,v2) {{"trust_me":true}}\n'),
        "redefined-result": program(operation=f"  v0:u64 = {WORD}(v0,v1,v2)\n", return_value="v0"),
        "wrong-opcode-64-in-new-profile": program(operation="  v3:u64 = x86.atomic.cmpxchg64(v0,v1,v2)\n"),
    }
    for effect in EFFECTS:
        bad["missing-" + effect] = program(effects=tuple(x for x in EFFECTS if x != effect))
    return bad


def multi_operation_source():
    return program(operation=(
        "  v3:u64 = x86.atomic.cmpxchg32(v0,v1,v2)\n"
        "  v4:u64 = x86.atomic.cmpxchg32(v0,v1,v2)\n"), return_value="v4")


def cas64_regression_source():
    return program(profile="hepta.hia.program.kernel-tlb.v1",
                   operation="  v3:u64 = x86.atomic.cmpxchg64(v0,v1,v2)\n")


def contract():
    return {
        "schema": "heptakernel.kernel-cas32-contract.v1",
        "status": "SOURCE_CANDIDATE_NOT_QUALIFIED",
        "profile": PROFILE, "opcode": WORD,
        "wire_abi": {"parameters": ["u64", "u64", "u64"], "result": "u64",
                     "expected_semantics": "low 32 bits", "desired_semantics": "low 32 bits",
                     "result_semantics": "observed old 32 bits, zero extended to u64"},
        "target_extent_bytes": 4, "target_alignment_bytes": 4,
        "effects": list(EFFECTS),
        "alignment_failure": "UD2 before target memory instruction",
        "target_instruction": "lock cmpxchgl %ecx,(%rdx)",
        "encoding_hex": OPCODE_HEX, "alignment_guard_hex": GUARD_HEX,
        "result_normalize_hex": NORMALIZE_HEX,
        "caller_obligations": [
            "Live writable aligned four-byte object in coherent WB RAM.",
            "Valid canonical mapped address and stable lifetime for every concurrent user.",
            "Compatible atomic access discipline; no MMIO or device memory.",
            "No overlapping incompatible width access or concurrent lifetime reuse."],
        "raw_address_region_ownership_proved": False,
        "ordinary_borrowed_buffer_verifier_extended": False,
        "hardware_memory_model_proved": False, "linux_lkmm_proved": False,
        "existing_cas64_changed": False, "existing_kernel_lock_changed": False,
        "guest_executions": 0, "runtime_integrated": False,
        "atomic32_component_qualified": False, "refcount_qualified": False,
        "full_linux_acceptance": "HOLD",
    }
