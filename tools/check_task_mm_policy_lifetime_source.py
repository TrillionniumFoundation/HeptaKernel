#!/usr/bin/env python3
"""Independent byte oracle for the three frozen MM metadata lifecycle entries.

HIA is only parsed/interpreted by the fixed bounded Python model. This driver
does not call a native subject, compiler, linker, prelink gate, library or guest.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import types


MODEL_PIN = {"bytes": 44786,
             "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
             "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"}
ORACLE_PIN = {"bytes": 19422,
              "sha256": "6a2bf6bc8fd04afbbd085972e5153ef92f088d8b4ac1e5a5892aa478e81271ba",
              "git_blob": "595e7d86152a18ba4cf63792ba8a0ac47469399e"}
SOURCE_PINS = {
    "src/task_mm_policy_lifetime.hepta": {
        "bytes": 45999, "sha256": "9d28b7565d246945355a14868d102bd81ca817feb31fd1511843ad0be40a0739",
        "git_blob": "3dbe4f55c5d70bc014ba256d9266e6fd17defb9b"},
    "compatibility/task-mm-policy-lifetime-abi.json": {
        "bytes": 17596, "sha256": "f55ca51533002c14be1c6b7ad06be632a959af4e0b845824e48455da5b2fb8b8",
        "git_blob": "82720d408b94dd9a54ac50dc775bc2f4310383af"},
    "compatibility/task-mm-policy-lifetime-static-proof.json": {
        "bytes": 22834, "sha256": "c71a6ff2efda2ccbd97d88ba4ea3238a194ecc908029069f5827f7ca3c988921",
        "git_blob": "add9e164b94d2764163e53ebad4476ce8dd2199b"},
    "tools/author_task_mm_policy_lifetime.py": {
        "bytes": 67864, "sha256": "17b2e4146e06836d8c2ca223668d9fc9159788940bb55d06f9910566c9103e50",
        "git_blob": "f1ee74b268d4e0252c5ae0fc27791501f2ddf5e1"},
    "docs/task-mm-policy-lifetime.md": {
        "bytes": 11252, "sha256": "1c8995ce8de9fc8b56c11937dbbfe546f9891d2475b1f310a13c3a86aa3ffa16",
        "git_blob": "dd58d674054060a586e5003ddfee9177e72c5b8a"},
}
EXPORTS = {"init": "native_task_mm_policy_init", "replace": "native_task_mm_policy_replace",
           "invalidate": "native_task_mm_policy_invalidate"}
SIGNATURES = {"init": ("readbuf", "mutbuf"), "replace": ("readbuf", "readbuf", "mutbuf"),
              "invalidate": ("readbuf", "mutbuf")}
SHAPES = {"init": (320, 352), "replace": (320, 352, 352), "invalidate": (352, 352)}
MAX_U64 = (1 << 64) - 1
LEDGER_MAGIC = int.from_bytes(b"HIATL001", "little")
RECORD_MAGIC = int.from_bytes(b"HIAMPL01", "little")
PREFIX, SUFFIX = bytes(range(17)), bytes(range(201, 224))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def load_analysis(path, expected, name):
    raw = path.read_bytes()
    require(identity(raw) == expected and name not in sys.modules, "fixed analysis input differs")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        # These are fixed, verified Python analysis bytes. HIA never reaches this path.
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    require(path.read_bytes() == raw, "analysis bytes changed during load")
    return module, raw


def words(values):
    return struct.pack("<" + "Q" * len(values), *values)


def word_values(raw):
    require(len(raw) % 8 == 0, "word oracle shape")
    return struct.unpack("<" + "Q" * (len(raw) // 8), raw)


def change_word(raw, index, value):
    changed = list(word_values(raw))
    changed[index] = value
    return words(changed)


def change_byte(raw, index, mask=1):
    changed = bytearray(raw)
    changed[index] ^= mask
    return bytes(changed)


def live_ledger(*, epoch=42, parent=11, parent_incarnation=12, child=23, child_incarnation=24):
    return words((LEDGER_MAGIC, 1, epoch, parent, parent_incarnation, parent,
                  child, child_incarnation, parent, parent_incarnation, 1, 0, 0, 0, child, 0))


def ledger_is_live(raw):
    if len(raw) != 128:
        return False
    (magic, version, epoch, parent, parent_incarnation, parent_tgid,
     child, child_incarnation, child_parent, child_parent_incarnation,
     state, wait_status, event_epoch, consumed_epoch, child_tgid, terminal_kind) = word_values(raw)
    return (magic == LEDGER_MAGIC and version == 1 and epoch > 0
            and 1 <= parent <= 0x7FFFFFFF and parent_incarnation > 0 and parent_tgid == parent
            and 1 <= child <= 0x7FFFFFFF and child != parent and child_incarnation > 0
            and child_parent == parent and child_parent_incarnation == parent_incarnation
            and child_tgid == child and state == 1
            and wait_status == event_epoch == consumed_epoch == terminal_kind == 0)


def record_bytes(proposed, generation=7, state=1):
    require(len(proposed) == 320, "record fixture shape")
    return words((RECORD_MAGIC, 1, state, generation)) + proposed


def record_is_live(oracle, raw):
    if len(raw) != 352:
        return False
    magic, version, state, generation = word_values(raw[:32])
    return (magic == RECORD_MAGIC and version == 1 and state == 1 and generation > 0
            and ledger_is_live(raw[32:160]) and oracle.payload_format_status(raw[160:]) == 0)


def continuous_payload(new, old):
    require(len(new) == len(old) == 192, "continuity oracle shape")
    if new[:48] != old[:48]:
        return False
    new_brk, old_brk = word_values(new[48:112]), word_values(old[48:112])
    if any(new_brk[index] != old_brk[index] for index in (0, 1, 3, 5, 6, 7)):
        return False
    new_words, old_words = word_values(new), word_values(old)
    if any(new_words[index] < old_words[index] for index in (8, 18, 19, 20)):
        return False
    return new_brk[2] != old_brk[2] or new[48:112] == old[48:112]


def expected_transition(oracle, operation, inputs, current):
    if tuple(map(len, tuple(inputs) + (current,))) != SHAPES[operation]:
        return 1, current
    if operation == "init":
        proposed = inputs[0]
        if not ledger_is_live(proposed[:128]):
            return 2, current
        if oracle.payload_format_status(proposed[128:]) != 0:
            return 7, current
        if any(current):
            return 3, current
        return 0, record_bytes(proposed, 1)
    expected = inputs[-1]
    if not record_is_live(oracle, expected):
        return 4, current
    if expected != current:
        return 5, current
    generation = word_values(expected[:32])[3]
    if operation == "replace":
        proposed = inputs[0]
        if proposed[:128] != expected[32:160]:
            return 5, current
        if oracle.payload_format_status(proposed[128:]) != 0:
            return 7, current
        if not continuous_payload(proposed[128:], expected[160:]):
            return 8, current
        if generation == MAX_U64:
            return 6, current
        return 0, expected[:24] + words((generation + 1,)) + proposed
    require(operation == "invalidate", "unknown oracle operation")
    if generation == MAX_U64:
        return 6, current
    return 0, expected[:16] + words((2, generation + 1)) + expected[32:]


def baseline_payload(oracle, **observations):
    status, payload = oracle.payload_expected(oracle.elf_image(), oracle.observed_bytes(**observations), bytes(192))
    require(status == 0 and oracle.payload_format_status(payload) == 0, "valid baseline payload fixture")
    return payload


class Campaign:
    def __init__(self, model, oracle, program):
        self.model, self.oracle, self.program = model, oracle, program
        self.rows, self.branches, self.functions = [], Counter(), Counter()
        self.sequences = []

    def call(self, name, operation, inputs, before, *, current_storage=None,
             readonly_overlap=False, group="independent"):
        expected_status, expected_output = expected_transition(self.oracle, operation, inputs, before)
        immutable = [bytearray(PREFIX + raw + SUFFIX) for raw in inputs]
        views = []
        if readonly_overlap:
            require(operation == "replace" and inputs[0] == inputs[1][32:], "readonly alias fixture relation")
            immutable = [bytearray(PREFIX + inputs[1] + SUFFIX)]
            shared = immutable[0]
            views = [self.model.View(shared, len(PREFIX) + 32, 320, False, "shared_readonly"),
                     self.model.View(shared, len(PREFIX), 352, False, "shared_readonly")]
        else:
            views = [self.model.View(storage, len(PREFIX), len(raw), False, "input" + str(number))
                     for number, (storage, raw) in enumerate(zip(immutable, inputs))]
        saved_immutable = tuple(bytes(storage) for storage in immutable)
        if current_storage is None:
            current_storage = bytearray(PREFIX + before + SUFFIX)
        else:
            require(bytes(current_storage) == PREFIX + before + SUFFIX, "persistent current mismatch before call")
        views.append(self.model.View(current_storage, len(PREFIX), len(before), True, "current"))
        machine = self.model.Machine(self.program)
        status = machine.call_export(EXPORTS[operation], views)
        after = bytes(current_storage[len(PREFIX):len(PREFIX) + len(before)])
        require(type(status) is int and status == expected_status, "lifecycle status mismatch: " + name)
        require(after == expected_output, "lifecycle complete current mismatch: " + name)
        require(bytes(current_storage[:len(PREFIX)]) == PREFIX and bytes(current_storage[-len(SUFFIX):]) == SUFFIX,
                "current guards changed: " + name)
        require(tuple(bytes(storage) for storage in immutable) == saved_immutable, "readonly allocation changed: " + name)
        if status:
            require(not machine.write_counts, "ordinary refusal made a store: " + name)
        else:
            relative = set(range(352)) if operation == "init" else set(range(24, 352)) if operation == "replace" else set(range(16, 32))
            require(machine.write_positions == {"current": {len(PREFIX) + pos for pos in relative}},
                    "successful write set differs: " + name)
            require(machine.write_counts == {"current": len(relative)}, "successful byte store count differs: " + name)
        if status == 1:
            require(not machine.read_counts and not machine.write_counts, "shape refusal touched payload: " + name)
        receipt = machine.receipt()
        self.branches.update(receipt["branch_counts"])
        self.functions.update(receipt["function_entries"])
        row = {"case": name, "group": group, "operation": operation, "export": EXPORTS[operation],
               "inputs": [identity(raw) for raw in inputs], "before": identity(before),
               "expected_status": expected_status, "observed_status": status,
               "expected_current": identity(expected_output), "observed_current": identity(after),
               "complete_current_bytes_compared": len(before),
               "readonly_bytes_compared": sum(len(storage) - len(PREFIX) - len(SUFFIX) for storage in immutable),
               "readonly_declared_view_bytes": sum(map(len, inputs)),
               "physical_readonly_allocations": len(immutable), "readonly_roots_overlap": readonly_overlap,
               "guards_compared_bytes": (len(PREFIX) + len(SUFFIX)) * (len(immutable) + 1),
               "source_model": {key: receipt[key] for key in ("steps", "maximum_call_depth", "buffer_byte_reads", "buffer_byte_writes",
                                  "loans_created", "loans_ended", "access_event_sha256")}}
        self.rows.append(row)
        return status, after


def isolated_cases(campaign):
    oracle = campaign.oracle
    ledger, payload = live_ledger(), baseline_payload(oracle)
    proposed = ledger + payload
    live = record_bytes(proposed)
    zero = bytes(352)
    call = campaign.call
    call("init-baseline", "init", (proposed,), zero)
    call("replace-identical-consumes-generation", "replace", (proposed, live), live)
    call("invalidate-baseline", "invalidate", (live,), live)
    for byte in range(352):
        call(f"init-nonzero-target-byte-{byte}", "init", (proposed,), change_byte(zero, byte))
        changed = change_byte(live, byte)
        for operation, inputs in (("replace", (proposed, live)), ("invalidate", (live,))):
            call(f"{operation}-stale-current-byte-{byte}", operation, inputs, changed)
        call(f"replace-altered-expected-byte-{byte}", "replace", (proposed, changed), live)
        call(f"invalidate-altered-expected-byte-{byte}", "invalidate", (changed,), live)
    for byte in range(128):
        altered = change_byte(proposed, byte)
        call(f"init-ledger-byte-{byte}", "init", (altered,), zero)
        call(f"replace-ledger-byte-{byte}", "replace", (altered, live), live)
    for byte in range(192):
        altered = ledger + change_byte(payload, byte)
        call(f"init-payload-byte-{byte}", "init", (altered,), zero)
        call(f"replace-payload-byte-{byte}", "replace", (altered, live), live)
    for generation in (1, 2, 1 << 32, 1 << 63, MAX_U64 - 1, MAX_U64):
        current = record_bytes(proposed, generation)
        call(f"replace-local-generation-{generation}", "replace", (proposed, current), current)
        call(f"invalidate-local-generation-{generation}", "invalidate", (current,), current)
    for state in (0, 2, 3, MAX_U64):
        inactive = record_bytes(proposed, 7, state)
        call(f"replace-inactive-state-{state}", "replace", (proposed, inactive), inactive)
        call(f"invalidate-inactive-state-{state}", "invalidate", (inactive,), inactive)
        call(f"init-existing-state-{state}", "init", (proposed,), inactive)
    no_generation = record_bytes(proposed, 0)
    call("replace-zero-local-generation", "replace", (proposed, no_generation), no_generation)
    call("invalidate-zero-local-generation", "invalidate", (no_generation,), no_generation)
    for name, led in [
        ("maximum-registry-and-incarnations", live_ledger(epoch=MAX_U64, parent_incarnation=MAX_U64, child_incarnation=MAX_U64)),
        ("maximum-parent-pid", live_ledger(parent=0x7FFFFFFF)),
        ("maximum-child-pid", live_ledger(child=0x7FFFFFFF)),
    ]:
        valid = led + payload
        call("init-" + name, "init", (valid,), zero)
        current = record_bytes(valid)
        call("replace-" + name, "replace", (valid, current), current)
        call("invalidate-" + name, "invalidate", (current,), current)
    for child_state in (0, 2, 3, MAX_U64):
        altered = change_word(ledger, 10, child_state) + payload
        call(f"init-nonlive-child-{child_state}", "init", (altered,), zero)
        current = record_bytes(altered)
        call(f"replace-nonlive-child-{child_state}", "replace", (altered, current), current)
        call(f"invalidate-nonlive-child-{child_state}", "invalidate", (current,), current)
    empty_ledger = ledger[:48] + bytes(80)
    waitable_ledger = change_word(change_word(change_word(change_word(ledger, 10, 2), 11, 0x7F00), 12, 40), 15, 60)
    consumed_ledger = change_word(change_word(change_word(waitable_ledger, 10, 3), 13, 41), 15, 231)
    for name, nonlive in (("empty", empty_ledger), ("waitable", waitable_ledger), ("consumed", consumed_ledger)):
        altered = nonlive + payload
        current = record_bytes(altered)
        call("init-canonical-nonlive-" + name, "init", (altered,), zero)
        call("replace-canonical-nonlive-" + name, "replace", (altered, current), current)
        call("invalidate-canonical-nonlive-" + name, "invalidate", (current,), current)
    for operation, roots in (("init", (proposed, zero)), ("replace", (proposed, live, live)), ("invalidate", (live, live))):
        for root_index, original in enumerate(roots):
            for size in (0, len(original) - 1, len(original) + 1):
                changed = list(roots)
                changed[root_index] = (original + b"\xA9")[:size]
                call(f"{operation}-shape-{root_index}-{size}", operation, tuple(changed[:-1]), changed[-1])
    call("replace-overlapping-readonly-roots", "replace", (proposed, live), live, readonly_overlap=True)
    return ledger, payload, proposed, live


def continuity_cases(campaign, ledger, payload, proposed, live):
    oracle, call = campaign.oracle, campaign.call
    def check(name, changed, expected_code, *, old=live):
        require(oracle.payload_format_status(changed) == 0, "continuity fixture must pass format: " + name)
        value = ledger + changed
        require(expected_transition(oracle, "replace", (value, old), old)[0] == expected_code,
                "independent continuity fixture expectation: " + name)
        call("continuity-" + name, "replace", (value, old), old)
    check("identical-all-domains", payload, 0)
    check("lower-data-limits", payload[:48] + oracle.observed_bytes(data_pair=(0, 0)), 0)
    check("lower-memlock-limits-below-page-count", payload[:48] + oracle.observed_bytes(memlock_pair=(0, 0), locked_vm=MAX_U64), 0)
    check("change-locking-observations", payload[:48] + oracle.observed_bytes(default_locked=1, locked_vm=MAX_U64), 0)
    check("same-byte-epoch-changed-current", change_word(payload, 10, oracle.HEAP_BASE + 0x3457), 8)
    check("byte-only-growth", payload[:48] + oracle.observed_bytes(byte_epoch=4, current=oracle.HEAP_BASE + 0x3457), 0)
    check("byte-only-shrink", payload[:48] + oracle.observed_bytes(byte_epoch=4, current=oracle.HEAP_BASE + 0x3455), 0)
    check("byte-epoch-only", change_word(payload, 8, 4), 0)
    check("byte-epoch-rollback", change_word(payload, 8, 2), 8)
    check("anonymous-map-advance", payload[:48] + oracle.observed_bytes(anonymous=5), 0)
    check("heap-map-advance", payload[:48] + oracle.observed_bytes(byte_epoch=4, heap=3, current=oracle.HEAP_BASE + 0x4456), 0)
    check("anonymous-rollback", payload[:48] + oracle.observed_bytes(anonymous=3), 8)
    check("anonymous-rollback-masked-by-heap-advance", payload[:48] + oracle.observed_bytes(byte_epoch=4, anonymous=3, heap=3), 8)
    check("heap-rollback-masked-by-anonymous-advance", payload[:48] + oracle.observed_bytes(byte_epoch=4, current=oracle.HEAP_BASE, anonymous=5, heap=1), 8)
    check("map-advance-does-not-authorize-same-epoch-brk-change",
          payload[:48] + oracle.observed_bytes(anonymous=5, current=oracle.HEAP_BASE + 0x3457), 8)
    check("different-ELF-data-end", change_word(payload, 3, oracle.DATA_BASE + 322), 8)
    check("different-address-ceiling", change_word(change_word(payload, 8, 4), 11, oracle.HEAP_END - 4096), 8)
    check("maximum-byte-epoch-readable", change_word(payload, 8, MAX_U64), 0)
    for name, overrides in (
        ("anonymous-maximum-heap-one", dict(byte_epoch=MAX_U64, current=oracle.HEAP_BASE, anonymous=MAX_U64, heap=1)),
        ("heap-maximum-anonymous-one", dict(byte_epoch=MAX_U64, anonymous=1, heap=MAX_U64)),
    ):
        old_payload = baseline_payload(oracle, **overrides)
        old_proposal = ledger + old_payload
        old_record = record_bytes(old_proposal)
        call("continuity-" + name + "-identical", "replace", (old_proposal, old_record), old_record)
        lowered = change_word(change_word(old_payload, 14, 0), 15, 0)
        check(name + "-lower-limits", lowered, 0, old=old_record)
    maximum_record = record_bytes(proposed, MAX_U64)
    malformed_new = ledger + change_word(change_word(payload, 14, 2), 15, 1)
    call("priority-bad-payload-before-local-exhaustion", "replace", (malformed_new, maximum_record), maximum_record)
    discontinuous = ledger + change_word(payload, 3, oracle.DATA_BASE + 322)
    call("priority-continuity-before-local-exhaustion", "replace", (discontinuous, maximum_record), maximum_record)
    call("priority-stale-before-local-exhaustion", "replace", (proposed, maximum_record), change_byte(maximum_record, 351))
    call("priority-proposal-ledger-before-payload", "replace", (change_byte(malformed_new, 127), live), live)
    call("priority-init-ledger-before-payload-and-nonzero", "init", (change_byte(malformed_new, 0),), live)
    call("priority-init-payload-before-nonzero", "init", (malformed_new,), live)


def sequence_cases(campaign, ledger, payload, proposed):
    """Carry the same mutable bytearray through each sequence without resets."""
    storage = bytearray(PREFIX + bytes(352) + SUFFIX)
    steps = []
    def current():
        return bytes(storage[len(PREFIX):len(PREFIX) + 352])
    def step(name, operation, inputs):
        before = current()
        status, after = campaign.call("sequence-main-" + name, operation, inputs, before,
                                      current_storage=storage, group="persistent-main")
        steps.append({"name": name, "operation": operation, "status": status,
                      "before": identity(before), "after": identity(after)})
        return after
    first = step("initialize", "init", (proposed,))
    step("repeat-init-refused", "init", (proposed,))
    step("identical-replacement", "replace", (proposed, current()))
    step("replay-first-snapshot-refused", "replace", (proposed, first))
    lowered_payload = change_word(change_word(current()[160:], 14, 0), 15, 0)
    step("limits-only-replacement", "replace", (ledger + lowered_payload, current()))
    prior = current()
    byte_payload = change_word(change_word(prior[160:], 8, 4), 10, campaign.oracle.HEAP_BASE + 0x3457)
    step("byte-only-replacement", "replace", (ledger + byte_payload, prior))
    heap_payload = change_word(change_word(change_word(change_word(current()[160:], 8, 5),
                                           10, campaign.oracle.HEAP_BASE + 0x4457), 20, 3), 18, 6)
    step("heap-projection-advance", "replace", (ledger + heap_payload, current()))
    step("stale-invalidation-refused", "invalidate", (prior,))
    last_live = current()
    tombstone = step("invalidate", "invalidate", (last_live,))
    step("replay-invalidation-refused", "invalidate", (last_live,))
    step("tombstone-invalidation-refused", "invalidate", (tombstone,))
    step("tombstone-replacement-refused", "replace", (proposed, tombstone))
    step("tombstone-init-refused", "init", (proposed,))
    require([row["status"] for row in steps] == [0, 3, 0, 5, 0, 0, 0, 5, 0, 5, 4, 4, 3],
            "persistent sequence status contract")
    campaign.sequences.append({"name": "init-replace-invalidate", "single_mutable_allocation": True,
                               "reset_or_rebind_performed": False, "steps": steps})
    maximal = record_bytes(proposed, MAX_U64 - 1)
    final_storage = bytearray(PREFIX + maximal + SUFFIX)
    maximal_steps = []
    for name, operation in (("advance-to-MAX", "replace"), ("identical-at-MAX", "replace"),
                             ("invalidate-at-MAX", "invalidate"), ("init-at-MAX", "init")):
        before = bytes(final_storage[len(PREFIX):len(PREFIX) + 352])
        inputs = (proposed, before) if operation == "replace" else (before,) if operation == "invalidate" else (proposed,)
        status, after = campaign.call("sequence-exhaustion-" + name, operation, inputs, before,
                                      current_storage=final_storage, group="persistent-exhaustion")
        maximal_steps.append({"name": name, "operation": operation, "status": status,
                              "before": identity(before), "after": identity(after)})
    require([row["status"] for row in maximal_steps] == [0, 6, 6, 3], "exhaustion sequence statuses")
    campaign.sequences.append({"name": "local-generation-exhaustion", "single_mutable_allocation": True,
                               "initial_generation_is_explicit_fixture": MAX_U64 - 1,
                               "reset_or_rebind_performed": False, "steps": maximal_steps})


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def run(root, model_path, oracle_path, output):
    require(not output.exists(), "output directory must be fresh")
    own_path = Path(__file__).resolve()
    own_raw = own_path.read_bytes()
    model, model_raw = load_analysis(model_path, MODEL_PIN, "_hia_lifetime_source_model_17640f77")
    oracle, oracle_raw = load_analysis(oracle_path, ORACLE_PIN, "_hia_lifetime_payload_oracle_595e7d86")
    source_inputs = {name: (root / name).read_bytes() for name in SOURCE_PINS}
    for name, raw in source_inputs.items():
        require(identity(raw) == SOURCE_PINS[name], "frozen lifecycle source input differs: " + name)
    abi = model.exact_json(source_inputs["compatibility/task-mm-policy-lifetime-abi.json"])
    program = model.parse_program(source_inputs["src/task_mm_policy_lifetime.hepta"])
    require(program.exports == tuple(EXPORTS.values()), "lifecycle exports changed")
    require(program.structure["functions"] == 20 and program.structure["blocks"] == 118
            and program.structure["statements"] == 828 and program.structure["internal_call_sites"] == 145,
            "frozen source structure differs")
    require(abi["source_sha256"] == SOURCE_PINS["src/task_mm_policy_lifetime.hepta"]["sha256"], "ABI source hash")
    for (operation, name), declared in zip(EXPORTS.items(), abi["exports"]):
        function = program.functions[name]
        require(tuple(ty for _, ty in function.params) == SIGNATURES[operation] and function.result == "u32", "source signature differs")
        require(declared["name"] == name and tuple(declared["parameters"]) == SIGNATURES[operation]
                and tuple(declared["root_bytes"]) == SHAPES[operation] and declared["result"] == "u32", "ABI signature differs")
    campaign = Campaign(model, oracle, program)
    ledger, payload, proposed, live = isolated_cases(campaign)
    continuity_cases(campaign, ledger, payload, proposed, live)
    sequence_cases(campaign, ledger, payload, proposed)
    require(len(campaign.rows) == len({row["case"] for row in campaign.rows}), "duplicate case names")
    statuses = Counter(str(row["observed_status"]) for row in campaign.rows)
    require(set(statuses) == set(map(str, range(9))), "not all private return statuses observed")
    by_operation = {}
    expected_statuses = {"init": {0, 1, 2, 3, 7}, "replace": {0, 1, 4, 5, 6, 7, 8}, "invalidate": {0, 1, 4, 5, 6}}
    for operation in EXPORTS:
        rows = [row for row in campaign.rows if row["operation"] == operation]
        counts = Counter(row["observed_status"] for row in rows)
        require(set(counts) == expected_statuses[operation], "entry status coverage: " + operation)
        by_operation[operation] = {"calls": len(rows), "status_counts": {str(key): value for key, value in sorted(counts.items())}}
    raw_cases = b"".join((json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode() for row in campaign.rows)
    raw_sequences = json_bytes(campaign.sequences)
    output.mkdir(parents=True)
    model.write_checked(output / "cases.jsonl", raw_cases)
    model.write_checked(output / "sequences.json", raw_sequences)
    for name, raw in source_inputs.items():
        require((root / name).read_bytes() == raw, "lifecycle source changed during model run")
    require(model_path.read_bytes() == model_raw and oracle_path.read_bytes() == oracle_raw
            and own_path.read_bytes() == own_raw, "analysis source changed during model run")
    require((output / "cases.jsonl").read_bytes() == raw_cases and (output / "sequences.json").read_bytes() == raw_sequences,
            "output changed before final report")
    report = {"schema": "heptakernel.mm-policy-lifetime-source-model.v1", "status": "SOURCE_MODEL_CHECKS_PASS",
              "source_root": str(root), "source_inputs": {name: identity(raw) for name, raw in source_inputs.items()},
              "model": {"path": str(model_path), **identity(model_raw)}, "payload_oracle": {"path": str(oracle_path), **identity(oracle_raw)},
              "driver": {"path": str(own_path), **identity(own_raw)}, "source_structure": program.structure,
              "analysis_loading": "Two fixed Python analysis files read once, verified, compiled/executed from those same bytes; no project import or pyc lookup.",
              "hia_handling": "Explicit parsing and bounded interpretation only; HIA never becomes Python code.",
              "component_export_source_model_calls": len(campaign.rows), "per_entry": by_operation,
              "status_counts": dict(sorted(statuses.items())),
              "case_receipt": identity(raw_cases), "persistent_sequence_receipt": identity(raw_sequences),
              "persistent_sequence_calls": sum(len(sequence["steps"]) for sequence in campaign.sequences),
              "complete_current_bytes_compared": sum(row["complete_current_bytes_compared"] for row in campaign.rows),
              "readonly_bytes_compared": sum(row["readonly_bytes_compared"] for row in campaign.rows),
              "guard_bytes_compared": sum(row["guards_compared_bytes"] for row in campaign.rows),
              "largest_case_steps": max(row["source_model"]["steps"] for row in campaign.rows),
              "largest_case_depth": max(row["source_model"]["maximum_call_depth"] for row in campaign.rows),
              "coverage": {"branch_counts": dict(sorted(campaign.branches.items())), "function_entries": dict(sorted(campaign.functions.items()))},
              "write_sets_checked": {"init": "all bytes 0..351 exactly once", "replace": "bytes 24..351 exactly once; 0..23 unchanged",
                                     "invalidate": "bytes 16..31 exactly once; all other bytes unchanged", "refusal": "no byte stores"},
              "all_source_and_analysis_bytes_reread": True, "all_output_bytes_reread": True,
              "executions": {"python_analysis_module_loads_from_verified_bytes": 2, "native_subject_entries": 0,
                             "native_compilers": 0, "linkers": 0, "native_prelink_entries": 0,
                             "native_libraries_loaded": 0, "guest_runs": 0, "privileged_operations": 0},
              "host_python": {"version": sys.version, "executable": sys.executable},
              "limits": ["Enumerated source-model observations, not native qualification or an all-input proof.",
                         "The fixed model is a restricted operational interpreter, not complete HIA effect inference or compiler admission.",
                         "Complete byte comparison is sequential and conditional on stable readonly roots and exclusive mutable ownership; it is not atomic compare-exchange.",
                         "Ledger values and monotonic local epochs are metadata, not task/MM authority, lifetime references, real guards or resource producers.",
                         "Initial high-generation records are explicit bounded metadata fixtures; no history of billions of real operations is claimed.",
                         "No native shared-VM transaction harness, physical mapping, runtime activation or architectural return is exercised."]}
    model.write_checked(output / "report.json", json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--model", type=Path, default=Path(__file__).resolve().with_name("check_mm_policy_source_model.py"))
    parser.add_argument("--payload-oracle", type=Path, default=Path(__file__).resolve().with_name("check_mm_policy_source_cases.py"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1, "run Python with -I")
    report = run(args.source_root.resolve(), args.model.resolve(), args.payload_oracle.resolve(), args.output.resolve())
    print(json.dumps({key: report[key] for key in ("status", "component_export_source_model_calls", "per_entry", "status_counts",
                                                "largest_case_steps", "largest_case_depth", "executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
