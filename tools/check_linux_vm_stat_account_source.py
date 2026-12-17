#!/usr/bin/env python3
"""Observe two frozen vm_stat_account snapshots with the original source model.

Only the unchanged, byte-pinned Python HIA source interpreter is loaded.
HIA text is parsed as data; it is never evaluated as Python. The driver
contains no native compiler, linker, provider, library, or guest invocation.
"""
from __future__ import annotations

import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import stat
import struct
import sys
import types

MODULUS = 1 << 64
MASK = MODULUS - 1
SHADOW = 1 << 37
CORE_SHA = "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
CORE_BLOB = "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
MANIFEST_PATH = "validation/linux-vm-stat-account-source-8180/delivery-manifest.json"
MANIFEST_SHA = "3b29501d961d3c0c4b249903aacee8eaef6d713a23b635f92737f43d9dbefaa2"
MANIFEST_BLOB = "dd11be8604b8bb5dec381f89e7560583c050723d"
SOURCE_REVIEW_SHA = "b147965578b6223c567303623a457d81b62e8fbfa77d13c38fce0bbd6ab50b24"
SOURCE_REVIEW_BLOB = "caab6f3c41d18713d9d39478f010403aa7262ec3"
PROFILES = (
    {"key": "shadow-disabled", "shadow": False,
     "export": "native_linux_vm_stat_account_shadow_disabled",
     "source": "src/linux_vm_stat_account_shadow_disabled.hepta",
     "source_sha": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27",
     "source_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
     "abi": "compatibility/linux-vm-stat-account-shadow-disabled-abi.json"},
    {"key": "shadow-enabled", "shadow": True,
     "export": "native_linux_vm_stat_account_shadow_enabled",
     "source": "src/linux_vm_stat_account_shadow_enabled.hepta",
     "source_sha": "04b701c1706e4d9c6d1f4dd13aa827ae747a81446b18d6af0465bcdc94cb826f",
     "source_blob": "f22a6887e224d9533dc6829eac1f2ec20e4dfbae",
     "abi": "compatibility/linux-vm-stat-account-shadow-enabled-abi.json"},
)
EXPECTED_CASES_PER_PROFILE = 1433
EXPECTED_SUCCESS_PER_PROFILE = 1280
EXPECTED_SHAPE_REFUSALS_PER_PROFILE = 153
STEP_LIMIT = 10000
DEPTH_LIMIT = 4


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha": hashlib.sha1(
                b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def exact_json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(
                          ValueError("non-finite JSON constant")))


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            stream.write(raw)
        path.chmod(0o600)
        need(path.read_bytes() == raw, "saved complete bytes changed: " + str(path))
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def read_regular(path):
    need(stat.S_ISREG(path.lstat().st_mode) and not path.is_symlink(),
         "input must be a regular nonsymlink file: " + str(path))
    return path.read_bytes()


def relative_path(root, name):
    rel = Path(name)
    need(not rel.is_absolute() and rel.parts and ".." not in rel.parts,
         "unsafe input path")
    cursor = root
    for part in rel.parts:
        cursor = cursor / part
        need(not cursor.is_symlink(), "symlink in fixed input path")
    return cursor


def fixed(raw, expected):
    observed = identity(raw)
    need(all(observed[key] == expected[key]
             for key in ("bytes", "sha256", "git_blob_sha")),
         "full input identity mismatch")
    return observed


def oracle(observation, before, shadow):
    """Independent pinned-C projection using flag bits and signed decoding."""
    if len(observation) != 48 or len(before) != 32:
        return 1, before, "shape"
    old = list(struct.unpack("<4Q", observation[:32]))
    flags = int.from_bytes(observation[32:40], "little", signed=False)
    # This intentionally uses signed decoding followed by modular arithmetic,
    # independently of the source's unsigned delta-bit addition.
    delta = int.from_bytes(observation[40:48], "little", signed=True)
    write, execute, shared, grow_down = (
        bool(flags & (1 << bit)) for bit in (1, 2, 3, 8))
    shadow_stack = shadow and bool(flags & (1 << 37))
    if execute and not write and not grow_down:
        selected, reason = 1, "exec"
    elif grow_down or shadow_stack:
        selected, reason = 2, "stack"
    elif write and not shared and not grow_down:
        selected, reason = 3, "data"
    else:
        selected, reason = None, "none"
    result = old.copy()
    result[0] = (old[0] + delta) % MODULUS
    if selected is not None:
        result[selected] = (old[selected] + delta) % MODULUS
    return 0, struct.pack("<4Q", *result), reason


def words_bytes(words):
    need(len(words) == 6 and all(type(word) is int and 0 <= word <= MASK
                                for word in words), "fixture word range")
    return struct.pack("<6Q", *words)


def make_case(name, category, observation, before=None, layout="separate",
              sequence=None, sequence_step=None):
    if before is None:
        before = hashlib.sha256(name.encode("ascii")).digest()
    return {"name": name, "category": category, "observation": observation,
            "before": before, "layout": layout, "sequence": sequence,
            "sequence_step": sequence_step}


def cases(profile):
    counts = ((0, 0, 0, 0),
              (MASK, MASK - 1, 1 << 63, (1 << 32) - 1),
              (17, 29, 41, 53))
    deltas = (0, 1, MASK, MASK - 1, 1 << 63, (1 << 63) - 1)
    flag_bits = (1, 2, 3, 8, 37)
    for projection in range(32):
        flags = sum(1 << bit for index, bit in enumerate(flag_bits)
                    if projection & (1 << index))
        for ci, old in enumerate(counts):
            for di, delta in enumerate(deltas):
                name = f"projection-{projection}-counts-{ci}-delta-{di}"
                yield make_case(name, "flag_delta_projection",
                                words_bytes((*old, flags, delta)))
    baseline = [17, 29, 41, 53, 2 | SHADOW, MASK]
    for field in range(6):
        for bit in range(64):
            words = baseline.copy()
            words[field] ^= 1 << bit
            yield make_case(f"word-{field}-bit-{bit}", "all_word_bits",
                            words_bytes(words))
    for bi, flags in enumerate((0, 2, 4, 256)):
        for bit in range(64):
            words = [MASK, 0, 1 << 63, (1 << 32) - 1,
                     flags ^ (1 << bit), MASK - 1]
            yield make_case(f"flag-baseline-{bi}-toggle-{bit}", "all_flag_bits",
                            words_bytes(words))
    input_lengths = (0, 1, 7, 8, 31, 32, 39, 40, 47, 48, 49, 56, 64, 96)
    output_lengths = (0, 1, 7, 8, 15, 16, 31, 32, 33, 40, 64)
    for ilen in input_lengths:
        for olen in output_lengths:
            if (ilen, olen) == (48, 32):
                continue
            observation = bytes((index * 37 + ilen) & 255 for index in range(ilen))
            before = bytes((index * 53 + olen) & 255 for index in range(olen))
            yield make_case(f"shape-{ilen}-{olen}", "shape", observation, before)
    for fi, flags in enumerate((0, 2, 4, 8, 256, SHADOW, 2 | SHADOW, 4 | SHADOW)):
        observation = words_bytes((17, 29, 41, 53, flags, 0))
        expected = struct.pack("<4Q", 17, 29, 41, 53)
        for pi, before in enumerate((bytes(32), b"\xff" * 32, expected)):
            yield make_case(f"zero-delta-{fi}-output-{pi}", "zero_delta_full_write",
                            observation, before)
    layouts = ("input-first-adjacent", "input-first-gap",
               "output-first-adjacent", "output-first-gap")
    for li, layout in enumerate(layouts):
        for fi, flags in enumerate((4 | SHADOW, 2 | SHADOW, 256, 0)):
            observation = words_bytes((MASK, 0, 1 << 63, 17, flags, MASK))
            yield make_case(f"same-backing-{li}-{fi}", "same_backing_disjoint",
                            observation, layout=layout)
    steps = ((2, 1), (4, 2), (256, MASK), (2 | SHADOW, 3),
             (4 | SHADOW, MASK - 1), (0, 1 << 63), (SHADOW, 0), (MASK, 1))
    for seed, old in enumerate(counts):
        current = struct.pack("<4Q", *old)
        for step, (flags, delta) in enumerate(steps):
            observation = current + struct.pack("<2Q", flags, delta)
            name = f"sequence-{seed}-step-{step}"
            case = make_case(name, "persistent_snapshot_sequence", observation,
                             sequence=seed, sequence_step=step)
            status, current, _ = oracle(observation, case["before"], profile["shadow"])
            need(status == 0, "ordinary persistent fixture must be shape-valid")
            yield case


def fixture_inventory(profile, inventory):
    names = set()
    digest = hashlib.sha256()
    categories, statuses, decisions = Counter(), Counter(), Counter()
    for case in inventory:
        need(case["name"] not in names, "duplicate fixture name")
        names.add(case["name"])
        status, expected, decision = oracle(
            case["observation"], case["before"], profile["shadow"])
        categories[case["category"]] += 1
        statuses[str(status)] += 1
        decisions[decision] += 1
        digest.update(encoded({"name": case["name"], "category": case["category"],
                               "observation_hex": case["observation"].hex(),
                               "before_hex": case["before"].hex(),
                               "layout": case["layout"], "sequence": case["sequence"],
                               "sequence_step": case["sequence_step"],
                               "expected_status": status, "expected_output_hex": expected.hex(),
                               "decision": decision}))
    need(len(inventory) == EXPECTED_CASES_PER_PROFILE, "fixture inventory count")
    need(statuses == {"0": EXPECTED_SUCCESS_PER_PROFILE,
                      "1": EXPECTED_SHAPE_REFUSALS_PER_PROFILE}, "fixture status counts")
    need(set(decisions) == {"exec", "stack", "data", "none", "shape"},
         "fixture decision coverage")
    return {"cases": len(inventory), "canonical_fixture_stream_sha256": digest.hexdigest(),
            "categories": dict(sorted(categories.items())),
            "statuses": dict(sorted(statuses.items())), "decisions": dict(sorted(decisions.items()))}


def allocations(module, case, index):
    observation, before = case["observation"], case["before"]
    layout = case["layout"]
    if layout == "separate":
        iprefix, oprefix = (0, 1, 7, 31)[index % 4], (3, 5, 11, 29)[index % 4]
        left = bytearray((i * 61 + index * 3) & 255
                         for i in range(iprefix + len(observation) + 37))
        right = bytearray((i * 43 + index * 7) & 255
                          for i in range(oprefix + len(before) + 43))
        left[iprefix:iprefix + len(observation)] = observation
        right[oprefix:oprefix + len(before)] = before
        stores = [left, right]
        roots = [{"label": "observation", "backing": 0, "start": iprefix,
                  "length": len(observation), "mutable": False},
                 {"label": "output", "backing": 1, "start": oprefix,
                  "length": len(before), "mutable": True}]
    else:
        need(len(observation) == 48 and len(before) == 32, "shared fixture shape")
        prefix = 13 + index % 5
        if layout == "input-first-adjacent":
            istart, ostart = prefix, prefix + 48
        elif layout == "input-first-gap":
            istart, ostart = prefix, prefix + 48 + 17
        elif layout == "output-first-adjacent":
            ostart, istart = prefix, prefix + 32
        elif layout == "output-first-gap":
            ostart, istart = prefix, prefix + 32 + 19
        else:
            raise ValueError("unknown fixture layout")
        total = max(istart + 48, ostart + 32) + 41
        shared = bytearray((i * 47 + index * 11) & 255 for i in range(total))
        shared[istart:istart + 48] = observation
        shared[ostart:ostart + 32] = before
        stores = [shared]
        roots = [{"label": "observation", "backing": 0, "start": istart,
                  "length": 48, "mutable": False},
                 {"label": "output", "backing": 0, "start": ostart,
                  "length": 32, "mutable": True}]
    views = [module.View(stores[root["backing"]], root["start"], root["length"],
                         root["mutable"], root["label"]) for root in roots]
    need(not module.overlap(views[0], views[1]), "positive fixture roots must be disjoint")
    return stores, roots, views


def expected_event_sha(roots, observation, expected, status):
    digest = hashlib.sha256()
    if status == 0:
        for index, value in enumerate(observation):
            digest.update(f"read:observation:{roots[0]['start'] + index}:{value}\n".encode("ascii"))
        for index, value in enumerate(expected):
            digest.update(f"write:output:{roots[1]['start'] + index}:{value}\n".encode("ascii"))
    return digest.hexdigest()


def validate_receipt(profile, receipt, roots, observation, expected, status, decision):
    symbol = profile["export"]
    need(receipt["step_limit"] == STEP_LIMIT and receipt["call_depth_limit"] == DEPTH_LIMIT,
         "source model bounds changed")
    need(0 < receipt["steps"] <= STEP_LIMIT, "source model step bound")
    need(receipt["loans_created"] == receipt["loans_ended"] == 0, "unexpected source loans")
    need(receipt["access_event_sha256"] == expected_event_sha(
        roots, observation, expected, status), "ordered complete access-event hash")
    need(receipt["block_entries"].get(symbol + ".shape") == 1, "entry shape block")
    if status == 1:
        need(decision == "shape" and receipt["buffer_byte_reads"] == {}
             and receipt["buffer_byte_writes"] == {} and receipt["written_positions"] == {},
             "shape refusal performed a buffer content effect")
        need(receipt["operation_counts"].get("buffer.load", 0) == 0
             and receipt["operation_counts"].get("buffer.store", 0) == 0,
             "shape refusal load/store operation")
        need(receipt["function_entries"] == {symbol: 1}
             and receipt["maximum_call_depth"] == 1
             and receipt["block_entries"] == {symbol + ".refused": 1, symbol + ".shape": 1},
             "shape refusal entered additional source")
        return
    need(status == 0 and len(observation) == 48 and len(expected) == 32,
         "success receipt shape")
    need(receipt["buffer_byte_reads"] == {"observation": 48}
         and receipt["buffer_byte_writes"] == {"output": 32},
         "success exact byte access counts")
    need(receipt["written_positions"] == {
        "output": list(range(roots[1]["start"], roots[1]["start"] + 32))},
        "success exact output write set")
    need(receipt["operation_counts"].get("buffer.load") == 48
         and receipt["operation_counts"].get("buffer.store") == 32,
         "success exact load/store operation counts")
    expected_functions = {symbol: 1, "data_rlimit_read_word": 6,
                          "data_rlimit_write_word": 4,
                          "native_linux_is_exec_mapping": 1}
    if decision in ("data", "none"):
        expected_functions["native_linux_is_data_mapping"] = 1
    need(receipt["function_entries"] == expected_functions
         and receipt["maximum_call_depth"] == 2, "success exact local function entries")
    need(receipt["block_entries"].get(symbol + ".read_values") == 1
         and receipt["block_entries"].get(symbol + ".publish") == 1
         and receipt["block_entries"].get(symbol + ".refused", 0) == 0,
         "success read/publish path")
    for category in ("exec", "stack", "data"):
        need(receipt["block_entries"].get(symbol + "." + category + "_update", 0)
             == int(decision == category), "category update priority")
    need(receipt["block_entries"].get(symbol + ".stack_kind", 0)
         == int(decision != "exec"), "exec priority before stack")
    need(receipt["block_entries"].get(symbol + ".data_kind", 0)
         == int(decision in ("data", "none")), "stack priority before data")


def run_case(module, program, profile, case, index, tracker):
    status, expected, decision = oracle(case["observation"], case["before"], profile["shadow"])
    stores, roots, views = allocations(module, case, index)
    before = [bytes(store) for store in stores]
    target = [bytearray(raw) for raw in before]
    if status == 0:
        r = roots[1]
        target[r["backing"]][r["start"]:r["start"] + r["length"]] = expected
    machine = module.Machine(program, step_limit=STEP_LIMIT, depth_limit=DEPTH_LIMIT)
    tracker["source_model_export_calls_started"] += 1
    actual = machine.call_export(profile["export"], views)
    tracker["source_model_export_returns"] += 1
    receipt = machine.receipt()
    need(type(actual) is int and actual == status, "component status mismatch: " + case["name"])
    after = [bytes(store) for store in stores]
    need(after == [bytes(raw) for raw in target],
         "complete allocation mismatch: " + case["name"])
    validate_receipt(profile, receipt, roots, case["observation"], expected,
                     status, decision)
    return {"profile": profile["key"], "case": case["name"],
            "category": case["category"], "layout": case["layout"],
            "sequence": case["sequence"], "sequence_step": case["sequence_step"],
            "expected_status": status, "actual_status": actual, "decision": decision,
            "expected_output_hex": expected.hex(), "roots": roots,
            "allocations": [{"before_hex": left.hex(), "after_hex": right.hex(),
                             "before": identity(left), "after": identity(right)}
                            for left, right in zip(before, after)],
            "source_model": receipt,
            "complete_allocation_bytes_compared": sum(map(len, before)),
            "readonly_bytes_compared": len(case["observation"]),
            "output_bytes_compared": len(case["before"]),
            "guard_bytes_compared": sum(map(len, before))
                                    - len(case["observation"]) - len(case["before"])}


def verify_saved_case(row, profile):
    need(row["profile"] == profile["key"], "saved profile")
    roots, allocations_saved = row["roots"], row["allocations"]
    need(len(roots) == 2 and roots[0]["label"] == "observation"
         and roots[1]["label"] == "output" and roots[0]["mutable"] is False
         and roots[1]["mutable"] is True, "saved roots")
    before = [bytes.fromhex(a["before_hex"]) for a in allocations_saved]
    after = [bytes.fromhex(a["after_hex"]) for a in allocations_saved]
    for index, a in enumerate(allocations_saved):
        need(identity(before[index]) == a["before"] and identity(after[index]) == a["after"],
             "saved complete allocation identities")
    for root in roots:
        need(type(root["backing"]) is int and 0 <= root["backing"] < len(before)
             and type(root["start"]) is int and type(root["length"]) is int
             and 0 <= root["start"] <= len(before[root["backing"]])
             and 0 <= root["length"] <= len(before[root["backing"]]) - root["start"],
             "saved root bounds")
    first, second = roots
    need(first["backing"] != second["backing"]
         or first["start"] + first["length"] <= second["start"]
         or second["start"] + second["length"] <= first["start"],
         "saved positive case has mutable alias")
    observation = before[first["backing"]][first["start"]:first["start"] + first["length"]]
    old_output = before[second["backing"]][second["start"]:second["start"] + second["length"]]
    status, expected, decision = oracle(observation, old_output, profile["shadow"])
    expected_allocations = [bytearray(raw) for raw in before]
    if status == 0:
        expected_allocations[second["backing"]][second["start"]:second["start"] + second["length"]] = expected
    need(status == row["expected_status"] == row["actual_status"]
         and expected.hex() == row["expected_output_hex"] and decision == row["decision"]
         and after == [bytes(raw) for raw in expected_allocations],
         "saved independent numeric and whole-allocation comparison")
    validate_receipt(profile, row["source_model"], roots, observation, expected, status, decision)
    need(row["complete_allocation_bytes_compared"] == sum(map(len, before))
         and row["readonly_bytes_compared"] == len(observation)
         and row["output_bytes_compared"] == len(old_output)
         and row["guard_bytes_compared"] == sum(map(len, before)) - len(observation) - len(old_output),
         "saved comparison byte accounting")
    return observation, old_output, expected


def run_contract_check(module, program, profile, output_at, tracker):
    storage = bytearray((index * 29 + output_at) & 255 for index in range(144))
    storage[32:80] = words_bytes((17, 29, 41, 53, 2 | SHADOW, MASK))
    before = bytes(storage)
    readonly = module.View(storage, 32, 48, False, "observation")
    mutable = module.View(storage, output_at, 32, True, "output")
    need(module.overlap(readonly, mutable), "negative contract fixture must overlap")
    machine = module.Machine(program, step_limit=STEP_LIMIT, depth_limit=DEPTH_LIMIT)
    tracker["model_contract_attempts"] += 1
    try:
        machine.call_export(profile["export"], [readonly, mutable])
    except module.ContractRefusal as exc:
        tracker["model_contract_refusals"] += 1
        reason = str(exc)
    else:
        raise ValueError("overlapping mutable root was admitted")
    receipt = machine.receipt()
    need(receipt["steps"] == 0 and receipt["function_entries"] == {}
         and receipt["block_entries"] == {} and receipt["operation_counts"] == {}
         and receipt["buffer_byte_reads"] == {} and receipt["buffer_byte_writes"] == {}
         and receipt["written_positions"] == {}
         and receipt["access_event_sha256"] == hashlib.sha256(b"").hexdigest()
         and receipt["loans_created"] == receipt["loans_ended"] == 0
         and bytes(storage) == before, "alias rejection must precede HIA source entry")
    return {"profile": profile["key"], "check": f"overlap-output-{output_at}",
            "kind": "MODEL_CALLER_CONTRACT_REFUSAL_BEFORE_SOURCE_ENTRY",
            "refusal": "ContractRefusal", "reason": reason,
            "input_view": {"start": 32, "length": 48},
            "output_view": {"start": output_at, "length": 32},
            "before_hex": before.hex(), "after_hex": bytes(storage).hex(),
            "before": identity(before), "after": identity(bytes(storage)),
            "source_model": receipt, "component_return_observed": False}


def verify_saved_contract(row):
    before, after = bytes.fromhex(row["before_hex"]), bytes.fromhex(row["after_hex"])
    need(len(before) == 144 and before == after
         and identity(before) == row["before"] == row["after"],
         "saved alias-contract full buffer")
    left, right = row["input_view"], row["output_view"]
    need(left == {"start": 32, "length": 48}
         and right["length"] == 32 and right["start"] in (16, 32, 40, 64)
         and left["start"] < right["start"] + right["length"]
         and right["start"] < left["start"] + left["length"], "saved alias geometry")
    receipt = row["source_model"]
    need(row["kind"] == "MODEL_CALLER_CONTRACT_REFUSAL_BEFORE_SOURCE_ENTRY"
         and row["refusal"] == "ContractRefusal"
         and row["component_return_observed"] is False
         and receipt["steps"] == 0 and receipt["function_entries"] == {}
         and receipt["block_entries"] == {} and receipt["operation_counts"] == {}
         and receipt["buffer_byte_reads"] == {} and receipt["buffer_byte_writes"] == {}
         and receipt["written_positions"] == {}
         and receipt["access_event_sha256"] == hashlib.sha256(b"").hexdigest(),
         "saved caller contract refusal")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--model-core", type=Path, required=True)
    ap.add_argument("--source-review", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke with Python -I -S -B")
    source_root, output = args.source_root.resolve(strict=True), args.output.absolute()
    need(source_root.is_dir(), "source root must be a directory")
    need(not output.exists() and not output.is_symlink(), "output directory must be fresh")
    output.mkdir(parents=True)
    report = {
        "schema": "heptakernel.linux-vm-stat-account-source-model.v1",
        "status": "STARTED", "source_model_export_calls_started": 0,
        "source_model_export_returns": 0, "completed_compared_cases": 0,
        "model_contract_attempts": 0, "model_contract_refusals": 0,
        "source_root": str(source_root), "output_root": str(output),
        "source_model_only": True, "runtime_activation": False,
        "native_compiler_invocations": 0, "linker_invocations": 0,
        "native_subject_entries": 0, "provider_entries": 0,
        "native_library_loads": 0, "guest_runs": 0,
        "model_core_source_modified": False,
        "source_author_invocations": 0,
        "live_mm_or_counter_authority_authenticated": False,
        "live_atomic_or_volatile_publication": False,
        "full_linux_acceptance": "HOLD",
    }
    observed_inputs = {}
    module_name = "_original_mm_policy_source_model_for_vm_stat_account"
    model_registered = False
    try:
        def take(label, path, expected=None):
            need(label not in observed_inputs, "duplicate retained input label")
            raw = read_regular(path)
            observed = identity(raw)
            if expected is not None:
                fixed(raw, expected)
            retained = output / "inputs" / label
            save(retained, raw)
            observed_inputs[label] = {"path": str(path), "retained": str(retained),
                                      "raw": raw, **observed}
            return raw

        own = take("driver.py", Path(__file__).resolve(strict=True))
        core = take("source-model.py", args.model_core.resolve(strict=True))
        need(identity(core)["sha256"] == CORE_SHA
             and identity(core)["git_blob_sha"] == CORE_BLOB
             and len(core) == 44786, "unchanged original source-model identity")
        review = take("independent-source-review.json", args.source_review.resolve(strict=True))
        need(len(SOURCE_REVIEW_SHA) == 64 and len(SOURCE_REVIEW_BLOB) == 40
             and identity(review)["sha256"] == SOURCE_REVIEW_SHA
             and identity(review)["git_blob_sha"] == SOURCE_REVIEW_BLOB,
             "frozen independent source review identity")
        review_record = exact_json(review)
        need(review_record["schema"] == "heptakernel.linux-vm-stat-account-independent-source-review.v1"
             and review_record["status"] == "STATIC_SOURCE_REVIEW_PASS"
             and review_record["blocking_findings"] == [],
             "source review must be closed before model entry")
        manifest_raw = take("repository/" + MANIFEST_PATH,
                            relative_path(source_root, MANIFEST_PATH))
        need(identity(manifest_raw)["sha256"] == MANIFEST_SHA
             and identity(manifest_raw)["git_blob_sha"] == MANIFEST_BLOB,
             "frozen source manifest identity")
        manifest = exact_json(manifest_raw)
        need(manifest["schema"] == "heptakernel.linux-vm-stat-account-source-delivery.v1"
             and manifest["counts"]["file_count"] == 33
             and manifest["counts"]["pinned_input_files"] == 22
             and manifest["counts"]["pinned_input_bytes"] == 589044
             and len(manifest["files"]) == 33, "complete frozen source inventory")
        source_bytes, unique_paths = {}, set()
        for item in manifest["files"]:
            path = item["path"]
            need(path not in unique_paths, "duplicate source inventory path")
            unique_paths.add(path)
            source_bytes[path] = take("repository/" + path,
                                      relative_path(source_root, path), item)
        need(sum(len(raw) for raw in source_bytes.values()) == 846105,
             "complete frozen source byte count")
        fixtures = {profile["key"]: list(cases(profile)) for profile in PROFILES}
        plans = {profile["key"]: fixture_inventory(profile, fixtures[profile["key"]])
                 for profile in PROFILES}
        save(output / "fixture-plan.json", encoded({
            "schema": "heptakernel.linux-vm-stat-account-model-fixtures.v1",
            "profiles": plans, "planned_component_calls": 2866,
            "planned_shape_refusals": 306, "planned_success_returns": 2560,
            "planned_model_caller_contract_refusals_before_source_entry": 8,
            "native_calls": 0,
        }))
        need(module_name not in sys.modules, "model module name already exists")
        module = types.ModuleType(module_name)
        module.__file__ = str(output / "inputs/source-model.py")
        sys.modules[module_name] = module
        model_registered = True
        # Execute only the original, byte-verified Python interpreter bytes.
        # The HIA sources below are exclusively input to its explicit parser.
        exec(compile(core, module.__file__, "exec"), module.__dict__)
        programs = {}
        for profile in PROFILES:
            raw, abi = source_bytes[profile["source"]], exact_json(source_bytes[profile["abi"]])
            need(identity(raw)["sha256"] == profile["source_sha"]
                 and identity(raw)["git_blob_sha"] == profile["source_blob"],
                 "fixed HIA source identity")
            need(abi["source"] == profile["source"]
                 and abi["source_sha256"] == profile["source_sha"]
                 and abi["exports"] == [profile["export"]]
                 and abi["parameters"] == ["readbuf", "mutbuf"]
                 and abi["root_bytes"] == [48, 32] and abi["result"] == "u32"
                 and abi["machine_argument_words"] == 4 and abi["imports"] == []
                 and abi["effects"] == ["read", "write", "trap"]
                 and abi["architecture"]["CONFIG_X86_USER_SHADOW_STACK"] is profile["shadow"]
                 and abi["architecture"]["CONFIG_STACK_GROWSUP"] is False,
                 "exact frozen ABI/profile")
            program = module.parse_program(raw)
            need(program.exports == (profile["export"],)
                 and set(program.functions) == {
                     profile["export"], "native_linux_is_exec_mapping",
                     "native_linux_is_data_mapping", "data_rlimit_read_word",
                     "data_rlimit_write_word"}, "closed fixed five-function module")
            public = program.functions[profile["export"]]
            need(public.params == (("observation", "readbuf"), ("output", "mutbuf"))
                 and public.result == "u32"
                 and public.effects == frozenset({"read", "write", "trap"}),
                 "parsed public interface")
            need(program.structure["functions"] == 5 and program.structure["blocks"] == 23
                 and program.structure["statements"] == 109
                 and program.structure["internal_call_sites"] == 12
                 and program.structure["imports"] == 0
                 and not any(op.startswith("borrow.") or op == "loan.end"
                             for op in program.structure["operations"]),
                 "parsed complete source inventory")
            programs[profile["key"]] = program

        aggregate_status, aggregate_decision, aggregate_category = Counter(), Counter(), Counter()
        branches, functions, access_counts = Counter(), Counter(), Counter()
        comparison_bytes = Counter()
        total_steps, maximum_steps, maximum_depth = 0, 0, 0
        decoded_hash, decoded_bytes = hashlib.sha256(), 0
        trace_path = output / "cases.jsonl.gz"
        previous_results = {}
        with trace_path.open("xb") as packed:
            with gzip.GzipFile(fileobj=packed, mode="wb", filename="", mtime=0) as trace:
                index = 0
                for profile in PROFILES:
                    for case in fixtures[profile["key"]]:
                        if case["sequence"] is not None:
                            key = (profile["key"], case["sequence"])
                            if case["sequence_step"]:
                                need(previous_results[key] == case["observation"][:32],
                                     "persistent fixture differs from prior actual model output")
                        row = run_case(module, programs[profile["key"]], profile, case, index, report)
                        if case["sequence"] is not None:
                            target_root = row["roots"][1]
                            actual_allocation = bytes.fromhex(
                                row["allocations"][target_root["backing"]]["after_hex"])
                            previous_results[(profile["key"], case["sequence"])] = actual_allocation[
                                target_root["start"]:target_root["start"] + target_root["length"]]
                        line = encoded(row)
                        trace.write(line)
                        decoded_hash.update(line)
                        decoded_bytes += len(line)
                        report["completed_compared_cases"] += 1
                        aggregate_status[profile["key"] + ":" + str(row["actual_status"])] += 1
                        aggregate_decision[profile["key"] + ":" + row["decision"]] += 1
                        aggregate_category[profile["key"] + ":" + row["category"]] += 1
                        receipt = row["source_model"]
                        access_counts["reads"] += sum(receipt["buffer_byte_reads"].values())
                        access_counts["writes"] += sum(receipt["buffer_byte_writes"].values())
                        branches.update({profile["key"] + ":" + k: v
                                         for k, v in receipt["branch_counts"].items()})
                        functions.update({profile["key"] + ":" + k: v
                                          for k, v in receipt["function_entries"].items()})
                        for key in ("complete_allocation_bytes_compared", "readonly_bytes_compared",
                                    "output_bytes_compared", "guard_bytes_compared"):
                            comparison_bytes[key] += row[key]
                        total_steps += receipt["steps"]
                        maximum_steps = max(maximum_steps, receipt["steps"])
                        maximum_depth = max(maximum_depth, receipt["maximum_call_depth"])
                        index += 1
                        if index % 256 == 0:
                            print(json.dumps({"completed_source_model_cases": index,
                                              "native_subject_entries": 0}), flush=True)
        trace_path.chmod(0o600)
        replay_hash, replay_bytes, replay_count = hashlib.sha256(), 0, 0
        replay_profiles = {p["key"]: p for p in PROFILES}
        replay_fixtures = {p["key"]: hashlib.sha256() for p in PROFILES}
        replay_names, replay_sequences = set(), {}
        with gzip.open(trace_path, "rb") as trace:
            for line in trace:
                row = exact_json(line)
                profile = replay_profiles[row["profile"]]
                observation, old_output, expected = verify_saved_case(row, profile)
                key = (row["profile"], row["case"])
                need(key not in replay_names, "duplicate saved case identity")
                replay_names.add(key)
                replay_fixtures[row["profile"]].update(encoded({
                    "name": row["case"], "category": row["category"],
                    "observation_hex": observation.hex(), "before_hex": old_output.hex(),
                    "layout": row["layout"], "sequence": row["sequence"],
                    "sequence_step": row["sequence_step"], "expected_status": row["expected_status"],
                    "expected_output_hex": expected.hex(), "decision": row["decision"]}))
                if row["sequence"] is not None:
                    sequence = (row["profile"], row["sequence"])
                    step = row["sequence_step"]
                    if step:
                        old_step, old_result = replay_sequences[sequence]
                        need(step == old_step + 1 and observation[:32] == old_result,
                             "saved persistent sequence")
                    else:
                        need(sequence not in replay_sequences, "duplicate initial sequence")
                    replay_sequences[sequence] = (step, expected)
                replay_hash.update(line)
                replay_bytes += len(line)
                replay_count += 1
        need(replay_hash.digest() == decoded_hash.digest() and replay_bytes == decoded_bytes
             and replay_count == report["completed_compared_cases"] == 2866,
             "full raw case-stream byte reread")
        for profile in PROFILES:
            need(replay_fixtures[profile["key"]].hexdigest()
                 == plans[profile["key"]]["canonical_fixture_stream_sha256"],
                 "saved actual roots differ from declared complete fixture inventory")

        contract_path = output / "contract-checks.jsonl.gz"
        contract_hash, contract_bytes = hashlib.sha256(), 0
        with contract_path.open("xb") as packed:
            with gzip.GzipFile(fileobj=packed, mode="wb", filename="", mtime=0) as trace:
                for profile in PROFILES:
                    for output_at in (16, 32, 40, 64):
                        row = run_contract_check(module, programs[profile["key"]], profile,
                                                 output_at, report)
                        line = encoded(row)
                        trace.write(line)
                        contract_hash.update(line)
                        contract_bytes += len(line)
        contract_path.chmod(0o600)
        contract_replay_hash, contract_replay_bytes, contract_replay_count = hashlib.sha256(), 0, 0
        contract_names = set()
        with gzip.open(contract_path, "rb") as trace:
            for line in trace:
                row = exact_json(line)
                need(row["profile"] in replay_profiles, "saved contract profile")
                key = (row["profile"], row["check"])
                need(key not in contract_names, "duplicate saved contract check")
                contract_names.add(key)
                verify_saved_contract(row)
                contract_replay_hash.update(line)
                contract_replay_bytes += len(line)
                contract_replay_count += 1
        need(contract_replay_hash.digest() == contract_hash.digest()
             and contract_replay_bytes == contract_bytes
             and contract_replay_count == report["model_contract_refusals"]
             == report["model_contract_attempts"] == 8,
             "complete caller-contract stream readback")
        need(report["source_model_export_calls_started"]
             == report["source_model_export_returns"]
             == report["completed_compared_cases"] == 2866,
             "actual source-model call accounting")
        need(aggregate_status == {
            "shadow-disabled:0": 1280, "shadow-disabled:1": 153,
            "shadow-enabled:0": 1280, "shadow-enabled:1": 153}, "actual status coverage")
        need(access_counts == {"reads": 122880, "writes": 81920},
             "actual complete source-model byte access totals")
        for label, item in observed_inputs.items():
            need(read_regular(Path(item["path"])) == item["raw"]
                 and read_regular(Path(item["retained"])) == item["raw"],
                 "complete original and retained input reread: " + label)
        report.update({
            "source_review": identity(review), "source_manifest": identity(manifest_raw),
            "model_core": identity(core), "driver": identity(own),
            "profiles": {p["key"]: {"source": identity(source_bytes[p["source"]]),
                                   "abi": identity(source_bytes[p["abi"]]),
                                   "structure": programs[p["key"]].structure,
                                   "fixtures": plans[p["key"]]} for p in PROFILES},
            "statuses": dict(sorted(aggregate_status.items())),
            "decisions": dict(sorted(aggregate_decision.items())),
            "categories": dict(sorted(aggregate_category.items())),
            "branch_counts": dict(sorted(branches.items())),
            "function_entries": dict(sorted(functions.items())),
            "compared_bytes": dict(sorted(comparison_bytes.items())),
            "total_source_model_steps": total_steps, "maximum_case_steps": maximum_steps,
            "maximum_call_depth": maximum_depth,
            "model_byte_reads": access_counts["reads"], "model_byte_stores": access_counts["writes"],
            "positive_shared_backing_cases": 32, "persistent_sequences": 6,
            "persistent_sequence_calls": 48,
            "ordered_complete_access_event_hashes_checked": 2866,
            "all_input_and_artifact_bytes_reread": True,
            "case_stream": {"compressed": identity(trace_path.read_bytes()),
                            "decoded_bytes": decoded_bytes,
                            "decoded_sha256": decoded_hash.hexdigest(), "rows": replay_count},
            "contract_stream": {"compressed": identity(contract_path.read_bytes()),
                                "decoded_bytes": contract_bytes,
                                "decoded_sha256": contract_hash.hexdigest(),
                                "rows": contract_replay_count, "source_entries": 0},
            "inputs": {label: {key: item[key]
                              for key in ("path", "retained", "bytes", "sha256", "git_blob_sha")}
                       for label, item in observed_inputs.items()},
            "host_python": {"version": sys.version, "executable": sys.executable},
            "limitations": [
                "This is the original bounded source model on enumerated ordinary bytearrays, not original-compiler or native qualification.",
                "No live MM, task, VMA, credential, limit, or counter authority is authenticated.",
                "Sequential source-model byte stores do not provide Linux READ_ONCE/WRITE_ONCE, atomicity, exclusion, or physical publication.",
                "Both roots must be disjoint; deliberate overlapping cases are only model caller-contract refusals before source entry.",
                "The explicit configuration profiles do not select or prove the active kernel configuration.",
                "The unchanged interpreter remains its previously reviewed subset model; no general HIA or borrow theorem is claimed.",
            ],
        })
        artifact_paths = sorted(output.rglob("*"))
        need(all(not p.is_symlink() and (p.is_dir() or p.is_file()) for p in artifact_paths),
             "output contains a nonregular path")
        artifacts = {p.relative_to(output).as_posix(): identity(read_regular(p))
                     for p in artifact_paths if p.is_file()}
        for name, expected in artifacts.items():
            fixed(read_regular(output / name), expected)
        report["artifacts"] = artifacts
        report["status"] = "SOURCE_MODEL_CHECKS_PASS"
        save(output / "report.json", encoded(report))
        print(json.dumps({"status": report["status"],
                          "completed_source_model_cases": report["completed_compared_cases"],
                          "contract_refusals_before_source_entry": report["model_contract_refusals"],
                          "statuses": report["statuses"], "maximum_case_steps": maximum_steps,
                          "native_subject_entries": 0}), flush=True)
    except BaseException as exc:
        # The output directory is new and owned by this run. Remove any own
        # unverified PASS before attempting an explicit failure receipt.
        (output / "report.json").unlink(missing_ok=True)
        report.update(status="FAILED", error_type=type(exc).__name__, error=str(exc))
        try:
            save(output / "report.json", encoded(report))
        except BaseException:
            (output / "report.json").unlink(missing_ok=True)
        raise
    finally:
        if model_registered:
            sys.modules.pop(module_name, None)


if __name__ == "__main__":
    main()
