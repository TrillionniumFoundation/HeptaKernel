#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed saved-data premises for a two-slice f31/helper relocation lemma.

Reads bytes and records only. Does not decode new instructions, interpret
machine states, import project code, call prior methods or execute targets.
"""
import hashlib
import json
import os
import stat
import sys
import traceback

ROOT = "/tmp/heptakernel-8180-f31-family-transfer-root-01"
OUTPUT = ROOT + "/data-01"
INPUTS = [
  [
    "binding",
    "/tmp/heptakernel-8180-f31-six-object-data-root-01/data-01/byte-binding-report.json",
    "a15b5e7883fc84c66d4225d1720b3b823c594941"
  ],
  [
    "binding_original",
    "/tmp/heptakernel-8180-f31-family-transfer-root-01/inputs/byte-original.json",
    "c21377cd918509bda45ec79377bcb7c2a8da9561"
  ],
  [
    "family",
    "/tmp/heptakernel-8180-f31-six-object-data-root-01/inputs/family-bindings.json",
    "ebec0d56857ec33b5d01efee85bcefb5b1df9f08"
  ],
  [
    "proof",
    "/tmp/heptakernel-8180-full-f31-proof-r-01/data-02/full-f31-proof-result.json",
    "65e5bfdeeba1a6ced8c4911daa83ca8c6545cc05"
  ],
  [
    "proof_original",
    "/tmp/heptakernel-8180-full-f31-proof-r-01/original-executions.json",
    "3a66c9c156aa6b3cfcd15fcbfbc97abaf7af7904"
  ],
  [
    "stdout",
    "/tmp/heptakernel-8180-full-f31-proof-r-01/proof-02.stdout",
    "71a54f921292e029c43be9b9b419277458c9ed78"
  ],
  [
    "stderr",
    "/tmp/heptakernel-8180-full-f31-proof-r-01/proof-02.stderr",
    "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  ],
  [
    "helper_proof",
    "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/helper-report.json",
    "3936f807a7b4217057fb47cd8006eef3a29215f6"
  ],
  [
    "helper_decode",
    "/tmp/heptakernel-8180-f31-family-transfer-root-01/inputs/helper-decoder.json",
    "fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"
  ],
  [
    "prefix",
    "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/prefix-decoded-report.json",
    "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  ],
  [
    "suffix",
    "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/suffix-decoded-report.json",
    "56d4f79be95acf4f6a8b1be56f6cf7e5b6260ba8"
  ],
  [
    "object_dispatch_compose",
    "/tmp/heptakernel-8180-f31-six-object-data-root-01/data-01/object_dispatch_compose.data",
    "dbb8d075d7c962a9d92c776471139664b527429e"
  ],
  [
    "object_dispatch_failstop",
    "/tmp/heptakernel-8180-f31-six-object-data-root-01/data-01/object_dispatch_failstop.data",
    "beeeb17d391aac24371acab15c516d00fd8d48aa"
  ],
  [
    "object_frame_content",
    "/tmp/heptakernel-8180-f31-six-object-data-root-01/data-01/object_frame_content.data",
    "341db744f5176e2455e7fc8ceb3647c8b29b0cc3"
  ],
  [
    "object_restore_select",
    "/tmp/heptakernel-8180-f31-six-object-data-root-01/data-01/object_restore_select.data",
    "c782c962869f30f7ac215d8603dff5128c61bd2d"
  ],
  [
    "object_stack_bounded_dispatch",
    "/tmp/heptakernel-8180-f31-six-object-data-root-01/data-01/object_stack_bounded_dispatch.data",
    "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  ],
  [
    "object_terminal_dispatch",
    "/tmp/heptakernel-8180-f31-six-object-data-root-01/data-01/object_terminal_dispatch.data",
    "ac91ad196c94de40d7d221d5d9171cfc056a1ff6"
  ]
]
MAX_INPUT = 6 * 1024 * 1024
MAX_OUTPUT = 2 * 1024 * 1024
FIELDS = ("bytes", "sha256", "git_blob")
CALLER = (56698, 58697)
HELPERS = (70373, 72371)
KNOWN = frozenset(("push", "mov", "movabs", "lea", "movzbl", "leave", "ret",
                   "cmp", "sub", "add", "and", "or", "test", "shl", "shr",
                   "setb", "setbe", "sete", "setne", "jb", "je", "jmp", "call", "ud2"))

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def triple(value):
    return {k: value[k] for k in FIELDS}

def read(path, expected=None, cap=MAX_INPUT):
    require(os.path.isabs(path), "absolute input path")
    current = "/"
    for component in path.split("/")[1:]:
        current = os.path.join(current, component)
        require(not stat.S_ISLNK(os.lstat(current).st_mode), "symlink component")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        a = os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= cap, "bounded regular input")
        chunks, total = [], 0
        while True:
            part = os.read(fd, min(65536, cap + 1 - total))
            if not part:
                break
            total += len(part)
            require(total <= cap, "input cap")
            chunks.append(part)
        b = os.fstat(fd)
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns)
        require(stamp(a) == stamp(b) and total == a.st_size, "input changed while read")
        raw = b"".join(chunks)
        require(expected is None or identity(raw)["git_blob"] == expected, "whole input pin")
        return raw
    finally:
        os.close(fd)

def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def parse(raw):
    def reject(value):
        raise ValueError("nonfinite JSON: " + value)
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique, parse_constant=reject)

def save(name, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()
    require(len(raw) <= MAX_OUTPUT, "output cap")
    path = os.path.join(OUTPUT, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        done = 0
        while done < len(raw):
            count = os.write(fd, raw[done:])
            require(count > 0, "short write")
            done += count
        os.fsync(fd)
    finally:
        os.close(fd)
    require(read(path, identity(raw)["git_blob"], MAX_OUTPUT) == raw, "whole output readback")
    return identity(raw)

def raw_target(row, at):
    op, raw = row["mnemonic"], bytes.fromhex(row["raw_hex"])
    if op in ("call", "jmp"):
        require(len(raw) == 5 and raw[0] == (0xe8 if op == "call" else 0xe9), "direct rel32")
        displacement = int.from_bytes(raw[1:], "little", signed=True)
    elif op == "jb":
        require(len(raw) == 2 and raw[0] == 0x72, "short JB")
        displacement = int.from_bytes(raw[1:], "little", signed=True)
    else:
        require(op == "je" and len(raw) == 6 and raw[:2] == b"\x0f\x84", "near JE")
        displacement = int.from_bytes(raw[2:], "little", signed=True)
    return at + len(raw) + displacement

def inspect_rows(rows, interval, reference_text):
    cursor, edge_count, memory_count = interval[0], 0, 0
    starts = {row["text_offset"] for row in rows}
    require(len(starts) == len(rows), "unique instruction starts")
    calls, returns, traps = [], [], []
    for row in rows:
        at, end, op = row["text_offset"], row["next_offset"], row["mnemonic"]
        raw = bytes.fromhex(row["raw_hex"])
        require(at == cursor and len(raw) == row["size"] and 1 <= len(raw) <= 15
                and end == at + len(raw) and end <= interval[1], "complete contiguous raw framing")
        require(reference_text[at:end] == raw and op in KNOWN, "same fixed raw bytes and reviewed profile")
        frame = 1584 if at < 58697 else (1376 if at < 71924 else 800)
        for operand in row["operands"] + row["implicit_operands"]:
            kind = operand["kind"]
            if kind == "register":
                require(operand["name"] not in ("rip", "eip", "ip") and
                        operand.get("parent") not in ("rip", "eip", "ip"), "no explicit instruction pointer value")
            elif kind == "memory":
                memory_count += 1
                require(operand["rip_next_offset"] is None and operand["rip_relative_target"] is None
                        and operand["address_width"] == 64 and operand["segment"] == "default"
                        and operand["index"] is None and operand["scale"] == 1, "no IP-relative or indexed data address")
                base, disp, width = operand["base"], operand["displacement"], operand["width"]
                require(base in ("rbp", "rsp", "rdi", "rsi", "rdx") and width in (64, None), "fixed data address form")
                if base == "rbp":
                    require(-frame <= disp and disp + (8 if width == 64 else 0) <= 0,
                            "explicit frame access stays below saved BP and return word")
                elif base == "rsp":
                    require(disp == 0 and width == 64 and operand["access"] == "read",
                            "only normal stack probe reads RSP memory explicitly")
                elif base == "rdi":
                    require(width == 64 and operand["access"] == "read" and disp in (0, 16, 32),
                            "typed external argument cell")
                elif base == "rdx":
                    require(at in (58648, 58688, 71835, 71875, 71915, 72362)
                            and op == "mov" and raw.hex() == "48898200000000"
                            and width == 64 and operand["access"] == "write" and disp == 0,
                            "exact saved-output-pointer store through RDX")
                else:
                    require(width == 64 and operand["access"] == "write" and disp == 0,
                            "single external result cell")
            else:
                require(kind in ("immediate", "relative_target"), "unhandled operand kind")
        control = row["control"]
        if op in ("call", "jmp", "jb", "je"):
            target = raw_target(row, at)
            require(control["target"] == target and len(row["operands"]) == 1
                    and row["operands"][0]["kind"] == "relative_target"
                    and row["operands"][0]["text_offset"] == target, "raw/saved relative target")
            if op == "call":
                require((at, target) in ((57738, 70373), (71764, 71924)),
                        "only the two reviewed typed calls")
                require(control["kind"] == "direct_call" and
                        control["call_fallthrough_requires_normal_return"] is True, "conditional return")
                calls.append({"offset": at, "target": target, "continuation": end})
                edge_count += 2
            else:
                require(target in starts, "noncall branch remains within its fixed slice")
                edge_count += 1 if op == "jmp" else 2
            if op != "jmp":
                require(end in starts and control["fallthrough"] == end, "covered normal fallthrough")
        elif op == "ret":
            require(raw == b"\xc3" and control["kind"] == "return"
                    and control["target"] is None and control["fallthrough"] is None, "normal RET boundary")
            returns.append(at)
            edge_count += 1
        elif op == "ud2":
            require(raw == b"\x0f\x0b" and control["kind"] == "trap"
                    and control["target"] is None and control["fallthrough"] is None, "UD2 boundary")
            traps.append(at)
            edge_count += 1
        else:
            require(control["kind"] == "fallthrough" and control["target"] is None
                    and control["fallthrough"] == end and end in starts, "closed noncontrol successor")
            edge_count += 1
        cursor = end
    require(cursor == interval[1], "whole fixed slice covered")
    return {"instructions": len(rows), "bytes": interval[1] - interval[0],
            "edges": edge_count, "explicit_memory_operands": memory_count,
            "calls": calls, "returns": returns, "traps": traps,
            "no_explicit_IP_data_access": True,
            "no_explicit_read_of_control_return_word": True}

def run():
    method_path = os.path.abspath(__file__)
    method = read(method_path)
    raw = {role: read(path, pin) for role, path, pin in INPUTS}
    data = {role: parse(value) for role, value in raw.items()
            if not role.startswith("object_") and role not in ("stdout", "stderr")}
    binding, original = data["binding"], data["binding_original"]
    require(binding["status"] == "SIX_WHOLE_ORIGINAL_PAIRS_AND_CALLER_HELPER_BYTE_BINDINGS_PASS"
            and binding["complete_postreads_equal"] is True, "whole prior byte observation")
    require(original["original_terminal"]["chunk_id"] == "c9bda0"
            and original["original_terminal"]["exit_code"] == 0
            and original["report"] == identity(raw["binding"])
            and original["failure_marker_present"] is False, "original byte-reader terminal")
    require(binding["inputs"]["family-bindings.json"] == identity(raw["family"]), "same six-source relation")
    proof, record, helper = data["proof"], data["proof_original"], data["helper_proof"]
    require(len(record["attempts"]) == 2 and record["attempts"][0]["original_terminal"]["exit_code"] == 1,
            "first failed source retained")
    accepted = record["attempts"][1]
    require(accepted["original_terminal"]["chunk_id"] == "cdb803" and
            accepted["original_terminal"]["exit_code"] == 0 and
            accepted["checker"]["git_blob"] == "67586fcfbdeccd764d5949a23d3ca8f50bf7aeaf" and
            accepted["observer"]["git_blob"] == "4663342ca6c8c91605b0bfb1aa286d6e3d8253b5",
            "current complete proof original terminal and methods")
    for role in ("stdout", "stderr"):
        require(triple(accepted[role]) == identity(raw[role]), "complete original proof stream")
    require(raw["stderr"] == b"" and triple(accepted["result"]) == identity(raw["proof"]),
            "complete original proof result")
    summary = parse(raw["stdout"])
    require(summary["output"] == identity(raw["proof"]), "original proof stdout result binding")
    require(proof["status"] == "CONDITIONAL_FIXED_COMPLETE_F31_REFINEMENT_PASS"
            and proof["function"] == "f31" and proof["instruction_count"] == 331
            and proof["bytes"] == 1999 and proof["CFG_edge_count"] == 343
            and proof["HIA_blocks"] == 6, "complete original caller relation")
    for key in ("all_source_assignments_and_parallel_edge_values_equal",
                "all_entry_to_return_or_trap_relations_equal", "actual_CALL_argument_values_equal_source_call",
                "selector_result_not_narrowed_below_u64", "all_raw_instructions_and_edges_covered",
                "checked_shift_traps_matched", "callee_effects_composed_from_fixed_prior_theorem"):
        require(proof[key] is True, "complete caller property: " + key)
    require(proof["undefined_or_forgotten_flags_observed"] is False and
            proof["observer"]["complete_postreads_equal"] is True, "proved caller custody and flags")
    require(proof["callee_contract"]["prior_helper_result"] == identity(raw["helper_proof"])["git_blob"]
            and helper["status"] == "CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS"
            and helper["instruction_count"] == 328 and helper["bytes"] == 1998
            and helper["CFG_edge_count"] == 339, "same prior fixed helper relation")
    require(triple(helper["observer"]["inputs"]["decoder"]) == identity(raw["helper_decode"])
            and helper["observer"]["complete_postreads_equal"] is True, "same helper decoded data")
    ref = raw["object_stack_bounded_dispatch"]
    ref_binding = next(x for x in binding["bindings"] if x["name"] == "stack_bounded_dispatch")
    require(identity(ref) == ref_binding["object"], "same complete reference object")
    text = ref[64:64 + ref_binding["text"]["bytes"]]
    require(identity(text) == ref_binding["text"], "complete reference text")
    caller_rows = [row for row in data["prefix"]["instructions"] if row["prefix"] == "f31"] + data["suffix"]["instructions"]
    helper_rows = data["helper_decode"]["instructions"]
    caller_profile = inspect_rows(caller_rows, CALLER, text)
    helper_profile = inspect_rows(helper_rows, HELPERS, text)
    require((caller_profile["instructions"], caller_profile["edges"]) == (331, 343)
            and (helper_profile["instructions"], helper_profile["edges"]) == (328, 339),
            "complete two-slice profiles")
    require(caller_profile["calls"] == [{"offset": 57738, "target": 70373, "continuation": 57743}]
            and helper_profile["calls"] == [{"offset": 71764, "target": 71924, "continuation": 71769}],
            "exact outer and nested call interfaces")
    outcomes = []
    require(len(binding["bindings"]) == 6, "six original modules")
    for item in binding["bindings"]:
        name = item["name"]
        obj = raw["object_" + name]
        require(identity(obj) == item["object"] and item["whole_original_pair_equal"] is True
                and item["source_triple_equal"] is True, "whole original module binding")
        require(obj[:7] == b"\x7fELF\x02\x01\x01", "same saved object framing")
        target_text = obj[64:64 + item["text"]["bytes"]]
        require(identity(target_text) == item["text"], "whole target text data")
        require(item["f31"]["start"] == CALLER[0] and item["f31"]["end"] == CALLER[1],
                "same caller offsets in all six objects")
        delta = item["helper"]["start"] - HELPERS[0]
        require(item["helper"]["end"] == HELPERS[1] + delta
                and item["helper"]["start"] > CALLER[1], "disjoint complete helper slice")
        controls = []
        for rows, shift in ((caller_rows, 0), (helper_rows, delta)):
            for row in rows:
                at, end, op = row["text_offset"], row["next_offset"], row["mnemonic"]
                old = bytes.fromhex(row["raw_hex"])
                new = target_text[at + shift:end + shift]
                if at == 57738:
                    require(len(new) == 5 and new[0] == old[0] == 0xe8, "sole replaced CALL operand")
                else:
                    require(new == old, "every non-replaced instruction byte identical")
                if op in ("call", "jmp", "jb", "je"):
                    mapped = HELPERS[0] + delta if at == 57738 else row["control"]["target"] + shift
                    local = dict(row, raw_hex=new.hex())
                    require(raw_target(local, at + shift) == mapped, "every relative target commutes with location map")
                    controls.append({"old_offset": at, "new_offset": at + shift,
                                     "old_target": row["control"]["target"], "new_target": mapped,
                                     "normal_continuation": end + shift if op != "jmp" else None,
                                     "kind": op})
        require(identity(target_text[item["helper"]["start"]:item["helper"]["end"]]) ==
                binding["reference_helper"], "whole byte-identical helper pair")
        outcomes.append({
            "module_path": item["module_path"], "source": item["source"], "object": item["object"],
            "text": item["text"], "f31_interval": list(CALLER),
            "helper_interval": [HELPERS[0] + delta, HELPERS[1] + delta],
            "helper_delta": delta, "instruction_rows_checked": 659, "instruction_bytes_checked": 3997,
            "caller_normal_return": 57743, "nested_helper_normal_return": 71769 + delta,
            "helper_return_offsets": [x + delta for x in helper_profile["returns"]],
            "relative_control_correspondence": controls,
            "all_non_CALL_operand_bytes_identical": True,
            "all_relative_targets_correspond": True,
            "source_function_triple_identical": True,
            "runtime_entry_or_surrounding_functions_qualified": False})
    for role, path, pin in INPUTS:
        require(read(path, pin) == raw[role], "complete input postread " + role)
    require(read(method_path, identity(method)["git_blob"]) == method, "complete method postread")
    result = {
        "schema": "heptakernel.f31-family-relocation-premises.v1",
        "status": "SIX_FIXED_CALLER_HELPER_RELOCATION_PREMISES_PASS",
        "method": identity(method), "inputs": {k: identity(v) for k, v in raw.items()},
        "base_original_terminal": accepted["original_terminal"],
        "base_refinement": identity(raw["proof"]), "helper_refinement": identity(raw["helper_proof"]),
        "caller_profile": caller_profile, "helper_profile": helper_profile, "modules": outcomes,
        "complete_input_and_method_postreads_equal": True,
        "lemma_premises_checked": [
            "The complete 331 caller and 328 helper rows cover both original byte slices without gaps.",
            "All explicit data accesses are independent of instruction addresses and stay within the original typed memory geometry.",
            "All noncall branches stay inside their slice; the only calls are f31 to f38 and f38 to f39.",
            "Each moved helper has the identical complete bytes, so all of its relative targets and its nested return continuation move by the same delta.",
            "Only the outer CALL displacement changes; its return continuation and every caller data/flag instruction stay identical.",
            "Normal accesses, physical isolation including control slots, valid returns, CET-disabled and noninterference remain the base proof premises."
        ],
        "lemma_obligation": "The companion written two-slice relocation argument extends the fixed refinement under these premises. This finite record checker does not itself run a machine semantics or establish the meta-theorem.",
        "inherited_caller_preconditions": proof["preconditions"],
        "inherited_helper_preconditions": helper["preconditions"],
        "runtime_claim": False, "general_compiler_correctness_claim": False,
        "whole_system_gates_closed": 0,
        "actions": {"old_proof_calls": 0, "old_decoder_calls": 0, "old_reader_calls": 0,
                    "CPU_execution": 0, "CPU_emulation": 0, "object_loading": 0, "compiler_calls": 0, "guest_calls": 0}
    }
    result_id = save("relocation-premises.json", result)
    print(json.dumps({"status": result["status"], "result": result_id, "modules": 6,
                      "input_postreads": len(INPUTS), "target_calls": 0}, sort_keys=True))

def main():
    require(sys.flags.isolated == 1 and sys.flags.no_site == 1
            and sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0, "python3 -I -S -B")
    os.mkdir(OUTPUT, 0o700)
    try:
        run()
        return 0
    except BaseException as error:
        save("failure.json", {"status": "FAIL", "message": str(error),
                              "traceback": traceback.format_exc(), "success_file_is_not_authoritative": True})
        traceback.print_exc()
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
