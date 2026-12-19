#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join fixed source, original BDD evidence and saved byte-decode evidence as data."""
import argparse
import decimal
import hashlib
import json
import os
import re
import stat
import sys
import traceback

PINS = {
    "module": {"bytes": 85613, "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
               "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"},
    "selector": {"bytes": 2291, "sha256": "ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa",
                 "git_blob": "e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c"},
    "provider": {"bytes": 2118, "sha256": "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
                 "git_blob": "e14280f013433cae97b001e80c2accbfbb2a4f32"},
    "bdd": {"bytes": 639400, "sha256": "6e7e344f7b968b5f42e0b06f29100d1aa4252f00758364c8c5c377ced307c728",
            "git_blob": "a51d2a31ddbbe18b8474408cce7af961e4fd9cfb"},
    "peer": {"bytes": 7357, "sha256": "24a3eed3355090ff331f07aeb081629727e6ec38b1946e7a9265acaa7d9e01b9",
             "git_blob": "90771bd2ccd74d88f787095dd9892a747a6d407b"},
    "decoded": {"bytes": 788972, "sha256": "4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",
                "git_blob": "fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"},
    "object": {"bytes": 73120, "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
               "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"},
}
PAIRS = (("selector", "native_x86_ready_choose_bit_scan", "f38", 70373, 71924),
         ("provider", "native_linux_fls64", "f39", 71924, 72371))
SCOPE = {"BDD_execution": False, "decoder_execution": False, "old_project_method_execution": False,
         "compiler_invocation": False, "target_execution": False, "CPU_emulation": False, "guest_execution": False,
         "machine_equivalence_proved_by_join": False, "whole_module_or_kernel_qualification": False}
MAXIMUM = 4 * 1024 * 1024


class Refusal(ValueError):
    pass


def require(value, message):
    if not value:
        raise Refusal(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def id_fields(value):
    return {k: value[k] for k in ("bytes", "sha256", "git_blob")}


def read_whole(path, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        a = os.fstat(fd)
        limit = expected["bytes"] if expected else MAXIMUM
        require(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= limit, "not a bounded regular file")
        chunks, size = [], 0
        while True:
            block = os.read(fd, min(65536, limit + 1 - size))
            if not block:
                break
            size += len(block)
            require(size <= limit, "whole file grew beyond bound")
            chunks.append(block)
        b = os.fstat(fd)
        require((a.st_dev, a.st_ino, a.st_mode, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
                (b.st_dev, b.st_ino, b.st_mode, b.st_size, b.st_mtime_ns, b.st_ctime_ns)
                and size == a.st_size, "whole file changed during read")
        raw = b"".join(chunks)
        got = identity(raw)
        require(expected is None or got == expected, "whole input identity mismatch")
        return raw, got
    finally:
        os.close(fd)


class FloatMetadata:
    def __init__(self, token):
        require(decimal.Decimal(token).is_finite(), "nonfinite float token")
        self.token = token


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON key")
        value[key] = item
    return value


def reject_constant(token):
    raise Refusal("nonfinite JSON constant: " + token)


def exact_json(raw, permitted_float_paths):
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique_pairs,
                       parse_int=int, parse_float=FloatMetadata, parse_constant=reject_constant)
    floats, large_integers = [], []

    def visit(item, path):
        if isinstance(item, FloatMetadata):
            require(path in permitted_float_paths, "float outside declared timing metadata")
            floats.append({"path": list(path), "original_numeric_token": item.token, "use": "metadata only"})
        elif type(item) is int:
            if abs(item) > (1 << 53) - 1:
                large_integers.append({"path": list(path), "exact_decimal": str(item)})
        elif isinstance(item, list):
            for i, child in enumerate(item):
                visit(child, path + (i,))
        elif isinstance(item, dict):
            for key, child in item.items():
                visit(child, path + (key,))

    visit(value, ())
    require({tuple(v["path"]) for v in floats} == permitted_float_paths, "timing metadata inventory mismatch")
    return value, {"float_tokens": floats, "large_integer_tokens": large_integers,
                   "integers_parsed_exactly": True, "floating_timing_values_used_in_source_or_byte_relations": False}


def extract_function(raw, name):
    require(raw.decode("ascii").encode("ascii") == raw, "source is not ASCII")
    hits = list(re.finditer(rb"(?m)^fn " + re.escape(name.encode("ascii")) + rb"\(", raw))
    require(len(hits) == 1, "function declaration is not unique: " + name)
    start = hits[0].start()
    end = raw.find(b"\nend\n", start)
    require(end >= 0, "unterminated function: " + name)
    body = raw[start:end + 5]
    require(len(re.findall(rb"(?m)^fn ", body)) == 1 and body.endswith(b"\nend\n"), "nested function span")
    return body, start


def structure(body):
    hits = list(re.finditer(rb"(?m)^block ([a-z_]+)\(", body))
    require(hits and body.endswith(b"\nend\n"), "invalid block structure")
    ending = len(body) - 4
    header = body[:hits[0].start()]
    blocks = []
    for i, match in enumerate(hits):
        end = hits[i + 1].start() if i + 1 < len(hits) else ending
        blocks.append({"name": match[1].decode("ascii"), "offset": match.start(), "raw": body[match.start():end]})
    require(len({x["name"] for x in blocks}) == len(blocks), "duplicate block name")
    require(header + b"".join(x["raw"] for x in blocks) + body[ending:] == body, "block decomposition lost bytes")
    return header, blocks, body[ending:]


def apply_patches(raw, patches):
    cursor, out = 0, []
    for patch in sorted(patches, key=lambda p: p["offset"]):
        at, before, after = patch["offset"], patch["before"], patch["after"]
        require(cursor <= at and raw[at:at + len(before)] == before, "invalid/overlapping exact edit")
        out.extend((raw[cursor:at], after))
        cursor = at + len(before)
    out.append(raw[cursor:])
    return b"".join(out)


def renamed_relation(canonical, module_body, original_name, module_name, original_offset, module_offset):
    old, new = original_name.encode("ascii"), module_name.encode("ascii")
    require(canonical.startswith(b"fn " + old + b"("), "wrong canonical declaration")
    patches = [{"offset": 3, "before": old, "after": new, "field": "fn declaration name"}]
    calls = list(re.finditer(rb'\bcall\([^)\n]*\) \{"function":"([^"]+)"\}', canonical))
    if module_name == "f38":
        require(len(calls) == 1 and calls[0][1] == b"native_linux_fls64", "selector call field differs")
        patches.append({"offset": calls[0].start(1), "before": b"native_linux_fls64",
                        "after": b"f39", "field": "single call function literal"})
    else:
        require(not calls, "unexpected provider call")
    renamed = apply_patches(canonical, patches)
    require(renamed == module_body, "complete renamed function differs from module")
    inverse, edits, delta = [], [], 0
    for patch in patches:
        after_offset = patch["offset"] + delta
        inverse.append({"offset": after_offset, "before": patch["after"], "after": patch["before"]})
        edits.append({"field": patch["field"], "before": patch["before"].decode("ascii"),
                      "after": patch["after"].decode("ascii"),
                      "canonical_function_offset": patch["offset"], "module_function_offset": after_offset,
                      "canonical_file_offset": original_offset + patch["offset"],
                      "module_file_offset": module_offset + after_offset})
        delta += len(patch["after"]) - len(patch["before"])
    require(apply_patches(module_body, inverse) == canonical, "inverse full function differs")
    c_header, c_blocks, c_end = structure(canonical)
    m_header, m_blocks, m_end = structure(module_body)
    _, derived_blocks, _ = structure(renamed)
    require([x["name"] for x in c_blocks] == [x["name"] for x in m_blocks], "block order differs")
    require(c_end == m_end, "function terminator differs")
    block_records = []
    for old_block, new_block, derived in zip(c_blocks, m_blocks, derived_blocks):
        require(derived["raw"] == new_block["raw"], "derived block differs")
        equal = old_block["raw"] == new_block["raw"]
        require(equal or (module_name == "f38" and old_block["name"] == "choose"),
                "unallowed block-byte change")
        block_records.append({"name": old_block["name"], "canonical": identity(old_block["raw"]),
                              "module": identity(new_block["raw"]), "bytes_identical_before_renaming": equal,
                              "equal_after_only_allowed_renames": True,
                              "canonical_function_offset": old_block["offset"],
                              "module_function_offset": new_block["offset"]})
    return {"canonical_name": original_name, "module_name": module_name,
            "canonical_file_offset": original_offset, "module_file_offset": module_offset,
            "canonical_function": identity(canonical), "module_function": identity(module_body),
            "canonical_function_text": canonical.decode("ascii"), "module_function_text": module_body.decode("ascii"),
            "renames": edits, "full_forward_equal": True, "full_inverse_equal": True,
            "headers": {"canonical": identity(c_header), "module": identity(m_header)},
            "blocks": block_records, "terminator_equal": True}


def bind_bdd(bdd, peer, relations, inputs):
    require(bdd["schema"] == "heptakernel.ready-selector-source-bdd-equivalence.v2" and
            bdd["status"] == "ALL_U64_INPUT_SOURCE_RELATION_PASS", "unexpected original BDD record")
    require(peer["schema"] == "heptakernel.ready-selector-original-ci-independent-data-review.v1" and
            peer["status"] == "ORIGINAL_FIRST_ATTEMPT_BDD_SOURCE_DATA_VERIFIED", "unexpected independent data peer")
    require(peer["result"] == PINS["bdd"], "peer does not bind complete original BDD report")
    require(peer["original_run"] == {"attempt": 1, "conclusion": "success",
            "head": "7239c198d8ac3525be943a883802204e46537c96", "id": 50452254202,
            "status": "completed"}, "original run binding differs")
    require(peer["original_job"] == {"all_seven_original_steps_successful": True,
            "conclusion": "success", "id": 155672826758, "status": "completed"}, "original job binding differs")
    require(peer["transport"]["complete_run_binding"] is True and
            peer["transport"]["complete_original_head_files_equal"] is True, "peer transport binding incomplete")
    transported = peer["transport"]["files"]
    require(len(transported) == 9 and len({x["path"] for x in transported}) == 9, "invalid peer file inventory")
    by_name = {x["path"]: x for x in transported}
    require(id_fields(by_name["result.json"]) == PINS["bdd"], "peer transported result differs")
    require(id_fields(by_name["model.py"]) == bdd["method"], "BDD method not joined to original transport")
    records = []
    for relation, (role, canonical_name, module_name, begin, end) in zip(relations, PAIRS):
        require(id_fields(bdd["inputs"][role]) == PINS[role], "BDD complete source input differs")
        require(id_fields(by_name[role + ".hepta"]) == PINS[role], "peer complete source input differs")
        function_id = relation["canonical_function"]
        require(bdd["functions"][canonical_name] == function_id, "BDD selected whole function differs")
        require(peer["proof_data"]["whole_selected_functions"][canonical_name] == function_id,
                "independent peer selected whole function differs")
        records.append({"role": role, "whole_source": PINS[role], "canonical_function": function_id,
                        "canonical_name": canonical_name, "module_name": module_name,
                        "BDD_input_and_function_equal": True, "peer_input_and_function_equal": True})
    require(bdd["complete_original_inputs_postread_equal"] is True, "BDD source postread absent")
    require(bdd["valid_count_cursor_pairs"] == 2080 and bdd["ready_masks_per_pair"] == "2^64" and
            len(bdd["valid_partition"]) == 2080 and bdd["BDD"]["separate_count_namespaces"] == 64,
            "BDD extent differs")
    parts = bdd["BDD"]["count_partitions"]
    require(len(parts) == 64 and all(x["count"] == i and x["cursor_cases"] == i
            for i, x in enumerate(parts, 1)), "BDD count partition inventory differs")
    require(peer["proof_data"]["complete_count_namespaces"] == 64 and
            peer["proof_data"]["complete_valid_count_cursor_pairs"] == 2080, "peer extent differs")
    require(bdd["qualification"] == peer["qualification"] == peer["proof_data"]["qualification"],
            "qualification records differ")
    require(bdd["qualification"]["integer_source_equivalence"] is True and
            bdd["qualification"]["machine_code_semantics"] is False and
            bdd["qualification"]["HIA_compiler_correctness"] is False,
            "unexpected promotion of source evidence")
    require(bdd["fls64_all_u64_inputs_equal_bit_length"] is True and
            bdd["selector_results_equal_independent_cyclic_priority_spec"] is True and
            bdd["source_functions_trap_free_in_partition"] is True, "original source claim incomplete")
    require(all(bdd[key] == 0 for key in ("HIA_native_executions", "compiler_calls",
            "guest_boots", "old_project_methods_executed")), "original proof scope differs")
    return {"original_BDD_report": PINS["bdd"], "independent_data_peer": PINS["peer"],
            "original_run_binding_from_peer": peer["original_run"],
            "original_job_binding_from_peer": peer["original_job"], "selected_functions": records,
            "reported_extent": {"count_namespaces": 64, "valid_count_cursor_pairs": 2080,
                                "ready_masks_per_pair": "2^64"},
            "unchanged_original_qualification": bdd["qualification"],
            "original_engine_reexecuted": False, "BDD_graph_reproved_by_join": False,
            "original_server_APIs_or_log_reacquired_by_join": False}


def bind_decoder(decoded, object_raw, relations):
    require(decoded["schema"] == "heptakernel.ready-helper-restricted-x86-data-decode.v1" and
            decoded["status"] == "FIXED_BYTE_DECODE_AND_LISTING_JOIN_PASS", "unexpected saved decoder status")
    require(decoded["inputs"]["object"] == PINS["object"] and
            decoded["inputs"]["source"] == PINS["module"], "decoder whole object/module differs")
    require(decoded["complete_postreads_equal"] is True and
            decoded["scope"]["HIA_semantic_equivalence_proved"] is False and
            decoded["scope"]["target_execution"] is False and
            decoded["scope"]["cpu_emulation"] is False, "decoder scope differs")
    section = decoded["text_section"]
    require(section["file_offset"] == 64 and section["bytes"] == 72470, "unexpected fixed text slice")
    text = object_raw[64:64 + 72470]
    require(identity(text) == id_fields(section), "complete object text differs from saved decoder")
    interval = decoded["interval"]
    require(interval["start"] == 70373 and interval["middle"] == 71924 and interval["end"] == 72371,
            "decoder interval differs")
    require(identity(text[70373:72371]) == id_fields(interval), "whole interval differs")
    bindings = decoded["source_bindings"]
    require([x["name"] for x in bindings] == ["f38", "f39"], "decoder source binding inventory differs")
    records = []
    for relation, binding, (_, canonical_name, name, begin, end) in zip(relations, bindings, PAIRS):
        require(binding["identity"] == relation["module_function"] and
                binding["source_byte_offset"] == relation["module_file_offset"] and
                binding["machine_start"] == begin and binding["machine_end"] == end,
                "decoder module function binding differs")
        records.append({"module_name": name, "canonical_name": canonical_name,
                        "module_function": relation["module_function"],
                        "source_byte_offset": relation["module_file_offset"],
                        "machine_text_interval": [begin, end], "same_function_bound": True})
    rows = decoded["instructions"]
    require(len(rows) == 328, "decoder instruction inventory differs")
    cursor, counts = 70373, {"f38": 0, "f39": 0}
    for row in rows:
        at, size = row["text_offset"], row["size"]
        require(type(at) is int and type(size) is int and at == cursor and 1 <= size <= 15,
                "saved raw instruction coverage differs")
        raw = bytes.fromhex(row["raw_hex"])
        require(len(raw) == size and row["next_offset"] == at + size and
                text[at:at + size] == raw, "saved raw instruction differs from complete object")
        name = "f38" if at < 71924 else "f39"
        require(at + size <= (71924 if name == "f38" else 72371), "instruction crosses helper boundary")
        counts[name] += 1
        cursor += size
    require(cursor == 72371 and counts == {"f38": 255, "f39": 73}, "incomplete instruction coverage")
    return {"saved_decoder_result": PINS["decoded"], "whole_object": PINS["object"],
            "whole_module": PINS["module"], "functions": records,
            "raw_instruction_bytes_joined": 1998, "saved_instruction_records_joined": 328,
            "instruction_counts": counts, "decoder_reexecuted": False,
            "machine_semantics_or_HIA_refinement_reproved_by_join": False}


def dump_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def write_new(path, raw):
    require(len(raw) <= MAXIMUM, "output exceeds bound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        cursor = 0
        while cursor < len(raw):
            n = os.write(fd, raw[cursor:])
            require(n > 0, "short output write")
            cursor += n
        os.fsync(fd)
    finally:
        os.close(fd)
    back, got = read_whole(path, identity(raw))
    require(back == raw, "output readback differs")
    return got


def run(paths, output):
    method_raw, method_id = read_whole(os.path.abspath(__file__))
    inputs, input_ids = {}, {}
    for role in PINS:
        inputs[role], input_ids[role] = read_whole(paths[role], PINS[role])
    bdd, bdd_precision = exact_json(inputs["bdd"], {("wall_seconds",)})
    peer, peer_precision = exact_json(inputs["peer"], {
        ("complete_local_result_comparison", "differences", 3, "before"),
        ("complete_local_result_comparison", "differences", 3, "after")})
    decoded, decoder_precision = exact_json(inputs["decoded"], set())
    relations = []
    for role, original_name, module_name, begin, end in PAIRS:
        canonical, canonical_offset = extract_function(inputs[role], original_name)
        module_body, module_offset = extract_function(inputs["module"], module_name)
        require(re.search(rb"(?m)^import " + module_name.encode("ascii") + rb"\b", inputs["module"]) is None,
                "module helper also declared as an import")
        relation = renamed_relation(canonical, module_body, original_name, module_name,
                                    canonical_offset, module_offset)
        relation["canonical_whole_file"] = input_ids[role]
        relation["module_whole_file"] = input_ids["module"]
        relations.append(relation)
    rename_count = sum(len(x["renames"]) for x in relations)
    block_count = sum(len(x["blocks"]) for x in relations)
    require(rename_count == 3 and block_count == 13 and
            [len(x["blocks"]) for x in relations] == [9, 4], "unexpected rename/block inventory")
    bdd_join = bind_bdd(bdd, peer, relations, inputs)
    decoder_join = bind_decoder(decoded, inputs["object"], relations)
    for role in PINS:
        back, _ = read_whole(paths[role], input_ids[role])
        require(back == inputs[role], "input changed at final postread: " + role)
    back, _ = read_whole(os.path.abspath(__file__), method_id)
    require(back == method_raw, "join method source changed")
    report = {
        "schema": "heptakernel.ready-selector-source-machine-evidence-join.v1",
        "status": "EXACT_RENAMED_FUNCTION_AND_EVIDENCE_IDENTITIES_JOINED",
        "requires_successful_original_terminal": True,
        "method": method_id, "inputs": input_ids,
        "summary": {"fixed_whole_inputs": len(inputs), "fixed_whole_input_bytes": sum(len(x) for x in inputs.values()),
                    "complete_functions": 2, "allowed_renames": rename_count, "blocks": block_count,
                    "full_function_forward_and_inverse_equal": True,
                    "BDD_complete_source_and_selected_function_links": 2,
                    "decoder_module_function_object_links": 2,
                    "saved_instruction_raw_spans_joined": 328, "machine_interval_bytes": 1998},
        "function_relations": relations, "original_BDD_evidence": bdd_join,
        "saved_decoder_evidence": decoder_join,
        "exact_JSON_precision": {"BDD": bdd_precision, "peer": peer_precision, "decoder": decoder_precision},
        "complete_input_and_method_postreads_equal": True,
        "qualification": {
            "source_function_byte_identity_under_only_three_renames": True,
            "original_evidence_identities_joined": True,
            "BDD_engine_independently_reproved_here": False,
            "decoder_semantics_independently_reproved_here": False,
            "machine_equivalence_proved_by_join": False,
            "full_module_or_kernel_proof": False,
        },
        "limits": [
            "Whole canonical files and the kernel module have different profiles/preludes; only the two complete selected function bodies are related by the allowed names.",
            "This join verifies identities and byte relations against immutable original reports; it does not reexecute the BDD checker, decoder or their peer methods.",
            "The BDD source claim and the saved byte-decode claim retain their own original qualifications.",
            "Instruction semantics, HIA block refinement, u32 invariants, memory/caller/stack preconditions and runtime behavior require their separate evidence.",
            "Three floating timing tokens are preserved as metadata only; integer tokens, including values above 2^53, are exact.",
        ],
        "scope": SCOPE,
    }
    report_id = write_new(os.path.join(output, "join-report.json"), dump_bytes(report))
    sys.stdout.write(json.dumps({"status": report["status"], "report": report_id,
                                 "summary": report["summary"], "scope": SCOPE}, sort_keys=True) + "\n")
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PINS:
        parser.add_argument("--" + role, required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.implementation.name == "cpython" and sys.platform == "linux", "CPython/Linux required")
    require(sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and sys.flags.no_site == 1 and
            sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
            "run with python3 -I -S -B without optimization")
    output = os.path.abspath(args.output)
    os.mkdir(output, 0o700)
    try:
        run({role: os.path.abspath(getattr(args, role)) for role in PINS}, output)
    except BaseException as error:
        failure = {"status": "FAIL", "error_type": type(error).__name__, "message": str(error),
                   "traceback": traceback.format_exc(), "scope": SCOPE,
                   "any_success_file_is_not_authoritative": True}
        try:
            write_new(os.path.join(output, "failure.json"), dump_bytes(failure))
        except BaseException as secondary:
            sys.stderr.write("failure retention error: " + type(secondary).__name__ + "\n")
        raise


if __name__ == "__main__":
    main()
