#!/usr/bin/env python3
"""Reproduce one frozen anon-map outlining candidate by byte-preserving copying.

This is a source author, not an HIA interpreter, compiler, ABI gate, or proof
of executable stack usage.  It does not import project modules or launch tools.
The source delivery that introduced this file did not execute this author.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = "src/disk_init_anon_map_outlined.hepta"
PINS = json.loads("{\"original_source\":{\"path\":\"validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta\",\"git_blob\":\"0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce\",\"bytes\":70222,\"sha256\":\"8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a\"},\"original_abi\":{\"path\":\"validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json\",\"git_blob\":\"7e36f80594a843249aa91c66693684a266c5a150\",\"bytes\":5667,\"sha256\":\"49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec\"},\"mapping\":{\"path\":\"validation/anon-map-outlined-source-8180/structural-mapping.json\",\"git_blob\":\"1b49635e4889f112f07cbac5fb66b90e2ee3b58f\",\"bytes\":29022,\"sha256\":\"d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9\"}}")
EXPECTED_SOURCE = {
    "bytes": 72419,
    "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4",
    "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275",
}
PUBLIC = "native_disk_init_anon_map"
PREFIX = "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(native_disk_init_anon_map)\n"
QUERY_HEADER = "fn anon_map_query(f0__admit_size__q:readbuf,f0__admit_size__r:mutbuf,f0__admit_size__s:mutbuf) -> (u32) effects(read,write,trap) entry(admit_size)\n"
TRANSITION_HEADER = "fn anon_map_transition(outlined_transition__q:readbuf,outlined_transition__r:mutbuf,outlined_transition__s:mutbuf) -> (u32) effects(read,write,trap) entry(outlined_transition_entry)\n"
ORIGINAL_CONTRACT = "Stable resident request/reply/state roots with every mutable root physically disjoint from the others."


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }


def read_inputs():
    saved = {}
    for name, row in PINS.items():
        data = (ROOT / row["path"]).read_bytes()
        require(identity(data) == {k: row[k] for k in ("bytes", "sha256", "git_blob")},
                "fixed input changed: " + name)
        saved[name] = data
    return saved


def functions(text):
    require(text.startswith(PREFIX), "original closed profile/export header")
    require(text.endswith("\n") and "\r" not in text and "\n\n" not in text,
            "canonical nonblank LF source")
    matches = list(re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n", text))
    rows = [(m.group(1), m.group(0)) for m in matches]
    require(PREFIX + "".join(body for _, body in rows) == text, "complete function partition")
    require(len({name for name, _ in rows}) == len(rows), "duplicate function")
    return rows


def blocks(function):
    header, rest = function.split("\n", 1)
    require(rest.endswith("end\n"), "function end")
    body = rest[:-4]
    starts = list(re.finditer(r"(?m)^block (\w+)\([^\n]*\n", body))
    require(starts and starts[0].start() == 0, "block body partition")
    result = {}
    for i, match in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(body)
        name = match.group(1)
        require(name not in result, "duplicate block")
        result[name] = body[match.start():end]
    require("".join(result.values()) == body, "complete block partition")
    return header + "\n", result


def targets(block):
    term = block.rstrip("\n").split("\n")[-1]
    jump = re.fullmatch(r"  jump (\w+)\([^)]*\)", term)
    branch = re.fullmatch(r"  branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)", term)
    if jump:
        return [jump.group(1)]
    if branch:
        return [branch.group(1), branch.group(2)]
    require(re.fullmatch(r"  ret\([^)]*\)", term) is not None, "unrecognized original terminator")
    return []


def reachable(original_blocks, entry):
    seen = set()
    pending = [entry]
    while pending:
        name = pending.pop()
        require(name in original_blocks, "target missing: " + name)
        if name in seen:
            continue
        seen.add(name)
        pending.extend(targets(original_blocks[name]))
    return [name for name in original_blocks if name in seen]


def compose(saved):
    original = saved["original_source"].decode("ascii")
    mapping = json.loads(saved["mapping"])
    abi = json.loads(saved["original_abi"])
    require(abi["caller_preconditions"][0] == ORIGINAL_CONTRACT, "original stable-root contract")
    require(abi["providers"]["map"]["source_sha256"] == identity(saved["original_source"])["sha256"],
            "original ABI/source binding")
    require(mapping["original_source"] == identity(saved["original_source"]), "mapping original identity")
    old_functions = functions(original)
    require([name for name, _ in old_functions] ==
            [PUBLIC, "valid_book", "read_req", "read_state", "write_word", "reply4"],
            "original function set/order")
    header, old_blocks = blocks(old_functions[0][1])
    require(len(old_blocks) == 74, "original 74 blocks")
    require(header.rstrip("\n") == mapping["original_public_header"], "public signature preserved")
    common = mapping["common_original_blocks"]
    query = mapping["query_original_blocks"]
    transition = mapping["transition_original_blocks"]
    require(common == ["start", "short", "request_min", "state_extent", "inspect", "phase",
                       "bad_request", "bad_book"], "fixed common partition")
    require(query == reachable(old_blocks, "admit_size"), "complete original query closure")
    require(transition == reachable(old_blocks, "transition_kind"), "complete original transition closure")
    require(set(common) | set(query) | set(transition) == set(old_blocks), "all original blocks covered")
    old_term, new_term = mapping["phase_original_terminator"], mapping["phase_new_terminator"]
    require(old_blocks["phase"].count(old_term) == 1, "unique original phase terminator")
    common_body = "".join(old_blocks[name] for name in common).replace(old_term, new_term)
    main = header + common_body + mapping["additional_main_call_blocks"] + "end\n"
    query_fn = QUERY_HEADER + "".join(old_blocks[name] for name in query) + "end\n"
    transition_fn = (TRANSITION_HEADER + mapping["additional_transition_entry"]
                     + "".join(old_blocks[name] for name in transition) + "end\n")
    candidate = PREFIX + main + "".join(body for _, body in old_functions[1:]) + query_fn + transition_fn
    candidate_bytes = candidate.encode("ascii")
    require(identity(candidate_bytes) == EXPECTED_SOURCE, "exact frozen candidate")
    new_functions = dict(functions(candidate))
    require(len(new_functions) == 8, "candidate function count")
    for row, (name, old_body) in zip(mapping["original_helpers"], old_functions[1:]):
        require(row["name"] == name and new_functions[name] == old_body, "whole helper preserved")
        require(row["bytes"] == len(old_body.encode("ascii")) and
                row["sha256"] == hashlib.sha256(old_body.encode("ascii")).hexdigest(),
                "original helper digest")
    occurrences = 0
    for row in mapping["block_mappings"]:
        name = row["name"]
        require(row["bytes"] == len(old_blocks[name].encode("ascii")) and
                row["sha256"] == hashlib.sha256(old_blocks[name].encode("ascii")).hexdigest(),
                "original block digest: " + name)
        for owner in row["candidate_functions"]:
            _, new_blocks = blocks(new_functions[owner])
            copied = new_blocks[name]
            if name == "phase":
                require(copied.count(new_term) == 1, "unique new phase edge")
                copied = copied.replace(new_term, old_term)
            require(copied == old_blocks[name], "inverse original block: " + name)
            occurrences += 1
    require(occurrences == 76, "74 old blocks and two explicit bad_request duplicates")
    for name, function in new_functions.items():
        new_header, new_blocks = blocks(function)
        for body in new_blocks.values():
            require(all(target in new_blocks for target in targets(body)), "intra-function CFG closure: " + name)
        signature = re.fullmatch(
            r"fn \w+\(([^)]*)\) -> \((?:u32|u64|bool)\) effects\(([^)]*)\) entry\(\w+\)\n",
            new_header)
        require(signature is not None, "fixed signature shape")
        arguments = signature.group(1).split(",") if signature.group(1) else []
        words = sum(2 if item.split(":")[1] in ("readbuf", "mutbuf") else 1 for item in arguments)
        require(words <= 6, "no new stack-passed function arguments")
    require(candidate.count(" = call(") == 54 and len(re.findall(r"(?m)^block ", candidate)) == 103,
            "candidate call/block inventory")
    require(len(re.findall(r"(?m)^  \w+:\w+ = ", candidate)) == 494 and
            len(re.findall(r"(?m)^  _ = ", candidate)) == 1, "typed-value/unit inventory")
    return candidate_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--check", action="store_true", help="compare frozen source without writing it")
    choice.add_argument("--output-directory", type=Path, help="fresh directory for one reproduced HIA file")
    args = parser.parse_args()
    saved = read_inputs()
    candidate = compose(saved)
    if args.check:
        require((ROOT / OUTPUT).read_bytes() == candidate, "checked candidate differs")
    else:
        destination = args.output_directory
        require(not destination.exists(), "output directory must be fresh")
        destination.mkdir(parents=True)
        target = destination / OUTPUT
        target.parent.mkdir(parents=True)
        target.write_bytes(candidate)
        require(target.read_bytes() == candidate, "written candidate readback")
    require(read_inputs() == saved, "source inputs changed during text composition")
    print(json.dumps({
        "schema": "heptakernel.anon-map-outlined-author.v1",
        "status": "TEXT_COMPOSITION_CHECK_PASS",
        "mode": "check" if args.check else "write",
        "source": identity(candidate),
        "original_block_occurrences": 76,
        "whole_original_helpers": 5,
        "source_model_entries": 0,
        "compiler_processes": 0,
        "linker_processes": 0,
        "native_entries": 0,
        "hardware_or_runtime_qualification": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
