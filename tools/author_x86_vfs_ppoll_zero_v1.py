#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind an additive ppoll-zero leaf and an unapplied same-object patch.

Only stdlib byte/text checks are used. No HIA parser, model, compiler, loader,
decoder, guest, subprocess or previous qualification is run. --check never
writes source files. --require-integrated checks exact current candidate bytes,
not execution or default adoption. The fixed poll0 provider must already match
its independently reviewed SSA repair; this tool does not modify that provider.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = "tools/author_x86_vfs_ppoll_zero_v1.py"
DOC = "docs/native-x86-vfs-ppoll-zero-v1.md"
PINS = json.loads(r"""{"provider":{"path":"src/x86_vfs_poll_zero_v1.hepta","mode":"100644","git_blob":"9c74b5a73fc0c469ebbbf7163dc05375d34fe812","bytes":21085,"sha256":"6345678a7c021d350c8d10f487fece603eb3d2196e47888cd224a5f8fceeb2b7"},"source":{"path":"src/x86_vfs_ppoll_zero_v1.hepta","mode":"100644","bytes":23455,"sha256":"cfc920aecd863e3b1606f55bf453e5536e95cc91b269e804a06d85b511d01044","git_blob":"f342712a6d1b67f8285f48bbf17809b6d6ff59da"},"abi":{"path":"compatibility/native-x86-vfs-ppoll-zero-v1-abi.json","mode":"100644","bytes":14781,"sha256":"fa2fcf9de0ba168b1f335582cfa6e7f60a100e98db6466e5b3703de1196cf023","git_blob":"199680b7940618d7f470223ce68bb020aa434af8"},"source_delta":{"path":"compatibility/x86-vfs-ppoll-zero-v1-source-delta.json","mode":"100644","bytes":4463,"sha256":"ba5431d225becd30fcce9db9d31f7bedf79e993800b491ee59583fa012db565d","git_blob":"c5dc909cedbd90a29519cb9e44a490a0ec89ec69"},"production_delta":{"path":"compatibility/x86-vfs-ppoll-zero-v1-production-source-delta.json","mode":"100644","bytes":15904,"sha256":"0e5587f71e1ca5bbebce9bfb370d36b887696e696c369bd3d1033595e343fb8a","git_blob":"834e1c05b2d6b523ed1c54aed553566a4459f990"},"patch":{"path":"compatibility/x86-vfs-ppoll-zero-v1-production.patch","mode":"100644","bytes":12755,"sha256":"1b3ffc6fe1bf5909ef9900f4b2b180ba80a0964a261e6de17fd0d6a368ab6978","git_blob":"61cb204b1309ea71102bd5fc940aa25a65f13181"},"linux_lock":{"path":"compatibility/native-x86-vfs-ppoll-zero-v1-linux-source-lock.json","mode":"100644","bytes":27586,"sha256":"37fe0d800bbb670f5515890563468fcfb349f29ffdcd5809dbab90a0bda4df13","git_blob":"25a095e4e8b3c94293a51625a475251045d2ff35"},"cases":{"path":"tests/x86_vfs_ppoll_zero_v1_cases.py","mode":"100644","bytes":34116,"sha256":"f685d987a7eab814e2bf2f6d25af2c16f94eddb5a591862d68dc62d614183147","git_blob":"400ac3fcacddd49503b11c70fb1211ca3481a48d"},"model_provider":{"path":"tests/x86_vfs_poll_zero_v1_cases.py","mode":"100644","git_blob":"3a81dde0349f015e7cb902d3445db4469d3269a2","bytes":33031,"sha256":"fd567e1c64e6e3087fd554b36ecba92e28299e969aa86383a9bda74d5bc1deac"},"dispatcher_original":{"path":"src/x86_linux_vfs_dispatch.hepta","mode":"100644","bytes":24999,"sha256":"0e071e8b6bd18c86141df76ac9543ce178fed96fb295acebb47f9581dc434bbc","git_blob":"f353cd7c91e2a376de177b3787416d5c3fcfa7d2"},"builder_original":{"path":"tools/build_hia_linux_vfs_dispatch.py","mode":"100644","bytes":20145,"sha256":"5036a5bce30cf1f74511672dbdb462a2bdb9028622446f67ef02d2bd8abcf33f","git_blob":"025249d1cdd989bc003f0fa8448582ae1d417fb6"},"dispatcher_before":{"git_blob":"0995ecdad841107b4f1ab7f003ea6b360c37a9ac","bytes":46951,"sha256":"20cdbd86c1fad38ff01b334cf6677acdfe33b1900e46e8886f0052414a580d98","path":"src/x86_linux_vfs_dispatch.hepta","mode":"100644"},"dispatcher_after":{"path":"src/x86_linux_vfs_dispatch.hepta","mode":"100644","bytes":58201,"sha256":"5e2696f81781dd0a9e4c9c6ad1f10844cad1b56661696ec45db63d7c293d3e8a","git_blob":"8454196873c5ff8081a6eb5e80eb54250e58f681"},"builder_before":{"path":"tools/build_hia_linux_vfs_dispatch.py","mode":"100644","bytes":20347,"sha256":"4c7b0727f88cef3c9919bf8dc41be5dccaa36d72f29551cac46b47bee6afc5d7","git_blob":"cca3b93588a95dae78a3adcd703f7a8b3b5d15db"},"builder_after":{"path":"tools/build_hia_linux_vfs_dispatch.py","mode":"100644","bytes":20649,"sha256":"ef0d42bf7f12b4e2a474cdb79b0b84669e59759a32a254fe8000aaba811bfade","git_blob":"f734049295ac5c9009c27df86f09e6935e243fe8"},"provider_abi":{"path":"compatibility/native-x86-vfs-poll-zero-v1-abi.json","mode":"100644","git_blob":"18ec6e2c9460e82c3515c3b6b1125aaf56e88676","bytes":12108,"sha256":"31d75a02ad94072a57e864d223f330caa907d445a5abb7a6479855aefd6e994c"},"provider_linux_lock":{"path":"compatibility/native-x86-vfs-poll-zero-v1-linux-source-lock.json","mode":"100644","bytes":18334,"sha256":"293d8e685c24a0b85be18f14ee60f8c76c11e64318130fc0780e1f84f9009cd7","git_blob":"31df1a02e625e34701e4fa638df9ff5e4c36db87"},"state_provider":{"path":"src/x86_vfs_fionread_syscalls.hepta","bytes":18363,"sha256":"adfc320ef3fc5dd84c2b97081a35850802c4946bb8a04e02a0cb1738fce8094d","git_blob":"c060e825d8c6f66b72d4bdf9a56e18af564ffc86","mode":"100644"},"disjoint_profile":{"path":"compatibility/hia-link-disjoint-toolchain-lock.json","bytes":4436,"sha256":"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04","git_blob":"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f","mode":"100644"},"subviews_profile":{"path":"compatibility/hia-link-subviews-toolchain-lock.json","bytes":3638,"sha256":"77f9405a6238bd774037fe639ac547d7bee0a1431fca237148dd61cd095b86c1","git_blob":"69fe70f1f9cce616b0dbd088778d9f73a94cd493","mode":"100644"}}""")
SOURCE = PINS["source"]["path"]
ABI = PINS["abi"]["path"]
LOCK = PINS["linux_lock"]["path"]
DISPATCHER = PINS["dispatcher_before"]["path"]
BUILDER = PINS["builder_before"]["path"]

def require(value, message):
    if not value:
        raise ValueError(message)

def identity(data):
    require(type(data) is bytes, "identity requires bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}

def match(data, row):
    return identity(data) == {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def read(root, path):
    p = Path(root) / path
    mode = p.lstat().st_mode
    require(stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o644,
            "regular mode0644 source required: " + path)
    return p.read_bytes()

def pinned(root, row):
    data = read(root, row["path"])
    require(match(data, row), "fixed source identity changed: " + row["path"])
    return data

def replace_once(source, before, after):
    require(source.count(before) == 1, "source anchor not unique")
    return source.replace(before, after, 1)

def function(source, name):
    rows = re.findall(r"^fn " + re.escape(name) + r"\([^\n]*\n.*?^end\n", source, re.M | re.S)
    require(len(rows) == 1, "function missing or repeated: " + name)
    return rows[0]

def require_unique_values(source):
    """Reject repeated SSA definitions across blocks of the same function.

    Function-signature parameters repeat the entry-block declaration by syntax;
    only block parameters and instruction results are value definitions here.
    This text gate supplements, and does not replace, the qualified compiler.
    """
    functions = re.findall(r"^fn ([A-Za-z0-9_]+)\([^\n]*\n(.*?)^end\n",
                           source, re.M | re.S)
    require(bool(functions), "missing complete functions for SSA name check")
    for function, body in functions:
        names = re.findall(r"^  ([A-Za-z0-9_]+):[A-Za-z0-9_]+ = ", body, re.M)
        for parameters in re.findall(r"^block [A-Za-z0-9_]+\(([^\n]*)\)\n", body, re.M):
            names.extend(item.split(":", 1)[0].strip()
                         for item in parameters.split(",") if item.strip())
        duplicates = sorted({name for name in names if names.count(name) > 1})
        require(not duplicates, "repeated SSA definitions in " + function +
                ": " + ", ".join(duplicates))

def generate(root=ROOT):
    """Exact text derivation from the repaired and immutable poll0 provider."""
    original = pinned(root, PINS["provider"]).decode("utf-8")
    delta = json.loads(pinned(root, PINS["source_delta"]))
    require(delta["provider"] == PINS["provider"], "source-delta provider mismatch")
    result = original
    for before, after in delta["renames"]:
        require(before in result and after not in result, "rename is not uniquely invertible")
        result = result.replace(before, after)
    before = delta["timeout_before"].replace("poll0_", "ppoll0_")
    result = replace_once(result, before, delta["timeout_after"])
    result = replace_once(result, delta["number_before"], delta["number_after"])
    result = replace_once(result, delta["number_operand_before"], delta["number_operand_after"])
    result = replace_once(result, delta["insert_before"],
                          delta["invalid_timeout_insertion"] + delta["insert_before"])
    require_unique_values(result)
    require(match(result.encode(), PINS["source"]), "generated leaf identity differs")
    old_names = re.findall(r"^fn ([A-Za-z0-9_]+)\(", original, re.M)
    new_names = re.findall(r"^fn ([A-Za-z0-9_]+)\(", result, re.M)
    require(len(old_names) == 11 and len(new_names) == 11, "unexpected private function set")
    for name in old_names:
        if name == "native_vfs_poll_zero_v1":
            continue
        derived = name.replace("poll0_", "ppoll0_")
        require(function(result, derived).replace("ppoll0_", "poll0_") ==
                function(original, name), "private helper changed beyond prefix: " + name)
    return result

def current_source_states(root=ROOT):
    states = {}
    for role, path in (("dispatcher", DISPATCHER), ("builder", BUILDER)):
        data = read(root, path)
        candidates = (("baseline", PINS[role + "_original"]),
                      ("poll0", PINS[role + "_before"]),
                      ("ppoll0", PINS[role + "_after"]))
        accepted = [label for label, row in candidates if match(data, row)]
        require(len(accepted) == 1, "unexpected current source state: " + path)
        states[role] = accepted[0]
    require(states["dispatcher"] == states["builder"],
            "dispatcher and metadata are at different source stages")
    return states

def check_production(root, leaf, states):
    delta = json.loads(pinned(root, PINS["production_delta"]))
    require(delta["identities"] == {key: PINS[key] for key in
            ("dispatcher_before", "dispatcher_after", "builder_before", "builder_after")},
            "production delta identities differ")
    require(delta["patch"] == PINS["patch"], "production patch pin differs")
    require(delta["standalone_entry"] == PINS["source"], "production leaf pin differs")
    pinned(root, PINS["patch"])
    appended = function(leaf, "native_vfs_ppoll_zero_v1").replace("ppoll0_", "poll0_")
    require(delta["appended_entry"] == appended, "production entry/helper remap differs")
    if states["dispatcher"] == "baseline":
        return {"state": "POLL0_PREREQUISITE_NOT_INSTALLED",
                "candidate_entry_bound": True, "whole_candidate_rederived": False}
    before = read(root, DISPATCHER).decode()
    builder = read(root, BUILDER).decode()
    if states["dispatcher"] == "ppoll0":
        require(before.endswith(appended), "missing exact appended ppoll entry")
        before = replace_once(before[:-len(appended)], delta["branch_after"], delta["branch_before"])
        builder = replace_once(builder, delta["builder_after"], delta["builder_before"])
    require(match(before.encode(), PINS["dispatcher_before"]), "dispatcher inverse differs")
    require(match(builder.encode(), PINS["builder_before"]), "builder inverse differs")
    candidate = replace_once(before, delta["branch_before"], delta["branch_after"]) + appended
    candidate_builder = replace_once(builder, delta["builder_before"], delta["builder_after"])
    require_unique_values(candidate)
    require(match(candidate.encode(), PINS["dispatcher_after"]), "complete dispatcher candidate differs")
    require(match(candidate_builder.encode(), PINS["builder_after"]), "complete builder candidate differs")
    require(candidate.splitlines()[:17] == before.splitlines()[:17], "public header/imports changed")
    for name in re.findall(r"^fn ([A-Za-z0-9_]+)\(", before, re.M):
        if name != "native_linux_vfs_dispatch":
            require(function(candidate, name) == function(before, name),
                    "existing private function changed: " + name)
    require(len(re.findall(r"^fn ", candidate, re.M)) == 15, "merged function count differs")
    return {"state": states["dispatcher"], "candidate_entry_bound": True,
            "whole_candidate_rederived": True, "current_candidate_installed":
            states["dispatcher"] == "ppoll0", "added_production_objects": 0}

def source_paths(root=ROOT):
    root = Path(root)
    lock = json.loads(pinned(root, PINS["linux_lock"]))
    names = {AUTHOR, DOC}
    names.update(row["path"] for row in PINS.values() if isinstance(row, dict) and "path" in row)
    names.update(row["retained_path"] for row in lock["originals"])
    names.update(row["path"] for row in lock["project_contract_sources"])
    return sorted(root / name for name in names)

def check(root=ROOT, *, require_integrated=False):
    root = Path(root)
    paths = source_paths(root)
    before_inputs = {str(p.relative_to(root)): identity(read(root, str(p.relative_to(root)))) for p in paths}
    for key in ("provider", "source", "abi", "source_delta", "production_delta",
                "patch", "linux_lock", "cases", "model_provider", "provider_abi",
                "provider_linux_lock", "state_provider", "disjoint_profile", "subviews_profile"):
        pinned(root, PINS[key])
    leaf = generate(root)
    abi = json.loads(read(root, ABI))
    require(abi["source_identity"] == PINS["source"], "ABI source binding differs")
    require(abi["exports"][0]["name"] == "native_vfs_ppoll_zero_v1",
            "ABI export differs")
    require(abi["exports"][0]["physical_words"] == 6, "ABI physical word count differs")
    require(abi["request_layout"]["sigmask"]["offset"] == 64 and
            abi["request_layout"]["sigsetsize"]["offset"] == 48,
            "R10/R8 capture positions changed")
    lock = json.loads(read(root, LOCK))
    require(lock["upstream"]["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "Linux revision changed")
    require(len(lock["originals"]) == 19 and len(lock["regions"]) == 30,
            "original source set changed")
    originals = {}
    for row in lock["originals"]:
        data = read(root, row["retained_path"])
        require(match(data, row), "Linux original changed: " + row["upstream_path"])
        originals[row["upstream_path"]] = data
    for region in lock["regions"]:
        data = originals[region["source_path"]]
        lines = data.splitlines(keepends=True)
        offset = sum(len(x) for x in lines[:region["first_line"] - 1])
        selected = b"".join(lines[region["first_line"] - 1:region["last_line"]])
        require(offset == region["byte_offset"] and len(selected) == region["bytes"],
                "source-region geometry changed: " + region["id"])
        require(hashlib.sha256(selected).hexdigest() == region["sha256"],
                "source-region bytes changed: " + region["id"])
    for row in lock["project_contract_sources"]:
        pinned(root, row)
    states = current_source_states(root)
    production = check_production(root, leaf, states)
    require(not require_integrated or states["dispatcher"] == "ppoll0",
            "exact ppoll candidate is not installed")
    after_inputs = {str(p.relative_to(root)): identity(read(root, str(p.relative_to(root)))) for p in paths}
    require(after_inputs == before_inputs, "source inputs changed during check")
    return {"schema": "heptakernel.x86-vfs-ppoll-zero-v1.author-source-check.v1",
            "status": "SOURCE_BOUND", "source": identity(leaf.encode()),
            "source_inputs": after_inputs, "current_source_states": states,
            "production": production, "require_integrated": require_integrated,
            "function_scope_ssa_names_unique": True,
            "original_linux_files": len(originals), "mapped_linux_regions": 30,
            "standalone_functions": 11, "candidate_merged_functions": 15,
            "source_files_written": 0, "project_imports": 0,
            "models": 0, "tests": 0, "ast": 0, "source_vm": 0,
            "compilers": 0, "loaders": 0, "targets": 0, "decoders": 0,
            "guests": 0, "default_runtime_adopted": False,
            "full_linux_acceptance": "HOLD"}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true", required=True)
    parser.add_argument("--require-integrated", action="store_true")
    args = parser.parse_args()
    print(json.dumps(check(args.root, require_integrated=args.require_integrated),
                     sort_keys=True, indent=2))

if __name__ == "__main__":
    main()
