#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the pinned Kbuild UML header mapping and audit its Kconfig projection."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from linux_recursive_inventory import DEFAULT_LOCK, identity, inventory
from linux_kconfig_include_targets import SOURCE, decode, encode, literal_target, source_context
from linux_kconfig_root_closure import projection

MAKEFILE = b"arch/um/Makefile"
UM_KCONFIG = b"arch/um/Kconfig"
ARCH_X86_UML = b"arch/x86/um/Kconfig"
X86_HOST_LABELS = ("i386", "x86", "x86_64")
# Evaluate only these four lines, retaining exact source bytes. No other Make
# directives (source includes, shell calls, recipes) are extracted or run.
ROUTER = re.compile(
    rb"^HEADER_ARCH[ \t]+:=[ \t]*\$\(SUBARCH\)[ \t]*\n[ \t]*\n"
    rb"ifneq \(\$\(filter \$\(SUBARCH\),x86 x86_64 i386\),\)\n"
    rb"[ \t]+HEADER_ARCH[ \t]*:=[ \t]*x86[ \t]*\nendif\n",
    re.M,
)


def extract_router(blob):
    matches = list(ROUTER.finditer(blob))
    assignments = re.findall(rb"^[ \t]*HEADER_ARCH[ \t]*[:?+!]?=", blob, re.M)
    if len(matches) != 1 or len(assignments) != 2:
        raise ValueError("locked UML HEADER_ARCH assignment shape changed")
    match = matches[0]
    return match.group(), blob.count(b"\n", 0, match.start()) + 1


def header_arch(block, subarch):
    if subarch not in X86_HOST_LABELS:
        raise ValueError("only the explicit x86-family UML profile is admitted")
    checked, _ = extract_router(block)
    if checked != block:
        raise ValueError("refusing arbitrary Make expressions")
    result = subprocess.run(
        ["make", "-rR", "--no-print-directory", "-f", "-", "SUBARCH=" + subarch],
        check=True, capture_output=True, timeout=15,
        env={"PATH": os.defpath, "LC_ALL": "C"},
        input=block + b"\nall:\n\t@printf '%s\\n' '$(HEADER_ARCH)'\n",
    )
    if result.stdout != b"x86\n" or result.stderr:
        raise ValueError("GNU Make did not reproduce the audited x86 header mapping")
    return result.stdout.decode("ascii").strip()


def source_paths(data):
    result = {}
    for line in data:
        row = json.loads(line)
        path = bytes.fromhex(row["path_hex"])
        result[path] = {"mode": row["mode"], "type": row["kind"], "oid": row["oid"]}
    return result


def wants(path):
    name = path.rsplit(b"/", 1)[-1]
    return name == b"Kconfig" or name.startswith((b"Kconfig.", b"Kconfig-")) or path == MAKEFILE


def scoped_objects(paths):
    wanted = {p: v["oid"] for p, v in paths.items() if wants(p)}
    if any(paths[p]["mode"] not in ("100644", "100755") for p in wanted):
        raise ValueError("non-regular file in bounded Kconfig source set")
    return wanted


def read_bodies(repo, paths):
    # No per-file process, no full checkout, and no lazy fetch of missing objects.
    wanted = scoped_objects(paths)
    bodies = {}
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(LC_ALL="C", GIT_NO_LAZY_FETCH="1", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    process = subprocess.Popen(
        ["git", "--no-replace-objects", "-C", str(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env,
    )
    try:
        for identifier in sorted(set(wanted.values())):
            oid = identifier.encode("ascii")
            process.stdin.write(oid + b"\n")
            process.stdin.flush()
            header = process.stdout.readline().split()
            if len(header) != 3 or header[:2] != [oid, b"blob"]:
                raise ValueError("missing or non-blob Kconfig object: " + identifier)
            length = int(header[2])
            if length < 0:
                raise ValueError("invalid blob size")
            blob = process.stdout.read(length)
            if (len(blob) != length or process.stdout.read(1) != b"\n"
                    or identity(b"blob", blob) != oid):
                raise ValueError("Kconfig body hash mismatch: " + identifier)
            bodies[identifier] = blob
        process.stdin.close()
        if process.wait(timeout=15):
            raise ValueError("Git blob reader failed")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdin.close()
        process.stdout.close()
    return {p: bodies[o] for p, o in wanted.items()}, len(bodies)


def lexical_edges(blobs, paths):
    """Build only the input rows needed by the existing projection, not a new lexer."""
    for path, blob in sorted(blobs.items()):
        if path == MAKEFILE:
            continue
        lines = blob.splitlines()
        contexts = source_context(lines)
        for number in sorted(contexts):
            match = SOURCE.fullmatch(lines[number - 1])
            if match is None:
                raise ValueError("inconsistent physical line classifier")
            kind = match[1].decode("ascii")
            operand = match[2]
            status, target, hit = literal_target(path, kind, operand, paths)
            if hit and target not in blobs and hit["mode"] in ("100644", "100755"):
                # A different filename would need a hash-checked blob before we
                # could say all target sources in this subset were examined.
                raise ValueError("tracked include outside Kconfig body subset")
            yield {
                "path_b64": encode(path), "line": number, "kind": kind,
                "operand_b64": encode(operand), "blob_oid": paths[path]["oid"],
                "source_context": contexts[number], "resolution": status,
                "target_path_b64": encode(target) if target is not None else None,
                "target_oid": hit["oid"] if hit else None,
                "target_mode": hit["mode"] if hit else None,
            }


def replay(paths, blobs):
    block, line = extract_router(blobs[MAKEFILE])
    gnu = {host: header_arch(block, host) for host in X86_HOST_LABELS}
    data = list(lexical_edges(blobs, paths))
    results = {}
    verified_paths = {encode(p) for p in blobs}
    for header in ("um", "x86"):
        edges, files, counts = projection(paths, data, {"SRCARCH": "um", "HEADER_ARCH": header})
        target = next(x for x in edges if x["path_b64"] == encode(UM_KCONFIG)
                      and x["operand_b64"] == encode(b'"arch/$(HEADER_ARCH)/um/Kconfig"'))
        for node in files:
            if node["path_b64"] not in verified_paths:
                raise ValueError("reached body outside the authenticated Kconfig subset")
        results[header] = (files, counts, target)
    wrong, correct = (results[k] for k in ("um", "x86"))
    old = {x["path_b64"] for x in wrong[0]}
    new = {x["path_b64"] for x in correct[0]}
    if (wrong[2]["root_route"] != "REACHED_UNRESOLVED_OR_UNFOLLOWABLE"
            or correct[2]["root_route"] != "FOLLOWED_TRACKED_FILE"
            or encode(ARCH_X86_UML) not in new - old or old - new):
        raise ValueError("exact UML profile differential changed")
    return {
        "gnu_make_header_arch_by_explicit_subarch": gnu,
        "makefile_router_first_line": line,
        "makefile_router_sha256": hashlib.sha256(block).hexdigest(),
        "makefile_git_blob": paths[MAKEFILE]["oid"],
        "lexical_rows": len(data),
        "profile_lexical_reachability": {
            k: {"files": len(files), "route_counts": counts, "header_include": target}
            for k, (files, counts, target) in results.items()
        },
        "extra_lexically_reached_paths": [p.decode("utf-8") for p in sorted(decode(x) for x in new - old)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    parser.add_argument("--object-ids-only", action="store_true")
    args = parser.parse_args()
    root, data = inventory(args.repo, json.loads(args.lock.read_bytes()))
    paths = source_paths(data)
    if args.object_ids_only:
        print("\n".join(sorted(set(scoped_objects(paths).values()))))
        return
    blobs, unique = read_bodies(args.repo, paths)
    report = replay(paths, blobs)
    report.update(
        schema="heptakernel.linux-kconfig-uml-header-profile.v1",
        linux_commit=root["commit"], linux_root_tree=root["root_tree"],
        checked_paths=len(blobs), unique_verified_blobs=unique,
        inventory_complete=False, full_rewrite_complete=False,
        evaluated_kconfig_symbols=False, rewrite_acceptance="HOLD",
    )
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
