#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read exact linker and candidate dependency bytes; never launch examined code.

This preflight observes a newly supplied, fixed Debian container. It does not
restore historical dependency libraries, execute ld/ldd, or qualify a link.
"""
from pathlib import Path
import argparse
import base64
import hashlib
import json
import os
import re
import stat
import struct
import sys

OWN_PATH = "tools/check_exact_original_linker_dependencies.py"
WORKFLOW_PATH = ".github/workflows/exact-original-linker-dependencies.yml"
PREFIX = "validation/exact-original-linker-dependencies-8180"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
LINKER = "/usr/bin/x86_64-linux-gnu-ld.bfd"
LINKER_ID = {
    "bytes": 1861256,
    "git_blob": "6d18c4bf72892c9c4b92ffa368da1353b696878a",
    "sha256": "d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b",
}
INTERPRETER = "/lib64/ld-linux-x86-64.so.2"
DIRECT_NEEDED = ["libbfd-2.44-system.so", "libctf.so.0", "libjansson.so.4", "libc.so.6"]
FIXED_INPUTS = {
    PREFIX + "/archive-static-inspection.json": (
        37347, "b036f266f423bf1a1abda92e01bbb1dc34f168b63918b23f5c5d373e0fb5acd4"),
    PREFIX + "/archived-input-availability.json": (
        62447, "e2b930862037e24794198ae4f7ae64d44798ff0bba2c40eebfcf2d4878dc7dfc"),
}
PACKAGE_VERSIONS = {
    "binutils": "2.44-3", "binutils-common": "2.44-3",
    "binutils-x86-64-linux-gnu": "2.44-3", "libbinutils": "2.44-3",
    "libctf0": "2.44-3", "libctf-nobfd0": "2.44-3", "libsframe1": "2.44-3",
    "libjansson4": "2.14-2+b3", "python3": "3.13.5-1",
    "git": "1:2.47.3-0+deb13u1", "libc6": "2.41-12+deb13u6",
    "ca-certificates": "20250419+deb13u1",
}
LIBRARY_DIRS = (
    "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
    "/lib64", "/usr/lib64", "/lib", "/usr/lib",
    "/usr/local/lib/x86_64-linux-gnu", "/usr/local/lib",
)
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 96 * 1024 * 1024
MAX_ELF_NODES = 24


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {
        "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete output write")
        path.chmod(0o600)
        need(path.read_bytes() == raw, "complete output self-read")
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def elf_info(raw):
    need(len(raw) >= 64, "ELF header extent")
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    need(h[0][:7] == b"\x7fELF\x02\x01\x01" and h[1] == 3 and h[2] == 62 and h[3] == 1,
         "x86-64 little-endian ET_DYN")
    need(h[8] == 64 and h[9] == 56 and 0 < h[10] <= 64,
         "bounded program header shape")
    need(h[5] + h[9] * h[10] <= len(raw), "program table extent")
    programs = [struct.unpack_from("<IIQQQQQQ", raw, h[5] + i * 56) for i in range(h[10])]
    for p in programs:
        need(p[2] + p[5] <= len(raw), "segment file extent")
    loads = [p for p in programs if p[0] == 1]
    need(loads, "load metadata exists")
    def at(address, size):
        need(type(address) is int and type(size) is int and address >= 0 and size >= 0,
             "nonnegative virtual span")
        matches = [p for p in loads if p[3] <= address and address + size <= p[3] + p[5]]
        need(len(matches) == 1, "one file-backed virtual span")
        return matches[0][2] + address - matches[0][3]
    def unpack(fmt, address):
        return struct.unpack_from(fmt, raw, at(address, struct.calcsize(fmt)))
    interpreters = [p for p in programs if p[0] == 3]
    need(len(interpreters) <= 1, "at most one interpreter")
    interpreter = None
    if interpreters:
        p = interpreters[0]
        value = raw[p[2]:p[2] + p[5]]
        need(1 < len(value) <= 256 and value.endswith(b"\0") and b"\0" not in value[:-1],
             "interpreter string")
        interpreter = value[:-1].decode("ascii")
    ds = [p for p in programs if p[0] == 2]
    need(len(ds) == 1 and ds[0][5] % 16 == 0, "one complete dynamic table")
    dynamic, terminated = [], False
    for off in range(ds[0][2], ds[0][2] + ds[0][5], 16):
        tag, value = struct.unpack_from("<QQ", raw, off)
        if terminated:
            need(tag == value == 0, "zero dynamic table padding")
        elif tag == 0:
            need(value == 0, "zero DT_NULL")
            terminated = True
        else:
            dynamic.append((tag, value))
    need(terminated, "terminated dynamic table")
    def one(tag, optional=False):
        values = [v for t, v in dynamic if t == tag]
        if optional and not values:
            return None
        need(len(values) == 1, "unique dynamic tag " + str(tag))
        return values[0]
    string_address, string_size = one(5), one(10)
    need(0 < string_size <= 4 * 1024 * 1024, "bounded dynamic strings")
    start = at(string_address, string_size)
    strings = raw[start:start + string_size]
    def string(offset):
        need(type(offset) is int and 0 <= offset < len(strings), "dynamic string index")
        end = strings.find(b"\0", offset)
        need(end >= offset, "terminated dynamic string")
        return strings[offset:end].decode("ascii")
    needed = [string(v) for t, v in dynamic if t == 1]
    need(len(needed) <= 32 and len(needed) == len(set(needed)), "bounded unique dependencies")
    for name in needed:
        need(re.fullmatch(r"[A-Za-z0-9_+.-]+", name) and name not in (".", ".."),
             "plain dependency basename")
    soname_offset = one(14, True)
    soname = None if soname_offset is None else string(soname_offset)
    search_paths = [{"tag": t, "value": string(v)} for t, v in dynamic if t in (15, 29)]
    need(not search_paths, "no custom RPATH or RUNPATH accepted by this preflight")
    need(not any(t in (0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff) for t, _ in dynamic),
         "no audit, depaudit, auxiliary or filter hooks")
    flags1 = one(0x6ffffffb, True) or 0
    need(not flags1 & 0x800, "no NODEFLIB search override")
    requirements = []
    verneed, verneed_count = one(0x6ffffffe, True), one(0x6fffffff, True)
    need((verneed is None) == (verneed_count is None), "complete version need pair")
    if verneed is not None:
        need(0 < verneed_count <= 64, "bounded version need count")
        p = verneed
        for i in range(verneed_count):
            version, count, file_name, aux, following = unpack("<HHIII", p)
            need(version == 1 and 0 < count <= 256 and aux >= 16, "version need row")
            library = string(file_name)
            need(library in needed, "version requirement has direct dependency")
            q, versions = p + aux, []
            for j in range(count):
                value_hash, flags, other, name, next_aux = unpack("<IHHII", q)
                versions.append({"name": string(name), "flags": flags, "index": other,
                                 "elf_hash": value_hash})
                need((next_aux == 0) == (j + 1 == count), "version need aux termination")
                if next_aux:
                    need(next_aux >= 16, "version need aux progress")
                    q += next_aux
            requirements.append({"library": library, "versions": versions})
            need((following == 0) == (i + 1 == verneed_count), "version need termination")
            if following:
                need(following >= 16, "version need progress")
                p += following
    definitions = []
    verdef, verdef_count = one(0x6ffffffc, True), one(0x6ffffffd, True)
    need((verdef is None) == (verdef_count is None), "complete version definition pair")
    if verdef is not None:
        need(0 < verdef_count <= 1024, "bounded version definitions")
        p = verdef
        for i in range(verdef_count):
            version, flags, index, count, value_hash, aux, following = unpack("<HHHHIII", p)
            need(version == 1 and 0 < count <= 64 and aux >= 20, "version definition row")
            q, names = p + aux, []
            for j in range(count):
                name, next_aux = unpack("<II", q)
                names.append(string(name))
                need((next_aux == 0) == (j + 1 == count), "version definition aux termination")
                if next_aux:
                    need(next_aux >= 8, "version definition aux progress")
                    q += next_aux
            definitions.append({"name": names[0], "parents": names[1:], "flags": flags,
                                "index": index, "elf_hash": value_hash})
            need((following == 0) == (i + 1 == verdef_count), "version definition termination")
            if following:
                need(following >= 20, "version definition progress")
                p += following
    return {
        "type": h[1], "machine": h[2], "entry": h[4], "interpreter": interpreter,
        "needed": needed, "soname": soname, "search_paths": search_paths,
        "version_requirements": requirements, "version_definitions": definitions,
        "program_headers": [list(p) for p in programs],
        "dynamic_tags": [list(x) for x in dynamic],
        "init_fini_metadata_present": any(t in (12, 13, 25, 26, 32) for t, _ in dynamic),
        "examined_code_invoked": False,
    }


class Reads:
    def __init__(self, output):
        self.output = output
        self.rows = {}
        self.raws = {}
        self.probes = {}
        self.total_bytes = 0

    def capture(self, requested, role):
        requested = str(Path(requested).absolute())
        path = Path(requested)
        resolved = path.resolve(strict=True)
        before = resolved.stat()
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= MAX_FILE_BYTES,
             "bounded regular input: " + requested)
        raw = resolved.read_bytes()
        after = resolved.stat()
        stability = lambda x: (x.st_dev, x.st_ino, x.st_mode, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        need(stability(before) == stability(after) and path.resolve(strict=True) == resolved,
             "input changed during complete read: " + requested)
        need(len(raw) == before.st_size, "complete input bytes")
        if requested in self.rows:
            need(raw == self.raws[requested] and str(resolved) == self.rows[requested]["resolved_path"],
                 "repeated input changed")
            if role not in self.rows[requested]["roles"]:
                self.rows[requested]["roles"].append(role)
            return raw, self.rows[requested]
        self.total_bytes += len(raw)
        need(self.total_bytes <= MAX_TOTAL_BYTES, "bounded complete input set")
        ident = identity(raw)
        destination = self.output / "raw" / ident["sha256"]
        if destination.exists():
            need(destination.is_file() and not destination.is_symlink() and destination.read_bytes() == raw,
                 "deduplicated raw bytes")
        else:
            save(destination, raw)
        row = {
            "requested_path": requested, "resolved_path": str(resolved),
            "original_mode": stat.S_IMODE(before.st_mode), "identity": ident,
            "saved_relative_path": str(destination.relative_to(self.output)), "roles": [role],
        }
        self.rows[requested] = row
        self.raws[requested] = raw
        return raw, row

    def probe(self, path):
        path = str(Path(path).absolute())
        exists = Path(path).exists()
        if path in self.probes:
            need(self.probes[path] == exists, "stable dependency path probe")
        self.probes[path] = exists
        return exists

    def final_readback(self):
        for requested, row in self.rows.items():
            path = Path(requested)
            need(str(path.resolve(strict=True)) == row["resolved_path"], "final path target")
            need(stat.S_IMODE(path.stat().st_mode) == row["original_mode"], "final input mode")
            need(path.read_bytes() == self.raws[requested], "final complete input bytes")
            saved = self.output / row["saved_relative_path"]
            need(saved.is_file() and not saved.is_symlink() and saved.read_bytes() == self.raws[requested],
                 "final complete saved bytes")
            need(stat.S_IMODE(saved.stat().st_mode) == 0o600, "inert evidence mode")
        for path, existed in self.probes.items():
            need(Path(path).exists() == existed, "final dependency probe state")


def package_inventory(raw):
    packages = {}
    for paragraph in raw.decode("utf-8").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace():
                key, sep, value = line.partition(":")
                if sep:
                    fields[key] = value.strip()
        if fields.get("Status") != "install ok installed":
            continue
        name = fields.get("Package")
        if name:
            need(name not in packages, "unique installed package")
            packages[name] = {"version": fields.get("Version"), "architecture": fields.get("Architecture")}
    for name, expected in PACKAGE_VERSIONS.items():
        need(name in packages and packages[name]["version"] == expected,
             "explicit installed package version: " + name)
    return packages


def dependency_closure(reads):
    raw, row = reads.capture(LINKER, "exact-original-linker")
    need(identity(raw) == LINKER_ID, "installed linker must match all exact original bytes")
    first = elf_info(raw)
    need(first["interpreter"] == INTERPRETER and first["needed"] == DIRECT_NEEDED,
         "exact original direct dependency metadata")
    nodes = {}
    queue = []
    def add(path, role):
        raw, source = reads.capture(path, role)
        key = source["resolved_path"]
        if key not in nodes:
            need(len(nodes) < MAX_ELF_NODES, "bounded ELF dependency closure")
            nodes[key] = {"source": source, "ELF": elf_info(raw)}
            queue.append(key)
        return key
    root = add(LINKER, "exact-original-linker")
    interpreter = add(INTERPRETER, "declared-original-ELF-interpreter")
    need(nodes[interpreter]["ELF"]["interpreter"] is None, "loader has no nested interpreter")
    resolutions, edges = {}, []
    def resolve(name):
        if name in resolutions:
            return resolutions[name]
        need(re.fullmatch(r"[A-Za-z0-9_+.-]{1,255}", name) and name not in (".", ".."),
             "bounded dependency filename")
        found = []
        for directory in LIBRARY_DIRS:
            path = Path(directory) / name
            if reads.probe(path):
                key = add(path, "candidate-library:" + name)
                found.append(key)
            for level in ("x86-64-v2", "x86-64-v3", "x86-64-v4"):
                alternate = Path(directory) / "glibc-hwcaps" / level / name
                need(not reads.probe(alternate), "hardware-capability variant needs separate qualification")
        unique = sorted(set(found))
        need(unique, "missing canonical dependency candidate: " + name)
        identities = [nodes[key]["source"]["identity"] for key in unique]
        need(all(value == identities[0] for value in identities), "conflicting canonical dependency candidates")
        for key in unique:
            need(nodes[key]["ELF"]["soname"] == name, "candidate SONAME matches direct request")
        resolutions[name] = unique[0]
        return unique[0]
    position = 0
    while position < len(queue):
        consumer = queue[position]
        position += 1
        metadata = nodes[consumer]["ELF"]
        if metadata["interpreter"] is not None:
            need(metadata["interpreter"] == INTERPRETER, "one fixed interpreter path")
        required = {}
        for item in metadata["version_requirements"]:
            need(item["library"] not in required, "unique version need library")
            required[item["library"]] = item["versions"]
        for name in metadata["needed"]:
            provider = resolve(name)
            supplied = {x["name"] for x in nodes[provider]["ELF"]["version_definitions"]}
            versions = required.get(name, [])
            need(all(x["name"] in supplied for x in versions), "required versions present: " + name)
            edges.append({
                "consumer": consumer, "needed": name, "canonical_candidate": provider,
                "required_versions": versions, "all_required_version_names_present": True,
            })
    return {
        "root": root, "interpreter": interpreter, "nodes": nodes,
        "edges": edges, "canonical_resolutions": resolutions,
        "actual_dynamic_loader_resolution_observed": False,
        "symbol_binding_relocation_or_execution_tested": False,
    }


def output_inventory(output):
    rows = {}
    for path in sorted(output.rglob("*")):
        need(not path.is_symlink(), "no output symlink")
        if path.is_file() and path.name != "report.json":
            rows[str(path.relative_to(output))] = {
                **identity(path.read_bytes()), "mode": stat.S_IMODE(path.stat().st_mode)}
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and __debug__ and not sys.flags.optimize, "invoke Python -I -S -B")
    repository = args.repository.resolve(strict=True)
    output = args.output.absolute()
    need(not output.exists(), "fresh output directory")
    need(repository != output and repository not in output.parents, "output outside checkout")
    output.mkdir(parents=True)
    target = output / "report.json"
    reads = Reads(output)
    report = {
        "schema": "heptakernel.exact-original-linker-dependency-preflight.v1",
        "status": "STARTED",
        "scope": {
            "linker_invocations": 0, "ldd_invocations": 0, "compiler_invocations": 0,
            "emitted_subject_provider_or_guest_entries": 0,
            "explicit_dynamic_loader_or_examined_library_loads_requested": 0,
            "HIA_or_source_model_entries": 0, "project_module_imports_or_exec": 0,
            "system_files_modified_by_checker": False, "runtime_activation": False,
            "actual_98_object_graph_built": False, "full_linux_acceptance": "HOLD",
        },
        "dependency_origin": "New fixed-container package installation; not historical archived library bytes.",
        "argv": list(sys.argv), "python_version": sys.version,
        "github_sha": os.environ.get("GITHUB_SHA"), "github_ref": os.environ.get("GITHUB_REF"),
        "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "declared_container": os.environ.get("HEPTA_DEPENDENCY_CONTAINER_IMAGE"),
        "actual_loader_selection_or_linker_launch_qualified": False,
    }
    try:
        need(os.environ.get("GITHUB_ACTIONS") == "true", "CI-only candidate")
        need(report["github_ref"] == "refs/heads/codex/hia-shared-vm-8180", "fixed development branch")
        need(re.fullmatch(r"[0-9a-f]{40}", report["github_sha"] or ""), "source commit identity")
        need(report["declared_container"] == CONTAINER, "declared fixed container")
        for key in ("LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"):
            need(not os.environ.get(key), "no loader environment override: " + key)
        own_raw, own_row = reads.capture(Path(__file__), "executed-checker-source")
        checkout_raw, _ = reads.capture(repository / OWN_PATH, "checked-out-checker-source")
        need(own_raw == checkout_raw, "same checked-in source bytes")
        for relative in (WORKFLOW_PATH, PREFIX + "/trigger.txt"):
            reads.capture(repository / relative, "source:" + relative)
        raw_trigger = reads.raws[str((repository / PREFIX / "trigger.txt").absolute())]
        need(raw_trigger == b"read-only exact-original-ld dependency preflight v1\n", "fixed trigger bytes")
        for relative, (size, digest) in FIXED_INPUTS.items():
            raw, _ = reads.capture(repository / relative, "frozen-archive-evidence")
            need(len(raw) == size and hashlib.sha256(raw).hexdigest() == digest, "fixed prior evidence")
        report["checker_source"] = identity(own_raw)
        report["historical_archive_binding"] = {
            "linker_inspection_git_blob": "6ef61cfd69638b7424c292dae433f8c43316babd",
            "input_availability_git_blob": "e4a0f209d9f2e16c3635a1fb670c0e74bdd26484",
            "historical_96_objects_and_accounting_2_are_archived": True,
            "historical_views_compiler_files": 43,
            "historical_47_source_and_101_output_files_are_archived": True,
            "historical_graph_or_compiler_inputs_restored_or_executed_in_this_preflight": False,
        }
        status_raw, _ = reads.capture("/var/lib/dpkg/status", "new-container-package-status")
        report["installed_packages"] = package_inventory(status_raw)
        report["required_explicit_package_versions"] = PACKAGE_VERSIONS
        for path in ("/etc/os-release", "/etc/debian_version", "/etc/ld.so.cache", "/etc/ld.so.conf"):
            if reads.probe(path):
                reads.capture(path, "new-container-environment-data")
        conf_directory = Path("/etc/ld.so.conf.d")
        if conf_directory.is_dir():
            report["ld_config_files"] = [str(p) for p in sorted(conf_directory.glob("*.conf"))]
            for path in report["ld_config_files"]:
                reads.capture(path, "new-container-ld-config-data")
        else:
            report["ld_config_files"] = []
        report["dependency_closure"] = dependency_closure(reads)
        reads.final_readback()
        report["inputs"] = reads.rows
        report["dependency_path_probes"] = reads.probes
        report["input_request_count"] = len(reads.rows)
        report["complete_input_bytes_reread"] = True
        report["all_saved_original_files_nonexecutable"] = True
        report["artifact_inventory_excluding_report"] = output_inventory(output)
        report["limitations"] = [
            "This is a static candidate dependency closure and complete byte custody record.",
            "The recorded ld.so.cache and configuration bytes are evidence, not a complete implementation of glibc loader search.",
            "Canonical dependency candidates and required version names were checked; actual loader resolution and symbol relocation were not executed.",
            "An exact linker byte match does not establish a successful future invocation.",
            "No 98-object graph, compiler, model, emitted object, provider or runtime was run.",
            "Package setup in the workflow uses apt/dpkg and ordinary system tools; zero counts here refer to examined linker/subject operations.",
        ]
        report["status"] = "STATIC_DEPENDENCY_PREFLIGHT_PASS_LINK_NOT_RUN"
        raw_report = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        save(target, raw_report)
        reads.final_readback()
        need(output_inventory(output) == report["artifact_inventory_excluding_report"],
             "final complete output inventory")
        need(target.read_bytes() == raw_report, "final complete report readback")
        print(json.dumps({"status": report["status"], "report": identity(raw_report),
                          "ELF_nodes": len(report["dependency_closure"]["nodes"]),
                          "inputs": len(reads.rows), "linker_invocations": 0}, sort_keys=True))
        return 0
    except BaseException as error:
        try:
            target.unlink(missing_ok=True)
        except BaseException:
            pass
        report["status"] = "FAILED"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        report["inputs_captured_before_failure"] = reads.rows
        report["dependency_path_probes"] = reads.probes
        try:
            report["partial_artifact_inventory"] = output_inventory(output)
        except BaseException as secondary:
            report["inventory_error"] = type(secondary).__name__ + ": " + str(secondary)
        try:
            failed = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
            save(target, failed)
        except BaseException:
            try:
                target.unlink(missing_ok=True)
            except BaseException:
                pass
        print(json.dumps({"status": "FAILED", "error_type": type(error).__name__,
                          "message": str(error), "linker_invocations": 0}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
