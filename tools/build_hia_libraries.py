#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build fixed ordinary HIA libraries into a fresh, separately recorded directory."""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import json
import os
import re
import resource
import signal
import stat
import struct
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = REPO / "compatibility/hia-library-components.json"
SOURCE_PROFILE = "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf"
METADATA_PROFILE = {"section": ".hia.abi", "magic": "HIALVW01",
                    "contract": 1, "external_calls": 0}
METADATA_PROFILE_V2 = {"section": ".hia.abi", "magic": "HIALVW01", "contract": 1}
MAX_COMPONENTS = 10
MAX_MANIFEST_COMPONENTS = 64
MAX_SOURCE = 65536
MAX_FILE = 1024 ** 2
MAX_REPORT = 1024 ** 2
TIMEOUT = 120
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
SECTION = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")
RELA = struct.Struct("<QQq")


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def canonical_object(raw, metadata, config, expected_relocations=()):
    """Check complete producer layout independently of metadata observation."""
    need(len(raw) >= 64 + 8 * 64, "short ELF object")
    header = ELF_HEADER.unpack_from(raw)
    headers_at = header[6]
    need(headers_at <= len(raw) and len(raw) - headers_at == 8 * 64, "section table extent")
    rows = [SECTION.unpack_from(raw, headers_at + i * 64) for i in range(8)]
    text_bytes = rows[1][5]
    need(0 < text_bytes <= len(raw) - 64, "text size")
    symbols_at = (64 + text_bytes + 7) & ~7
    order = metadata["source_export_order"] + metadata["source_import_order"]
    names = (b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
             + config["section"].encode() + b"\0")
    strings = b"\0" + b"".join(name.encode("ascii") + b"\0" for name in order)
    symbol_bytes = (2 + len(order)) * 24
    strings_at = symbols_at + symbol_bytes
    names_at = strings_at + len(strings)
    reloc_at = (names_at + len(names) + 7) & ~7
    reloc_bytes = config["external_calls"] * 24
    metadata_at = reloc_at + reloc_bytes
    metadata_bytes = 32 + config["records"] * 320
    expected_end = metadata_at + metadata_bytes
    expected_header = ELF_HEADER.pack(b"\x7fELF\x02\x01\x01" + bytes(9),
        1, 62, 1, 0, 0, expected_end, 0, 64, 0, 0, 64, 8, 4)
    need(raw[:64] == expected_header and len(raw) == expected_end + 512, "canonical header and EOF")
    expected_rows = [
        (0,) * 10,
        (1, 1, 6, 0, 64, text_bytes, 0, 0, 16, 0),
        (7, 2, 0, 0, symbols_at, symbol_bytes, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, names_at, len(names), 0, 0, 1, 0),
        (33, 1, 0, 0, names_at + len(names), 0, 0, 0, 1, 0),
        (49, 4, 0, 0, reloc_at, reloc_bytes, 2, 1, 8, 24),
        (60, 1, 0, 0, metadata_at, metadata_bytes, 0, 0, 8, 0),
    ]
    need(rows == expected_rows, "canonical sections")
    need(raw[64 + text_bytes:symbols_at] == bytes(symbols_at - 64 - text_bytes)
         and raw[names_at + len(names):reloc_at] == bytes(reloc_at - names_at - len(names)), "padding")
    need(raw[strings_at:names_at] == strings and raw[names_at:names_at + len(names)] == names,
         "complete string tables")
    need(raw[symbols_at:symbols_at + 48] == bytes(24) + SYMBOL.pack(0, 3, 0, 1, 0, 0),
         "null and local section symbols")
    need(config["records"] == len(order)
         and config["external_calls"] == len(expected_relocations), "Canonical record counts")
    need(len(order) == len(set(order)), "Canonical ABI names must be unique")
    import_indices = {name: index + 2 for index, name in enumerate(order)
                      if name in metadata["imports"]}
    counts = {name: 0 for name in metadata["source_import_order"]}
    encoded_relocations = bytearray()
    relocation_records, previous_end = [], 0
    for relocation in expected_relocations:
        name, target = relocation["import"], relocation["offset"]
        need(name in import_indices and relocation["type"] == 4 and relocation["addend"] == -4,
             "Canonical PLT32 import binding")
        need(type(target) is int and 0 < target <= text_bytes - 4 and target >= previous_end,
             "Canonical disjoint patch interval")
        previous_end = target + 4
        need(raw[64 + target - 1:64 + target + 4] == b"\xe8\0\0\0\0",
             "Canonical CALL opcode and zero displacement")
        symbol_index = import_indices[name]
        encoded_relocations += RELA.pack(target, (symbol_index << 32) | 4, -4)
        counts[name] += 1
        relocation_records.append({"offset": target, "import": name, "symbol_index": symbol_index,
                                   "type": 4, "addend": -4, "patch_bytes": 4})
    need(all(counts[name] == metadata["imports"][name]["call_sites"] for name in counts),
         "Canonical per-import relocation tally")
    need(raw[reloc_at:metadata_at] == encoded_relocations, "Complete canonical relocations")
    expected_metadata = bytearray(config["magic"].encode() + struct.pack("<3Q", 1, len(order), 320))
    offset, spans = 1, []
    for index, name in enumerate(order):
        symbol = SYMBOL.unpack_from(raw, symbols_at + (index + 2) * 24)
        exported = name in metadata["exports"]
        row = metadata["exports" if exported else "imports"][name]
        need(symbol[:4] == (offset, 18, 0, 1 if exported else 0), "canonical symbol identity")
        if exported:
            value, size = symbol[4:]
            need(size > 0 and value <= text_bytes and size <= text_bytes - value, "export span")
            spans.append((value, value + size, name))
        else:
            need(symbol[4:] == (0, 0), "undefined import value")
        params = row["parameters"]
        expected_metadata += struct.pack("<5Q", 2 if exported else 1, len(name), len(params), row["result"], row["effects"])
        expected_metadata += struct.pack("<16Q", *(params + [0] * (16 - len(params))))
        expected_metadata += name.encode().ljust(128, b"\0")
        expected_metadata += struct.pack("<3Q", index + 2, row["call_sites"], config["contract"])
        offset += len(name) + 1
    spans.sort()
    need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "export spans overlap")
    need(raw[metadata_at:expected_end] == expected_metadata, "complete canonical metadata")
    return {"complete_canonical_layout_checked": True, "complete_metadata_checked": True,
            "complete_relocations_checked": True, "relocations": relocation_records,
            "import_call_counts": counts,
            "metadata": identity(bytes(expected_metadata)), "text": identity(raw[64:64 + text_bytes]),
            "export_spans": [{"name": n, "offset": a, "bytes": b - a} for a, b, n in spans]}


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 ** 2, 1024 ** 2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def read_bounded(path, maximum):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink(),
         "Expected regular file: " + str(path))
    need(0 <= before.st_size <= maximum, "Input size limit: " + str(path))
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns,
                        s.st_ctime_ns, s.st_mode)
    with path.open("rb") as stream:
        need(fields(os.fstat(stream.fileno())) == fields(before),
             "Input replaced while opening: " + str(path))
        raw = stream.read(maximum + 1)
        after_fd = os.fstat(stream.fileno())
    after = path.lstat()
    need(len(raw) <= maximum and fields(before) == fields(after_fd) == fields(after),
         "Input changed while reading: " + str(path))
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode), **identity(raw)}


def reject_constant(value):
    raise ValueError("Non-finite JSON constant: " + value)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "Duplicate JSON key: " + key)
        result[key] = value
    return result


def digest_shape(value, maximum, label):
    need(type(value) is dict and set(value) == {"bytes", "sha256"}, label + " identity fields")
    need(type(value["bytes"]) is int and 0 < value["bytes"] <= maximum, label + " size")
    need(type(value["sha256"]) is str
         and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None, label + " SHA256")


def source_parts(relative):
    need(type(relative) is str and "\\" not in relative, "POSIX source path")
    pure = PurePosixPath(relative)
    need(not pure.is_absolute() and pure.parts and pure.parts[0] == "src"
         and len(pure.parts) >= 2 and not any(x in ("", ".", "..") for x in relative.split("/")),
         "Source must be a contained src/ path")
    need(relative.endswith((".hepta", ".hepta.in")), "HIA source suffix")
    return pure


def source_path(relative):
    pure = source_parts(relative)
    path = REPO.joinpath(*pure.parts)
    need(path.resolve(strict=True) == path, "Source path contains a symlink")
    return path


def abi_signature(row, contract):
    """Consumer call counts are not part of the provider's typed signature."""
    return (row["name"], tuple(row["parameters"]), row["result"],
            row["effects"], contract)


def validate_abi_row(row, imported=False):
    fields = {"name", "parameters", "result", "effects", "call_sites"}
    if imported:
        fields |= {"provider", "contract"}
    need(type(row) is dict and set(row) == fields, "Import fields" if imported else "Export fields")
    need(type(row["name"]) is str
         and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", row["name"]) is not None,
         "ASCII ABI symbol name")
    params = row["parameters"]
    need(type(params) is list and len(params) <= 16
         and all(type(x) is int and x in (1, 3, 6, 7) for x in params), "Parameter type codes")
    need(type(row["result"]) is int and row["result"] in (1, 3, 5), "Result type code")
    need(type(row["effects"]) is int and row["effects"] in (0, 8, 10, 12, 14), "Ordinary effect mask")
    if imported:
        need(type(row["provider"]) is str
             and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", row["provider"]) is not None,
             "Import provider identifier")
        need(type(row["contract"]) is int and row["contract"] == 1, "Import contract")
        need(type(row["call_sites"]) is int and 1 <= row["call_sites"] <= MAX_FILE // RELA.size,
             "Positive bounded import call count")
    else:
        need(type(row["call_sites"]) is int and row["call_sites"] == 0, "Export call count must be zero")


def dependency_graph(manifest):
    """Check the entire declared graph, including currently unselected components."""
    available = {row["id"]: row for row in manifest["components"]}
    owners, dependencies = {}, {}
    for component in manifest["components"]:
        for export in component["exports"]:
            need(export["name"] not in owners, "Duplicate exported symbol: " + export["name"])
            owners[export["name"]] = (component["id"], export)
    for component in manifest["components"]:
        providers = []
        for imported in component.get("imports", []):
            provider = imported["provider"]
            need(provider in available, "Missing dependency provider: " + provider)
            owner = owners.get(imported["name"])
            need(owner is not None and owner[0] == provider,
                 "Provider does not export the requested symbol: " + imported["name"])
            need(abi_signature(imported, imported["contract"]) ==
                 abi_signature(owner[1], manifest["metadata_profile"]["contract"]),
                 "Import/provider typed signature mismatch: " + imported["name"])
            if provider not in providers:
                providers.append(provider)
        dependencies[component["id"]] = providers
    state = {}
    def visit(name):
        need(state.get(name) != 1, "Dependency cycle: " + name)
        if state.get(name) == 2:
            return
        state[name] = 1
        for provider in dependencies[name]:
            visit(provider)
        state[name] = 2
    for name in available:
        visit(name)
    return dependencies


def validate_manifest(data):
    """Validate bounded metadata and the complete graph without filesystem access."""
    need(type(data) is dict and set(data) == {
        "schema", "source_profile", "compiler", "components", "scope", "metadata_profile"},
        "Manifest fields")
    need(data["schema"] in ("heptakernel.hia-library-components.v1",
                            "heptakernel.hia-library-components.v2"), "Manifest schema")
    version2 = data["schema"] == "heptakernel.hia-library-components.v2"
    expected_profile = METADATA_PROFILE_V2 if version2 else METADATA_PROFILE
    need(type(data["scope"]) is str, "Documentary scope")
    need(data["source_profile"] == SOURCE_PROFILE
         and type(data["metadata_profile"]) is dict
         and data["metadata_profile"] == expected_profile
         and type(data["metadata_profile"]["contract"]) is int
         and (version2 or type(data["metadata_profile"]["external_calls"]) is int),
         "Ordinary library profile")
    digest_shape(data["compiler"], MAX_FILE, "Compiler")
    rows = data["components"]
    need(type(rows) is list and 1 <= len(rows) <= MAX_MANIFEST_COMPONENTS, "Component inventory size")
    identifiers, sources = set(), set()
    base_fields = {"id", "source", "exports", "expected_object", "expected_text",
                   "expected_metadata", "evidence"}
    for row in rows:
        need(type(row) is dict and (set(row) == base_fields or
             (version2 and set(row) == base_fields | {"imports", "expected_relocations"})),
             "Component fields")
        name = row["id"]
        need(type(name) is str and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", name)
             and name not in identifiers, "Unique component identifier")
        identifiers.add(name)
        src = row["source"]
        need(type(src) is dict and set(src) == {"path", "bytes", "sha256"}, "Source fields")
        digest_shape({key: src[key] for key in ("bytes", "sha256")}, MAX_SOURCE, "Source")
        source_parts(src["path"])
        need(src["path"] not in sources, "Duplicate source path")
        sources.add(src["path"])
        for key in ("expected_object", "expected_text", "expected_metadata"):
            digest_shape(row[key], MAX_FILE, key)
        exports, imports = row["exports"], row.get("imports", [])
        need(type(exports) is list and 1 <= len(exports) <= 16, "Export count")
        need(type(imports) is list and len(imports) <= 16, "Import count")
        names = set()
        for imported, signatures in ((False, exports), (True, imports)):
            for signature in signatures:
                validate_abi_row(signature, imported)
                need(signature["name"] not in names, "Duplicate component ABI symbol")
                names.add(signature["name"])
        relocations = row.get("expected_relocations", [])
        need(type(relocations) is list and len(relocations) <= MAX_FILE // RELA.size,
             "Relocation count")
        tally = {imported["name"]: 0 for imported in imports}
        previous_end = 0
        for relocation in relocations:
            need(type(relocation) is dict and set(relocation) == {"offset", "import", "type", "addend"},
                 "Relocation fields")
            offset = relocation["offset"]
            need(type(offset) is int and 0 < offset <= row["expected_text"]["bytes"] - 4
                 and offset >= previous_end, "Ordered disjoint relocation patches")
            previous_end = offset + 4
            need(type(relocation["import"]) is str and relocation["import"] in tally,
                 "Relocation must target a declared import")
            need(type(relocation["type"]) is int and relocation["type"] == 4
                 and type(relocation["addend"]) is int and relocation["addend"] == -4,
                 "Only PLT32 CALL relocations with addend -4")
            tally[relocation["import"]] += 1
        need(all(tally[imported["name"]] == imported["call_sites"] for imported in imports),
             "Import relocation count differs from consumer call_sites")
        need(row["expected_metadata"]["bytes"] == 32 + 320 * (len(exports) + len(imports)),
             "Metadata extent")
        need(type(row["evidence"]) is dict, "Documentary evidence mapping")
    dependency_graph(data)
    return data


def load_manifest(path):
    raw, record = read_bounded(path, MAX_FILE)
    data = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    validate_manifest(data)
    for row in data["components"]:
        source_path(row["source"]["path"])
    return data, raw, record


def requested_component_names(manifest, requested):
    need(type(requested) is str and requested != "", "Select all or comma-separated component identifiers")
    available = {row["id"]: row for row in manifest["components"]}
    names = list(available) if requested == "all" else [x.strip() for x in requested.split(",")]
    need(names and len(names) == len(set(names)), "Select distinct explicit component identifiers")
    need(all(name in available for name in names), "Unknown component identifier")
    return names


def resolve_components(manifest, requested):
    names = requested_component_names(manifest, requested)
    dependencies = dependency_graph(manifest)
    resolved, visited = [], set()
    def visit(name):
        if name in visited:
            return
        visited.add(name)
        for provider in dependencies[name]:
            visit(provider)
        resolved.append(name)
    for name in names:
        visit(name)
    need(1 <= len(resolved) <= MAX_COMPONENTS,
         "Resolved dependency closure exceeds ten components")
    return {"requested": names, "resolved": resolved,
            "dependencies": {name: dependencies[name] for name in resolved}}


def select_components(manifest, requested):
    available = {row["id"]: row for row in manifest["components"]}
    return [available[name] for name in resolve_components(manifest, requested)["resolved"]]


def require_identity(raw, expected, label):
    actual = identity(raw)
    need(all(actual[key] == expected[key] for key in ("bytes", "sha256")),
         label + " complete bytes/SHA256 mismatch")
    return actual


def write_new(path, raw, mode=0o600):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    need(read_bounded(path, max(len(raw), 1))[0] == raw, "Saved bytes changed: " + str(path))


def write_report(path, report):
    raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    need(len(raw) <= MAX_REPORT, "Report size limit")
    temporary = path.with_name(path.name + ".pending")
    write_new(temporary, raw)
    os.replace(temporary, path)


def stop_signal(signum, frame):
    raise RuntimeError("Build interrupted by signal " + str(signum))


def run_compiler(executable, source, work, number, report, report_path):
    label = "compile-" + str(number)
    stdout, stderr = work / (label + ".stdout"), work / (label + ".stderr")
    row = {"component": work.name, "label": label, "argv": [str(executable)],
           "cwd": str(work), "environment": {"PATH": "", "LC_ALL": "C"},
           "stdin": identity(source), "timeout_seconds": TIMEOUT,
           "stdout_path": str(stdout), "stderr_path": str(stderr),
           "exit_code": None, "launched": False}
    need(len(report["commands"]) < 2 * len(report["components"]) <= 2 * MAX_COMPONENTS,
         "Compiler invocation bound")
    report["commands"].append(row)
    write_report(report_path, report)
    process = None
    started = time.monotonic()
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            process = subprocess.Popen([str(executable)], cwd=work, env=row["environment"],
                                       stdin=subprocess.PIPE, stdout=out, stderr=err,
                                       close_fds=True, preexec_fn=limits)
            row.update(launched=True, pid=process.pid)
            process.communicate(source, timeout=TIMEOUT)
    except BaseException as exc:
        row["error"] = type(exc).__name__ + ": " + str(exc)
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait()
        raise
    finally:
        row["elapsed_seconds"] = time.monotonic() - started
        row["launched"] = process is not None
        row["exit_code"] = None if process is None else process.returncode
        for name, path in (("stdout", stdout), ("stderr", stderr)):
            if path.exists():
                path.chmod(0o600)
                row[name] = identity(read_bounded(path, MAX_FILE)[0])
        write_report(report_path, report)
    need(row["exit_code"] == 0 and row["stderr"]["bytes"] == 0,
         "Compiler failed or wrote stderr: " + work.name + "/" + label)
    return read_bounded(stdout, MAX_FILE)[0]


def build(args, manifest, manifest_raw, manifest_record, selected):
    selection = resolve_components(manifest, args.components)
    need([item["id"] for item in selected] == selection["resolved"], "Resolved selection mismatch")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 host required")
    need(args.compiler and args.compiler_sha256 and args.output,
         "Build requires --compiler, --compiler-sha256 and --output")
    need(re.fullmatch(r"[0-9a-fA-F]{64}", args.compiler_sha256) is not None
         and args.compiler_sha256.lower() == manifest["compiler"]["sha256"],
         "Explicit compiler SHA256 must match the manifest")
    requested_compiler = Path(args.compiler).expanduser()
    compiler_path = requested_compiler.resolve(strict=True)
    compiler, compiler_record = read_bounded(compiler_path, MAX_FILE)
    require_identity(compiler, manifest["compiler"], "Compiler")
    builder_path = Path(__file__).resolve()
    builder, builder_record = read_bounded(builder_path, MAX_FILE)
    frozen_sources = []
    for item in selected:
        path = source_path(item["source"]["path"])
        raw, record = read_bounded(path, MAX_SOURCE)
        require_identity(raw, item["source"], "Source " + item["id"])
        lines = raw.splitlines()
        need(len(lines) >= 2 and lines[0] == SOURCE_PROFILE.encode()
             and lines[1] == ("exports(" + ",".join(x["name"] for x in item["exports"]) + ")").encode(),
             "Source profile and exact declared export order")
        frozen_sources.append((item, path, raw, record))

    requested_output = Path(args.output).expanduser()
    need(not requested_output.exists() and not requested_output.is_symlink(),
         "Output directory must be fresh: " + str(requested_output))
    output = requested_output.resolve(strict=False)
    need(not output.exists() and not output.is_symlink(), "Output directory must be fresh: " + str(output))
    output.parent.mkdir(parents=True, exist_ok=True)
    need(output.parent.resolve(strict=True) == output.parent, "Output parent changed")
    output.mkdir(mode=0o700)
    report_path = output / "report.json"
    report = {"schema": "heptakernel.hia-library-build.v2", "status": "STARTED",
              "requested_components": selection["requested"],
              "resolved_components": selection["resolved"],
              "dependency_providers": selection["dependencies"],
              "manifest": manifest_record, "builder": builder_record,
              "compiler": compiler_record, "compiler_requested": str(requested_compiler),
              "output": str(output), "source_profile": SOURCE_PROFILE,
              "planned_compiler_calls": 2 * len(selected), "commands": [],
              "components": [{"id": item["id"], "source": record, "status": "PENDING"}
                             for item, path, raw, record in frozen_sources],
              "bounds": {"maximum_selected_components": MAX_COMPONENTS,
                         "maximum_resolved_components": MAX_COMPONENTS,
                         "compiles_per_component": 2, "timeout_seconds_per_compiler": TIMEOUT,
                         "CPU_seconds_per_child": 120, "AS_bytes_per_child": 2 * 1024 ** 3,
                         "FSIZE_bytes_per_child": MAX_FILE, "CORE_bytes": 0,
                         "source_bytes_per_component": MAX_SOURCE},
              "new_bootstrap_runs": 0, "GCC_calls": 0, "native_entries": 0,
              "guest_entries": 0, "runtime_qualified": False, "full_linux_acceptance": "HOLD",
              "execution_scope": "Direct-child communicate, timeout, kill and wait. No subreaper, independent outer supervisor, or hermetic host SDK is claimed."}
    previous_handlers = {}
    try:
        write_report(report_path, report)
        for signum in (signal.SIGTERM, signal.SIGHUP):
            previous_handlers[signum] = signal.signal(signum, stop_signal)
        executable = output / "compiler"
        write_new(executable, compiler, mode=0o500)
        write_new(output / "manifest.json", manifest_raw)
        objects = output / "objects"
        objects.mkdir(mode=0o700)
        for component, (item, path, source, source_record) in zip(report["components"], frozen_sources):
            work = output / item["id"]
            work.mkdir(mode=0o700)
            write_new(work / "source.hepta.in", source, mode=0o400)
            component["status"] = "STARTED"
            write_report(report_path, report)
            outputs = []
            for number in (1, 2):
                copied, copied_record = read_bounded(executable, MAX_FILE)
                need(copied == compiler and copied_record["mode"] == 0o500, "Staged compiler changed")
                outputs.append(run_compiler(executable, source, work, number, report, report_path))
            need(outputs[0] == outputs[1], "Two complete compiler outputs differ: " + item["id"])
            object_identity = require_identity(outputs[0], item["expected_object"], "Object " + item["id"])
            exports, imports = item["exports"], item.get("imports", [])
            metadata = {"source_export_order": [x["name"] for x in exports],
                        "source_import_order": [x["name"] for x in imports],
                        "imports": {x["name"]: {key: x[key] for key in (
                            "parameters", "result", "effects", "call_sites")} for x in imports},
                        "exports": {x["name"]: {key: x[key] for key in (
                            "parameters", "result", "effects", "call_sites")} for x in exports}}
            profile = {**METADATA_PROFILE, "records": len(exports) + len(imports),
                       "external_calls": sum(x["call_sites"] for x in imports)}
            canonical = canonical_object(outputs[0], metadata, profile,
                                         item.get("expected_relocations", []))
            for key in ("text", "metadata"):
                need(all(canonical[key][field] == item["expected_" + key][field]
                         for field in ("bytes", "sha256")), "Complete expected " + key)
            need(read_bounded(path, MAX_SOURCE)[1] == source_record, "Original source changed")
            target = objects / (item["id"] + ".o")
            write_new(target, outputs[0])
            component.update(status="PASS", object={**object_identity, "path": str(target)},
                             canonical=canonical, metadata=metadata, profile=profile)
            write_report(report_path, report)
        need(requested_compiler.resolve(strict=True) == compiler_path
             and read_bounded(compiler_path, MAX_FILE)[1] == compiler_record, "Original compiler changed")
        need(read_bounded(builder_path, MAX_FILE)[1] == builder_record, "Builder source changed")
        need(read_bounded(Path(manifest_record["path"]), MAX_FILE)[1] == manifest_record, "Manifest changed")
        copied, copied_record = read_bounded(executable, MAX_FILE)
        need(copied == compiler and copied_record["mode"] == 0o500, "Staged compiler changed after compilation")
        need(read_bounded(output / "manifest.json", MAX_FILE)[0] == manifest_raw, "Retained manifest changed")
        for item, path, source, source_record in frozen_sources:
            need(read_bounded(path, MAX_SOURCE)[1] == source_record, "Original source changed after build")
            retained, retained_record = read_bounded(output / item["id"] / "source.hepta.in", MAX_SOURCE)
            need(retained == source and retained_record["mode"] == 0o400, "Retained compiler stdin changed")
            raw_object, object_record = read_bounded(objects / (item["id"] + ".o"), MAX_FILE)
            require_identity(raw_object, item["expected_object"], "Retained object " + item["id"])
            need(object_record["mode"] == 0o600, "Retained object mode changed")
        for command in report["commands"]:
            for stream in ("stdout", "stderr"):
                raw, record = read_bounded(Path(command[stream + "_path"]), MAX_FILE)
                need(identity(raw) == command[stream] and record["mode"] == 0o600,
                     "Retained compiler stream changed")
        need(len(report["commands"]) == report["planned_compiler_calls"]
             and all(row["status"] == "PASS" for row in report["components"]), "Complete selected build")
        report.update(status="PASS", all_original_inputs_unchanged=True,
                      all_retained_outputs_unchanged=True)
    except BaseException as exc:
        report.update(status="FAIL", error=type(exc).__name__ + ": " + str(exc))
        for component in report["components"]:
            if component["status"] == "STARTED":
                component["status"] = "FAIL"
        raise
    finally:
        report["compiler_attempts"] = len(report["commands"])
        report["compiler_calls"] = sum(row["launched"] for row in report["commands"])
        report["compiler_processes_completed"] = sum(row["exit_code"] is not None for row in report["commands"])
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)
        write_report(report_path, report)
        print(json.dumps({"status": report["status"], "report": str(report_path),
                          "compiler_attempts": report["compiler_attempts"],
                          "compiler_calls": report["compiler_calls"],
                          "objects": [row["object"] for row in report["components"] if row["status"] == "PASS"],
                          "native_entries": 0, "guest_entries": 0}, sort_keys=True))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--list", action="store_true", help="List the fixed component inventory; do not execute a compiler")
    parser.add_argument("--components", default="all", help="all or comma-separated roots; dependency closure at most ten")
    parser.add_argument("--compiler", help="Existing standalone compiler file; no PATH search or bootstrap")
    parser.add_argument("--compiler-sha256", help="Explicit SHA256 matching the manifest compiler")
    parser.add_argument("--output", help="Fresh output directory, retained on every outcome")
    args = parser.parse_args(argv)
    manifest, raw, record = load_manifest(Path(args.manifest).expanduser().resolve(strict=True))
    if args.list:
        print(json.dumps({"schema": manifest["schema"], "compiler": manifest["compiler"],
                          "components": [{"id": row["id"], "source": row["source"]["path"],
                                          "exports": [x["name"] for x in row["exports"]],
                                          "imports": row.get("imports", [])}
                                         for row in manifest["components"]]}, indent=2))
        return 0
    return build(args, manifest, raw, record, select_components(manifest, args.components))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("HIA library build interrupted; retained report is not a PASS.", file=sys.stderr)
        raise SystemExit(130)
    except Exception as exc:
        print("HIA library build failed: " + type(exc).__name__ + ": " + str(exc), file=sys.stderr)
        raise SystemExit(1)
