#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore all 13 released production-runtime compiler inputs without executing them."""
from __future__ import annotations
import argparse
import contextlib
import ctypes
import hashlib
import importlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualification requires assertions")

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "validation/production-runtime-toolchains-v1-20261228/capsules.json"
CATALOG_BYTES = 27458
CATALOG_SHA256 = "f0789525745fafd5c1977ff0b24886b6e8fd0da216f8e5a86a113422b865deeb"
SCHEMA = "heptakernel.production-runtime-toolchain-restoration.v1"
PROFILE_ORDER = ("core", "kernel", "views", "subviews", "disjoint", "capture",
                 "user-frame", "irq", "vm-views", "user-views", "anoncall", "bootcall", "timercall")
MODULES = {
    "kernel": "bootstrap_hia_kernel", "views": "bootstrap_hia_link_views",
    "subviews": "bootstrap_hia_link_subviews", "disjoint": "bootstrap_hia_link_disjoint",
    "capture": "bootstrap_hia_syscall_capture", "user-frame": "bootstrap_hia_user_frame",
    "irq": "bootstrap_hia_irq_user", "vm-views": "bootstrap_hia_vm_views",
    "user-views": "bootstrap_hia_user_views", "anoncall": "bootstrap_hia_anoncall",
    "bootcall": "bootstrap_hia_bootcall", "timercall": "bootstrap_hia_timercall",
}
RUNTIME_FLAGS = tuple("--core-compiler" if name == "core" else "--" + name + "-compiler-dir"
                      for name in PROFILE_ORDER)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pairs(rows):
    result = {}
    for name, value in rows:
        require(name not in result, ("duplicate JSON key", name))
        result[name] = value
    return result


def safe_name(name):
    require(isinstance(name, str) and name and "\\" not in name and "\0" not in name,
            ("invalid relative path", name))
    relative = PurePosixPath(name)
    require(not relative.is_absolute() and str(relative) == name and
            all(part not in ("", ".", "..") for part in relative.parts),
            ("unsafe relative path", name))
    return relative


def read_regular(path, expected=None):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), "canonical regular input required")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, ("regular single-link input", str(path)))
        if expected is not None:
            require(type(expected["bytes"]) is int and before.st_size == expected["bytes"],
                    ("pinned input length", str(path)))
        raw = stream.read()
        after = os.fstat(stream.fileno())
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            ("input changed during read", str(path)))
    require(len(raw) == before.st_size, ("complete input read", str(path)))
    if expected is not None:
        require(sha(raw) == expected["sha256"], ("pinned input SHA256", str(path)))
    return raw


def identity(path):
    path = Path(path)
    raw = read_regular(path)
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                mode=stat.S_IMODE(path.stat().st_mode))


def checked_json(raw):
    return json.loads(raw, object_pairs_hook=pairs)


def load_catalog():
    raw = read_regular(CATALOG, dict(bytes=CATALOG_BYTES, sha256=CATALOG_SHA256))
    catalog = checked_json(raw)
    require(catalog["schema"] == "heptakernel.production-runtime-toolchain-capsules.v1" and
            catalog["status"] == "INTEGRITY_VERIFIED", "catalog schema/status")
    require(catalog["profile_order"] == list(PROFILE_ORDER) and
            set(catalog["profiles"]) == set(PROFILE_ORDER), "exact 13-profile inventory")
    require(set(catalog["capsules"]) == {"ordinary", "kernel_vmviews", "six", "additional"},
            "exact capsule inventory")
    require(catalog["original_reports_unchanged"] is True and
            catalog["original_locks_unchanged"] is True and
            catalog["all_profile_historical_trees_available"] is False,
            "honest release-admitted closure provenance")
    require(catalog["new_compiler_invocations"] == catalog["new_subject_calls"] ==
            catalog["new_guest_executions"] == 0, "data-only capsule preparation")
    for name, flag in zip(PROFILE_ORDER, RUNTIME_FLAGS, strict=True):
        row = catalog["profiles"][name]
        require(row["runtime_flag"] == flag and row["output_directory"] == "profiles/" + name,
                ("profile output/flag", name))
        require(row["validator_module"] == MODULES.get(name), ("original validator", name))
        require(row["compiler"] == ("native-compiler-rebuilt-2" if name == "core" else "compiler-rebuilt-2"),
                ("compiler filename", name))
        require(row["classification"] in ("release-admitted closure", "complete manifest-bound qualification tree"),
                ("profile provenance classification", name))
    return catalog, raw


def check_validator_inputs(catalog):
    require(catalog["validator_inputs"], "validator inputs required")
    for name, expected in catalog["validator_inputs"].items():
        safe_name(name)
        read_regular(ROOT / name, expected)


def checked_members(raw, expected, maximum_payload):
    """Validate all members; never use archive-controlled filesystem extraction."""
    require(type(maximum_payload) is int and maximum_payload >= 0, "payload bound")
    for name, row in expected.items():
        safe_name(name)
        require(type(row["bytes"]) is int and 0 <= row["bytes"] <= maximum_payload,
                ("member length type/bound", name))
        require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
                ("member mode", name))
        require(isinstance(row["sha256"], str) and len(row["sha256"]) == 64 and
                all(c in "0123456789abcdef" for c in row["sha256"]), ("member digest", name))
    seen, total = set(), 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as archive:
        for member in archive:
            name = member.name
            safe_name(name)
            require(name in expected and name not in seen, ("unknown/duplicate member", name))
            require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.isfile() and
                    not member.issparse(), ("regular archive member required", name))
            row = expected[name]
            require(member.size == row["bytes"] and member.mode == row["mode"], ("member size/mode", name))
            total += member.size
            require(total <= maximum_payload, "archive payload bound")
            stream = archive.extractfile(member)
            require(stream is not None, ("member stream", name))
            content = stream.read(member.size + 1)
            require(len(content) == member.size and sha(content) == row["sha256"],
                    ("member content identity", name))
            seen.add(name)
            yield name, content, row
    require(seen == set(expected) and total == maximum_payload, "complete archive inventory/payload")


def capsule_data(catalog):
    capsules, selections = {}, {}
    for label, item in catalog["capsules"].items():
        safe_name(item["archive"]["path"])
        safe_name(item["manifest"]["path"])
        archive_path, manifest_path = ROOT / item["archive"]["path"], ROOT / item["manifest"]["path"]
        raw = read_regular(archive_path, item["archive"])
        manifest_raw = read_regular(manifest_path, item["manifest"])
        manifest = checked_json(manifest_raw)
        require(manifest["schema"] == item["manifest_schema"], ("capsule schema", label))
        require(item["members_field"] in ("files", "members"), "manifest member field")
        members = dict(manifest[item["members_field"]])
        embedded = item["embedded_manifest"]
        if embedded is not None:
            safe_name(embedded)
            require(embedded not in members, "embedded manifest cannot replace a payload")
            members[embedded] = dict(bytes=len(manifest_raw), sha256=sha(manifest_raw), mode=0o644)
        require(len(members) == item["member_count"] and
                sum(row["bytes"] for row in members.values()) == item["payload_bytes"],
                ("fixed capsule totals", label))
        for _ in checked_members(raw, members, item["payload_bytes"]):
            pass
        capsules[label] = dict(raw=raw, members=members, payload_bytes=item["payload_bytes"],
                               archive=identity(archive_path), manifest=identity(manifest_path))
    for profile in PROFILE_ORDER:
        item = catalog["profiles"][profile]
        label, prefix = item["capsule"], item["source_prefix"]
        require(label in capsules and isinstance(prefix, str) and prefix.endswith("/"), "capsule/profile prefix")
        safe_name(prefix[:-1])
        all_members = capsules[label]["members"]
        required = item["required_files"]
        if required is None:
            names = sorted(name for name in all_members if name.startswith(prefix))
        else:
            require(isinstance(required, list) and len(required) == len(set(required)), "unique required files")
            for name in required:
                safe_name(name)
            names = [prefix + name for name in required]
        require(len(names) == item["files"] and names, ("profile file count", profile))
        total = 0
        for member in names:
            require(member in all_members and member.startswith(prefix), ("selected capsule member", member))
            suffix = member[len(prefix):]
            safe_name(suffix)
            target = item["output_directory"] + "/" + suffix
            safe_name(target)
            require(target not in selections, ("duplicate restored path", target))
            row = all_members[member]
            selections[target] = dict(capsule=label, member=member, profile=profile,
                                      bytes=row["bytes"], sha256=row["sha256"], mode=row["mode"])
            total += row["bytes"]
        require(total == item["payload_bytes"], ("profile byte count", profile))
        target = item["output_directory"] + "/" + item["compiler"]
        require(selections[target]["sha256"] == item["compiler_sha256"], ("profile compiler pin", profile))
    require(len(selections) == 3422, "fixed release-admitted file count")
    return capsules, selections


def fresh_output(output):
    output = Path(output)
    require(output.is_absolute() and output == output.resolve(), "absolute canonical output required")
    require(output != ROOT and ROOT not in output.parents, "output must be outside the checkout")
    require(not os.path.lexists(output), "fresh output directory required")
    return output


def write_member(root_fd, name, raw, mode):
    parts = safe_name(name).parts
    current = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=current)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = child
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(parts[-1], flags, 0o600, dir_fd=current)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
    finally:
        os.close(current)


def verify_tree(output, selections, *, report_allowed=False):
    actual, directories = set(), set()
    expected_directories = set()
    for name in selections:
        parent = PurePosixPath(name).parent
        while str(parent) != ".":
            expected_directories.add(str(parent))
            parent = parent.parent
    for path in output.rglob("*"):
        mode = path.lstat().st_mode
        name = path.relative_to(output).as_posix()
        if stat.S_ISDIR(mode):
            directories.add(name)
        else:
            require(stat.S_ISREG(mode), ("regular restored tree", name))
            if report_allowed and name == "report.json":
                read_regular(path)
                continue
            actual.add(name)
    require(actual == set(selections) and directories == expected_directories, "exact restored inventory")
    for name, row in selections.items():
        path = output / name
        read_regular(path, row)
        require(stat.S_IMODE(path.stat().st_mode) == row["mode"], ("restored mode", name))


@contextlib.contextmanager
def qualification_guard(output):
    active, events, outside_reads = [True], [], []
    allowed = (ROOT, output, Path(sys.base_prefix).resolve())
    def audit(event, args):
        if not active[0]:
            return
        prohibited = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                      "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function",
                      "os.fork", "os.forkpty", "os.spawn", "os.chmod", "os.fchmod",
                      "os.chown", "os.fchown", "os.utime", "os.truncate", "os.ftruncate",
                      "os.setxattr", "os.removexattr",
                      "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.symlink", "os.link"}
        if event in prohibited:
            events.append(dict(event=event, arguments=repr(args)))
            raise AssertionError("Qualification must remain read-only and data-only: " + event)
        if event == "open" and args:
            mode, flags = args[1], args[2]
            require(not (isinstance(mode, str) and any(x in mode for x in ("w", "a", "x", "+"))),
                    "qualification file mutation")
            require(not (isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)),
                    "qualification file mutation")
            if isinstance(args[0], (str, bytes, os.PathLike)):
                path = Path(os.fsdecode(args[0]))
                if not path.is_absolute():
                    path = Path.cwd() / path
                path = path.resolve()
                if not any(path == base or base in path.parents for base in allowed):
                    outside_reads.append(str(path))
                    raise AssertionError("Qualification read outside repository/restored tree/stdlib: " + str(path))
    sys.addaudithook(audit)
    try:
        yield events, outside_reads
    finally:
        active[0] = False


def qualify(output, catalog):
    sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
    qualifications, compilers, argv = {}, {}, []
    with qualification_guard(output) as (events, outside_reads):
        for name, flag in zip(PROFILE_ORDER, RUNTIME_FLAGS, strict=True):
            row = catalog["profiles"][name]
            directory = output / row["output_directory"]
            compiler = directory / row["compiler"]
            observed = identity(compiler)
            require(observed["sha256"] == row["compiler_sha256"], ("restored compiler identity", name))
            if name == "core":
                lock_path = ROOT / "compatibility/hia-toolchain-lock.json"
                lock_raw = read_regular(lock_path)
                lock = checked_json(lock_raw)
                require(lock["schema"] == "heptakernel.hia-toolchain-lock.v1" and
                        observed["sha256"] == lock["compiler_sha256"], "original Core release pin")
                qualification = dict(kind="original pinned Core identity gate", lock_sha256=sha(lock_raw),
                                     compiler_sha256=observed["sha256"], profile=lock["profile"])
            else:
                module = importlib.import_module(MODULES[name])
                require(Path(module.__file__).resolve() == ROOT / "tools" / (MODULES[name] + ".py"),
                        ("original validator module path", name))
                qualification = module.validate_compiler(directory)
            qualifications[name] = dict(status="PASS", result=qualification)
            compilers[name] = dict(path=str(compiler), directory=str(directory),
                                   bytes=observed["bytes"], sha256=observed["sha256"],
                                   mode=observed["mode"], classification=row["classification"])
            argv.extend((flag, str(compiler if name == "core" else directory)))
    require(not events and not outside_reads, "data-only qualification")
    require(len(argv) == 26 and tuple(argv[::2]) == RUNTIME_FLAGS, "original 13-flag builder ABI")
    return qualifications, compilers, argv


def restore(output):
    output = fresh_output(output)
    catalog, catalog_raw = load_catalog()
    restorer_before = identity(Path(__file__).resolve())
    check_validator_inputs(catalog)
    capsules, selections = capsule_data(catalog)
    # Complete archive admission precedes the first output directory or file.
    require(read_regular(CATALOG) == catalog_raw, "catalog changed before restoration")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), profile_order=list(PROFILE_ORDER),
                  catalog=identity(CATALOG), restorer=restorer_before,
                  capsules={name:dict(archive=row["archive"], manifest=row["manifest"],
                                      checked_members=len(row["members"]), payload_bytes=row["payload_bytes"])
                            for name, row in capsules.items()},
                  restored_files=len(selections), original_reports_unchanged=True, original_locks_unchanged=True,
                  all_profile_historical_trees_available=False, compiler_invocations=0,
                  subject_calls=0, guest_executions=0, qualification_validators=12, core_identity_gates=1)
    try:
        targets = {(row["capsule"], row["member"]): name for name, row in selections.items()}
        require(len(targets) == len(selections), "each selected member has one restored destination")
        for label, item in capsules.items():
            for member, raw, row in checked_members(item["raw"], item["members"], item["payload_bytes"]):
                name = targets.get((label, member))
                if name is not None:
                    write_member(root_fd, name, raw, row["mode"])
        verify_tree(output, selections)
        qualifications, compilers, argv = qualify(output, catalog)
        verify_tree(output, selections)
        check_validator_inputs(catalog)
        require(read_regular(CATALOG) == catalog_raw and identity(Path(__file__).resolve()) == restorer_before,
                "restoration sources changed")
        for label, item in capsules.items():
            spec = catalog["capsules"][label]
            read_regular(ROOT / spec["archive"]["path"], spec["archive"])
            read_regular(ROOT / spec["manifest"]["path"], spec["manifest"])
        report.update(status="PASS", qualifications=qualifications, compilers=compilers,
                      runtime_builder_argv=argv, complete_restored_readback=True,
                      prohibited_execution_events=[], unexpected_validator_file_reads=[])
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        raw = (json.dumps(report, indent=2) + "\n").encode()
        write_member(root_fd, "report.json", raw, 0o644)
        os.close(root_fd)
    return report


def verify(output):
    output = Path(output)
    require(output.is_absolute() and output == output.resolve(strict=True) and output.is_dir(),
            "canonical restored directory required")
    require(ROOT != output and ROOT not in output.parents, "restored directory outside checkout")
    catalog, catalog_raw = load_catalog()
    current_restorer = identity(Path(__file__).resolve())
    check_validator_inputs(catalog)
    capsules, selections = capsule_data(catalog)
    original_raw = read_regular(output / "report.json")
    original = checked_json(original_raw)
    require(original["schema"] == SCHEMA and original["status"] == "PASS" and
            original["output"] == str(output) and original["profile_order"] == list(PROFILE_ORDER),
            "successful original restoration report")
    require(original["restored_files"] == len(selections) and
            original["qualification_validators"] == 12 and original["core_identity_gates"] == 1 and
            original["compiler_invocations"] == original["subject_calls"] == original["guest_executions"] == 0,
            "original restoration scope")
    require(original["original_reports_unchanged"] is True and original["original_locks_unchanged"] is True and
            original["all_profile_historical_trees_available"] is False and
            original["complete_restored_readback"] is True and
            original["prohibited_execution_events"] == original["unexpected_validator_file_reads"] == [],
            "original restoration provenance")
    for key in ("bytes", "sha256"):
        require(original["restorer"][key] == current_restorer[key] and
                original["catalog"][key] == identity(CATALOG)[key], "saved restorer/catalog identity")
    require(set(original["capsules"]) == set(capsules), "saved capsule inventory")
    for name, row in capsules.items():
        previous = original["capsules"][name]
        for field in ("archive", "manifest"):
            require(all(previous[field][key] == row[field][key] for key in ("bytes", "sha256")),
                    ("saved capsule identity", name, field))
        require(previous["checked_members"] == len(row["members"]) and
                previous["payload_bytes"] == row["payload_bytes"], ("saved capsule totals", name))
    verify_tree(output, selections, report_allowed=True)
    qualifications, compilers, argv = qualify(output, catalog)
    require(original["qualifications"] == qualifications and original["compilers"] == compilers and
            original["runtime_builder_argv"] == argv, "complete saved admission and path mapping")
    verify_tree(output, selections, report_allowed=True)
    check_validator_inputs(catalog)
    require(read_regular(CATALOG) == catalog_raw and
            identity(Path(__file__).resolve()) == current_restorer and
            read_regular(output / "report.json") == original_raw, "verification inputs changed")
    return dict(schema=SCHEMA, status="RESTORED_READBACK_PASS", output=str(output),
                profiles=len(PROFILE_ORDER), restored_files=len(selections), compilers=compilers,
                runtime_builder_argv=argv, compiler_invocations=0, subject_calls=0, guest_executions=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="Fresh absolute directory outside the checkout")
    mode.add_argument("--verify-only", type=Path, help="Read-only full admission of an existing restored directory")
    mode.add_argument("--check-capsules", action="store_true", help="Verify all archive inputs without restoring")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "run with python3 -I -S -B")
    if args.output is not None:
        result = restore(args.output)
        summary = {key:result[key] for key in ("schema", "status", "output", "restored_files",
                   "compiler_invocations", "subject_calls", "guest_executions", "runtime_builder_argv")}
    elif args.verify_only is not None:
        summary = verify(args.verify_only)
    else:
        catalog, _ = load_catalog()
        check_validator_inputs(catalog)
        capsules, selected = capsule_data(catalog)
        summary = dict(schema=SCHEMA, status="CAPSULE_INTEGRITY_PASS",
                       checked_members=sum(len(row["members"]) for row in capsules.values()),
                       selected_files=len(selected), profiles=len(PROFILE_ORDER),
                       compiler_invocations=0, subject_calls=0, guest_executions=0)
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
