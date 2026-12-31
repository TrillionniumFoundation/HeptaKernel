#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze runtime109 sources and reuse the unchanged complete runtime105 CI archiver."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Evidence archiving requires assertions")
ROOT = Path(__file__).resolve().parents[1]
FILES = (
    ".github/workflows/hia-umask-runtime109-v1.yml",
    ".github/workflows/hia-production-kernel-entry-v3.yml",
    "tools/archive_umask_runtime109_ci_v1.py",
    "tools/restore_hia_runtime105_checkpoint_v1.py",
    "tools/execute_disk_init_umask_runtime109_ci_v1.py",
    "tools/run_disk_init_uname_runtime107_ci_v1.py",
    "tools/restore_hia_runtime105_failed_guest_diagnostic_v1.py",
    "tools/restore_hia_runtime105_failed_diagnostic_v1.py",
)


def original_archiver():
    source = (ROOT / FILES[1]).read_text()
    begin = "          cat > \"$root/archive-evidence.py\" <<'PYCODE'\n"
    assert source.count(begin) == 1
    block = source.split(begin, 1)[1].split("          PYCODE\n", 1)[0]
    assert block and all(line.startswith("          ") or not line for line in block.splitlines())
    code = "\n".join(line[10:] for line in block.splitlines()) + "\n"
    compile(code, "archive-evidence.py", "exec")
    return code.encode()


SOURCE_DIRECTORIES = ("arch", "compatibility", "src", "tests", "tools")
WORKFLOWS = (*FILES[:2], ".github/workflows/hia-runtime105-failed-guest-resume-v1.yml")
QEMU_CAPSULE_ROOT = "validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2"
QEMU_CAPSULE_FILES = tuple(QEMU_CAPSULE_ROOT + "/" + name for name in (
    "manifest.json", "raw-evidence.tar.xz.part-00",
    "raw-evidence.tar.xz.part-01", "raw-evidence.tar.xz.part-02"))
SCOPES = (*SOURCE_DIRECTORIES, *WORKFLOWS, *QEMU_CAPSULE_FILES)
REQUIRED = frozenset((*FILES, *WORKFLOWS, *QEMU_CAPSULE_FILES,
    "tools/restore_hia_qualified_qemu_v1.py",
    "tools/build_disk_init_umask_runtime109_v1.py",
    "tools/run_disk_init_umask_runtime109_v1.py",
    "tools/disk_init_umask_runtime109_provider_v1.py",
    "tools/run_disk_init_user_entry_restored_runtime_v1.py",
    "tools/disk_init_user_entry_restored_clock_v1.py",
    "tools/author_disk_init_user_entry_restored_runner_v1.py",
    "tools/disk_init_user_entry_runtime_provider_v1.py",
    "tests/test_disk_init_user_entry_restored_clock_v1.py",
    "tests/test_disk_init_user_entry_provider_metadata_v1.py",
    "tests/fixtures/runtime105-provider-preflight-v1.json",
    "tests/fixtures/runtime105-provider-preflight-v1.tar.xz",
    "tests/disk_init_fs_umask_boot_v1_build_support.py",
    "tests/test_disk_init_fs_umask_boot_v1.py",
    "tests/disk_init_umask_frame_v1_build.py",
    "tests/fs_umask_frame_v1_build_support.py",
    "tests/test_fs_umask_frame_v1.py",
    "tests/disk_init_umask_runtime109_guest_observer_v1.py",
    "tests/disk_init_umask_runtime109_guest_support_v1.py",
    "tests/test_disk_init_umask_runtime109_v1.py",
    "src/disk_init_fs_umask_boot_v1.hepta",
    "src/disk_init_umask_frame_v1.hepta",
    "src/fs_umask_frame_v1.hepta",
    "src/fs_umask_owner_v1.hepta",
    "compatibility/disk-init-fs-umask-boot-v1-abi.json",
    "compatibility/disk-init-umask-frame-v1-abi.json",
    "compatibility/native-fs-umask-frame-v1-abi.json",
    "arch/x86_64/disk_init_umask_runtime109_v1_boot.S"))
MAX_SOURCE_FILES = 20000
MAX_SOURCE_FILE_BYTES = 16 * 1024**2
MAX_SOURCE_BYTES = 512 * 1024**2
CHUNK = 1024**2


def safe_name(name):
    assert type(name) is str and name and "\0" not in name and "\\" not in name
    path = PurePosixPath(name)
    assert not path.is_absolute() and str(path) == name
    assert all(part not in ("", ".", "..") for part in path.parts)
    assert len(name.encode()) <= 4096 and all(len(part.encode()) <= 255 for part in path.parts)
    assert (path.parts[0] in SOURCE_DIRECTORIES or name in WORKFLOWS
            or name in QEMU_CAPSULE_FILES)
    return path


def git(*arguments):
    environment = dict(PATH=os.defpath + ":/usr/sbin:/sbin", LC_ALL="C", LANG="C",
                       GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    result = subprocess.run(["git", "-c", "safe.directory=" + str(ROOT), *arguments],
                            cwd=ROOT, env=environment, capture_output=True, timeout=60)
    assert result.returncode == 0, ("git source inventory failed", arguments, result.stderr)
    assert not result.stderr.strip(), ("unexpected git diagnostic", result.stderr)
    return result.stdout


def tracked_sources():
    """Bind the complete selected HEAD tree, current index and local membership."""
    assert Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve(strict=True) == ROOT
    commit = git("rev-parse", "--verify", "HEAD").decode().strip()
    assert re.fullmatch("[0-9a-f]{40}", commit) and commit == os.environ["GITHUB_SHA"]
    rows = {}
    for entry in git("ls-tree", "-r", "-z", "--full-tree", "HEAD", "--", *SCOPES).split(b"\0"):
        if not entry:
            continue
        header, raw_name = entry.split(b"\t", 1)
        mode, kind, blob = header.decode().split()
        name = raw_name.decode("utf-8")
        safe_name(name)
        assert kind == "blob" and mode in ("100644", "100755"), ("nonregular Git source", name, mode)
        assert re.fullmatch("[0-9a-f]{40}", blob) and name not in rows
        rows[name] = dict(git_mode=mode, git_blob_sha1=blob)
    assert REQUIRED <= set(rows), ("missing required source", sorted(REQUIRED - set(rows)))
    assert 0 < len(rows) <= MAX_SOURCE_FILES
    assert all(any(name.startswith(folder + "/") for name in rows) for folder in SOURCE_DIRECTORIES)
    staged = {}
    for entry in git("ls-files", "--stage", "-z", "--", *SCOPES).split(b"\0"):
        if not entry:
            continue
        header, raw_name = entry.split(b"\t", 1)
        mode, blob, stage = header.decode().split()
        name = raw_name.decode("utf-8")
        safe_name(name)
        assert stage == "0" and name not in staged
        staged[name] = dict(git_mode=mode, git_blob_sha1=blob)
    assert staged == rows, "selected Git index differs from the frozen HEAD tree"
    # Omitting exclude-standard intentionally includes ignored files such as .pyc.
    assert not git("ls-files", "--others", "-z", "--", *SCOPES), "untracked local source input"
    return commit, dict(sorted(rows.items()))


def read_regular(path, git_row=None):
    path = Path(path)
    assert path.is_absolute() and path == path.resolve(strict=True), ("source symlink", str(path))
    initial = path.lstat()
    assert stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        before = os.fstat(stream.fileno())
        assert (before.st_dev, before.st_ino) == (initial.st_dev, initial.st_ino)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        assert 0 <= before.st_size <= MAX_SOURCE_FILE_BYTES
        mode = stat.S_IMODE(before.st_mode)
        assert 0 <= mode <= 0o777
        blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
        digest = hashlib.sha256()
        parts, count = [], 0
        while block := stream.read(CHUNK):
            count += len(block)
            assert count <= before.st_size
            parts.append(block)
            blob.update(block)
            digest.update(block)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_nlink", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in fields), "source changed during read"
    raw = b"".join(parts)
    assert len(raw) == before.st_size
    if git_row is not None:
        assert set(git_row) == {"git_mode", "git_blob_sha1"}
        assert blob.hexdigest() == git_row["git_blob_sha1"], ("working source differs from Git", str(path))
        assert bool(mode & stat.S_IXUSR) == (git_row["git_mode"] == "100755")
    row = dict(path=str(path), bytes=len(raw), sha256=digest.hexdigest(), mode=mode)
    return raw, row


def snapshot_members(root, names):
    frozen = root / "ci-sources"
    assert frozen.is_dir() and frozen == frozen.resolve(strict=True)
    files, directories = set(), set()
    for path in frozen.rglob("*"):
        mode = path.lstat().st_mode
        name = path.relative_to(frozen).as_posix()
        if stat.S_ISREG(mode):
            files.add(name)
        else:
            assert stat.S_ISDIR(mode) and path == path.resolve(strict=True), "special frozen source entry"
            directories.add(name)
    expected_directories = {str(parent) for name in names for parent in PurePosixPath(name).parents
                            if str(parent) != "."}
    assert files == set(names) and directories == expected_directories, "frozen source membership changed"


def unique_pairs(items):
    result = {}
    for name, value in items:
        assert name not in result, ("duplicate context JSON field", name)
        result[name] = value
    return result


def reject_number(raw):
    raise ValueError("nonintegral source context number: " + raw)


def load_context(root):
    raw, _ = read_regular(root / "context.json")
    return json.loads(raw, object_pairs_hook=unique_pairs, parse_float=reject_number,
                      parse_constant=reject_number)


def policy():
    return dict(schema="heptakernel.runtime109-git-source-custody.v1",
        directories=list(SOURCE_DIRECTORIES), workflows=list(WORKFLOWS),
        selected_git_tracked_files_complete=True, exact_head_blobs_required=True,
        index_membership_rechecked=True, untracked_including_ignored_files_refused=True,
        regular_non_symlink_single_link_files_only=True, source_file_modes_preserved=True,
        qualified_qemu_capsule_files=list(QEMU_CAPSULE_FILES),
        root_validation_directory_excluded_except_explicit_capsule_files=True,
        root_toolchains_directory_excluded=True)


def reread_sources(root):
    context = load_context(root)
    assert context["schema"] == "heptakernel.umask-runtime109-ci-context.v1"
    assert context["status"] == "SOURCES_FROZEN" and context["source_policy"] == policy()
    assert context["runtime_qualified"] is False and context["full_linux_acceptance"] == "HOLD"
    assert context["new_guest_executions"] == context["new_hia_compiler_invocations"] == 0
    commit, catalog = tracked_sources()
    assert context["source_commit"] == commit and set(context["source_inputs"]) == set(catalog)
    assert type(context["source_files"]) is int and context["source_files"] == len(catalog)
    snapshot_members(root, catalog)
    total = 0
    for name, git_row in catalog.items():
        raw, actual = read_regular(ROOT / name, git_row)
        expected = dict(actual, **git_row)
        assert context["source_inputs"][name] == expected, ("source identity or mode changed", name)
        copied, copied_row = read_regular(root / "ci-sources" / name, git_row)
        assert copied == raw and all(copied_row[key] == actual[key] for key in ("bytes", "sha256", "mode")), \
            ("frozen source custody changed", name)
        total += actual["bytes"]
    assert type(context["source_bytes"]) is int and total == context["source_bytes"] <= MAX_SOURCE_BYTES
    assert tracked_sources() == (commit, catalog), "source set changed during reread"
    code = original_archiver()
    saved_code, _ = read_regular(root / "archive-evidence.py")
    assert saved_code == code and hashlib.sha256(code).hexdigest() == context["archiver_sha256"]
    assert context["unchanged_original_archiver"] is True
    assert context["archive_format"] == "heptakernel.production-entry-ci-archive.v3"
    return context


def freeze_sources(root):
    commit, catalog = tracked_sources()
    assert not os.path.lexists(root / "ci-sources")
    assert not os.path.lexists(root / "context.json")
    assert not os.path.lexists(root / "archive-evidence.py")
    (root / "ci-sources").mkdir(mode=0o700)
    sources, total = {}, 0
    for name, git_row in catalog.items():
        raw, receipt = read_regular(ROOT / name, git_row)
        total += receipt["bytes"]
        assert total <= MAX_SOURCE_BYTES
        target = root / "ci-sources" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), receipt["mode"])
        sources[name] = dict(receipt, **git_row)
    assert tracked_sources() == (commit, catalog), "source set changed during freeze"
    code = original_archiver()
    with (root / "archive-evidence.py").open("xb") as stream:
        stream.write(code)
    context = dict(schema="heptakernel.umask-runtime109-ci-context.v1", status="SOURCES_FROZEN",
        source_commit=commit, source_inputs=sources, source_files=len(sources), source_bytes=total,
        source_policy=policy(), unchanged_original_archiver=True,
        archive_format="heptakernel.production-entry-ci-archive.v3",
        archiver_sha256=hashlib.sha256(code).hexdigest(),
        github={key: os.environ.get(key) for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_EVENT_NAME")},
        new_guest_executions=0, new_hia_compiler_invocations=0,
        runtime_qualified=False, full_linux_acceptance="HOLD")
    with (root / "context.json").open("x") as stream:
        stream.write(json.dumps(context, sort_keys=True, indent=2) + "\n")
    assert reread_sources(root) == context
    return context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--freeze", action="store_true")
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    root = args.root
    assert root.is_absolute() and root.is_dir() and root == root.resolve(strict=True)
    assert not root.is_relative_to(ROOT) and not ROOT.is_relative_to(root)
    if args.freeze:
        freeze_sources(root)
    else:
        reread_sources(root)
        environment = dict(os.environ, HIA_PRODUCTION_V3_CI_ROOT=str(root), HIA_EVIDENCE_ARCHIVE_SUFFIX="")
        subprocess.run([sys.executable, "-I", "-S", "-B", str(root / "archive-evidence.py")],
                       cwd=ROOT, env=environment, check=True)


if __name__ == "__main__": main()
