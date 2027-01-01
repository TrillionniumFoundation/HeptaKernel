#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the published clock-step originals and restore their two native compilers."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Clock-step restoration requires assertions")

ROOT = Path(__file__).resolve().parents[1]
CAPSULE = ROOT / "validation/native-task-cpu-clock-step-v1-20270101"
ARCHIVE_SHA = "7333fce847cfab37a4435fd972010ff05ad398cb0f9664189a7aff154ad91734"
INDEX_SHA = "e0aaea6c3cac089bf6d2294435d6edbcdee39a5017bbeb9fbf74b7702c826736"
SOURCE_PREFIX = "original/tmp/heptakernel-30fe-cpu-clock-native-r2/build/inputs/"
COMPILER_PREFIX = "original/workspace/scratch/3644474c38b1/shared-config-toolchains-r1/profiles/"
COMPILER_FILES = ("core/native-compiler-rebuilt-2", "disjoint/compiler-seed",
                  "disjoint/compiler", "disjoint/compiler-rebuilt-1",
                  "disjoint/compiler-rebuilt-2", "disjoint/report.json",
                  "disjoint/candidate/candidate-seed.hepta",
                  "disjoint/candidate/candidate-self.hepta")


# Actual provider reads omitted from the historical 85-file snapshot.
# These are separate current-source pins, not rewritten historical evidence.
SUPPLEMENTAL_SOURCES = {'compatibility/hpet-epoch-ns-values-v1-abi.json': (4254,
                                                    '4d7a4c1f597c21b6100ba0103874c3f778b46334cb20bab33e9dcb4657360202'),
 'compatibility/native-linux-clocksource-cyc2ns-v1-abi.json': (2973,
                                                               'bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150'),
 'compatibility/native-linux-clocksource-elapsed-v1-abi.json': (3463,
                                                                'c824f89035e8575dd1ebd8ea351e720e61212500418d30840caee11f02e670fb'),
 'docs/native-hpet-epoch-ns-values-v1.md': (6444,
                                            '60cdb83ddc93ff60bdbc0b33a769d37dcd87fbb924eed612940b65c0c5e75cdf'),
 'src/linux_clocksource_cyc2ns_v1.hepta': (3211,
                                           '9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6'),
 'src/linux_clocksource_elapsed_v1.hepta': (4569,
                                            'dfaef9422151c2193930d23e1fcb576e7174eb65b783ade2e8190591fe35a715'),
 'src/task_accounting_owner.hepta': (18499,
                                     '0090b0b85d9d158923210bbfdc8dec128623842af3d08c015140b6af3d75561b'),
 'tests/hpet_epoch_ns_values_v1_build_support.py': (22562,
                                                    '80ffffa72f6adaab9494e5e79d077a73ff0c7e30cb22b5958a1569d77c4058fe'),
 'tests/hpet_epoch_ns_values_v1_oracle.py': (7042,
                                             '54c2a84dee0d7eb83362fccc0a4191d3b8fe01ad8f8cc62a1180c75e4e1ccfe4'),
 'tests/test_hpet_epoch_ns_values_v1.py': (17058,
                                           '9eb6b1175708f51ee2c94e0e57b84dbc26869c1c0f72fe3af51c472e44e94e2c'),
 'tools/author_task_rusage_values.py': (13035,
                                        'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3')}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def regular(path):
    path = Path(path)
    assert path.is_file() and not path.is_symlink(), str(path)
    return path.read_bytes()


def check_capsule(root=ROOT, capsule=CAPSULE):
    root, capsule = Path(root).resolve(), Path(capsule).resolve()
    index_raw = regular(capsule / "archive-members.json")
    assert sha(index_raw) == INDEX_SHA, "changed member index"
    rows = json.loads(index_raw)
    assert type(rows) is list and len(rows) == 488
    expected = {}
    for row in rows:
        name = row["path"]
        relative = PurePosixPath(name)
        assert not relative.is_absolute() and ".." not in relative.parts
        assert str(relative) == name and name not in expected
        expected[name] = row
    archive = regular(capsule / "complete-originals.tar.xz")
    assert len(archive) == 647448 and sha(archive) == ARCHIVE_SHA, "changed archive"
    selected, observed, source_rows = {}, set(), []
    total = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:xz") as stream:
        for member in stream:
            assert member.isfile() and member.name in expected and member.name not in observed
            row = expected[member.name]
            assert member.size == row["bytes"] and member.mode == row["mode"]
            payload = stream.extractfile(member)
            assert payload is not None
            raw = payload.read()
            assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], member.name
            observed.add(member.name)
            total += len(raw)
            if member.name.startswith(SOURCE_PREFIX):
                name = member.name.removeprefix(SOURCE_PREFIX)
                path = root / name
                assert path.resolve().is_relative_to(root)
                assert regular(path) == raw, "current source differs: " + name
                source_rows.append(dict(path=name, bytes=len(raw), sha256=sha(raw)))
            if member.name.startswith(COMPILER_PREFIX):
                name = member.name.removeprefix(COMPILER_PREFIX)
                assert name in COMPILER_FILES
                selected[name] = (raw, member.mode)
    assert observed == set(expected) and total == 19595988
    assert len(source_rows) == 85 and set(selected) == set(COMPILER_FILES)
    original_count = len(source_rows)
    original_paths = {row["path"] for row in source_rows}
    assert original_paths.isdisjoint(SUPPLEMENTAL_SOURCES)
    for name, (size, digest) in SUPPLEMENTAL_SOURCES.items():
        path = root / name
        assert path.resolve().is_relative_to(root)
        raw = regular(path)
        assert len(raw) == size and sha(raw) == digest, "supplemental source differs: " + name
        source_rows.append(dict(path=name, bytes=len(raw), sha256=sha(raw)))
    current_locks = {str(path.relative_to(root))
                     for path in root.glob("compatibility/*toolchain-lock.json")}
    bound_locks = {row["path"] for row in source_rows
                   if PurePosixPath(row["path"]).match("compatibility/*toolchain-lock.json")}
    assert current_locks == bound_locks, "toolchain lock inventory differs"
    result = dict(schema="heptakernel.task-cpu-clock-step-portable-restoration.v1",
        status="ARCHIVE_AND_SOURCE_PASS", archive_sha256=ARCHIVE_SHA,
        index_sha256=INDEX_SHA, members=len(observed), member_bytes=total,
        current_source_files=sorted(source_rows, key=lambda row: row["path"]),
        source_file_count=len(source_rows), original_source_file_count=original_count,
        supplemental_source_file_count=len(SUPPLEMENTAL_SOURCES),
        supplemental_source_paths=sorted(SUPPLEMENTAL_SOURCES),
        dynamic_toolchain_lock_paths=sorted(current_locks), restored_files=0,
        new_hia_compiler_invocations=0, new_native_subject_calls=0,
        new_guest_executions=0, full_linux_acceptance="HOLD")
    return result, selected


def restore(output):
    output = Path(output)
    assert output.is_absolute() and output == output.resolve(), "canonical absolute output required"
    assert not output.exists() and not output.is_symlink(), "output already exists"
    assert output.parent.is_dir() and not output.is_relative_to(ROOT)
    result, files = check_capsule()
    output.mkdir(mode=0o700)
    try:
        for name in COMPILER_FILES:
            raw, mode = files[name]
            path = output / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(raw)
            path.chmod(mode)
            assert regular(path) == raw and path.stat().st_mode & 0o7777 == mode
        sys.path.insert(0, str(ROOT / "tools"))
        import bootstrap_hia_link_disjoint as disjoint
        core = output / "core/native-compiler-rebuilt-2"
        core_lock = json.loads(regular(ROOT / "compatibility/hia-toolchain-lock.json"))
        assert sha(regular(core)) == core_lock["compiler_sha256"]
        qualification = disjoint.validate_compiler(output / "disjoint")
        result.update(status="RESTORED", restored_files=len(files),
            core_compiler=str(core), disjoint_compiler_dir=str(output / "disjoint"),
            original_disjoint_qualification=qualification,
            output=str(output), compiler_execution_performed=False)
    except BaseException as error:
        result.update(status="FAIL", output=str(output), error=repr(error))
        (output / "report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        raise
    (output / "report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = check_capsule()[0] if args.check else restore(args.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
