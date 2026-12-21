#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind fresh kernel-TLS producer and normal SET evidence without subject calls."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("kernel-TLS SET CI custody requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import bootstrap_hia_kernel as original_kernel
import bootstrap_hia_kernel_tls as producer
import prepare_x86_tls_snapshot_compiler as seed_support
import x86_tls_set_commit_build_support as native
import test_x86_tls_set_commit_normal as normal

WORKFLOW = ROOT / ".github/workflows/native-x86-tls-set-commit-normal.yml"
DOC = ROOT / "docs/native-x86-tls-set-commit-ci.md"
PIN = "565ee9bb13c06e6aaf748611747617379b76c4c2"
COMPILER_SHA256 = "ced6970f6a1b21a1191015a9df66bce0d00f576bb4e91464e59b535fac0e3dea"
COMPILER_BYTES = 928263
SHAPE = dict(functions=144, blocks=2023, ops=10579)
OBJECT_SHA256 = "5003864fe6c4543e10da670a7b4826e27715aa6dc7ca2a0934336ab3c4d0b75a"
TEXT_SHA256 = "764f42edf457f43b72b23b9bebb084b1436fb5b1e499c41d85609b558af3ebd0"
METADATA_SHA256 = "df480a8e63f7d47a5139e71a7a5495556f7ef0d2777c76bec8d48fba619a695b"
# Canonical checker reviewed at fba02a1034d27ef17ffe0278192a88a1589c9903:
# exact REP byte/rendering binding; independent archived typed pins are unchanged.
CHECKERS = {
    "tools/check_disk_init_boot_stack.py": "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb",
    "tools/check_hia_kernel_buffer_stack.py": "9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49",
    "tools/check_hia_kernel_tls_stack.py": "5ca7c09a8a166efbf10928fa3de535ea7379de6705738e9b48a2070ecedcd895",
}


def source_paths(upstream):
    """Complete deterministic closure, including original bootstrap support."""
    upstream = Path(upstream).resolve()
    contract = upstream / "tools/hia_selfhost_contract.py"
    tree = ast.parse(contract.read_bytes(), filename=str(contract))
    assignments = [n.value for n in tree.body if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "SOURCE_FILES" for t in n.targets)]
    assert len(assignments) == 1
    declared = ast.literal_eval(assignments[0])
    assert isinstance(declared, (list, tuple))
    assert all(isinstance(n, str) and n and not n.startswith("/")
               and ".." not in Path(n).parts for n in declared)
    paths = producer.source_paths(upstream) | normal.source_paths() | seed_support.source_paths() | {
        Path(__file__).resolve(), WORKFLOW, DOC,
        ROOT / "tests/test_x86_tls_seed_archive_binding.py",
        Path(original_kernel.__file__).resolve(), original_kernel.LOCK,
        contract, upstream / "examples/hia_bootstrap/selfhost.hepta",
        upstream / "docs/HIA_SELFHOST_CORE_SUPPORT.json",
        upstream / "tests/fixtures/hia_kernel_atomic64_observer.c",
        *(upstream / n for n in declared),
    }
    lock = json.loads(original_kernel.LOCK.read_bytes())
    assert lock["commit"] == PIN
    paths.add(upstream / lock["qualification_script"])
    pending, result = list(paths), set()

    def resolve(name, owner):
        if not name:
            return None
        parts = name.split(".")
        if parts[0] == "tools":
            bases = [(upstream, parts)]
        else:
            roots = ([upstream, upstream / "tools", ROOT / "tools", ROOT / "tests", ROOT]
                if owner.is_relative_to(upstream)
                else [ROOT / "tools", ROOT / "tests", ROOT, upstream, upstream / "tools"])
            bases = [(r, parts) for r in roots]
        for base, suffix in bases:
            for candidate in (base.joinpath(*suffix).with_suffix(".py"),
                              base.joinpath(*suffix) / "__init__.py"):
                if candidate.is_file():
                    return candidate.resolve()
        return None

    while pending:
        path = pending.pop().resolve()
        assert path.is_file() and (path.is_relative_to(ROOT) or path.is_relative_to(upstream)), path
        if path in result:
            continue
        result.add(path)
        if path.suffix != ".py":
            continue
        for node in ast.walk(ast.parse(path.read_bytes(), filename=str(path))):
            names = []
            if isinstance(node, ast.Import):
                names = [n.name for n in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = path.parent
                    for _ in range(node.level - 1):
                        base = base.parent
                    parent = node.module.split(".") if node.module else []
                    for suffix in [parent, *(parent + [n.name] for n in node.names)]:
                        for candidate in (base.joinpath(*suffix).with_suffix(".py"),
                                          base.joinpath(*suffix) / "__init__.py"):
                            if candidate.is_file():
                                pending.append(candidate)
                    continue
                parent = node.module or ""
                names = [parent, *(parent + "." + n.name for n in node.names)]
            for name in names:
                candidate = resolve(name, path)
                if candidate is not None:
                    pending.append(candidate)
    return result


def source_key(path, upstream):
    path, upstream = Path(path).resolve(), Path(upstream).resolve()
    if path.is_relative_to(upstream):
        return "upstream/" + str(path.relative_to(upstream))
    assert path.is_relative_to(ROOT)
    return "project/" + str(path.relative_to(ROOT))


def inventory(directory):
    directory = Path(directory).resolve()
    rows = {str(p.relative_to(directory)): native.identity(p)
            for p in sorted(directory.rglob("*")) if p.is_file()}
    assert rows
    for name, row in rows.items():
        assert Path(row["path"]).resolve() == directory / name
        native.checked_bytes(row)
    return rows


def check_campaign(prepared, qualification, component, observed):
    assert qualification["profile"] == "hepta.hia.program.kernel-tls.v1"
    assert qualification["producer"] == prepared["compiler"]
    assert qualification["compiler"]["bytes"] == COMPILER_BYTES
    assert qualification["compiler"]["sha256"] == COMPILER_SHA256
    assert {k: qualification["candidate_shape"][k] for k in SHAPE} == SHAPE
    assert len(qualification["stages"]) == 4
    assert qualification["all_four_native_compilers_byte_identical"] is True
    assert all(r["output"]["bytes"] == COMPILER_BYTES
               and r["output"]["sha256"] == COMPILER_SHA256
               and r["empty_PATH"] is True for r in qualification["stages"])
    assert len(qualification["preserved"]["original_complete_objects"]) == 37
    headers = qualification["preserved"]["prior_kernel_header_comparisons"]
    assert len(headers) == len({r["name"] for r in headers}) == 35
    for row in headers:
        assert row["original_kernel"]["returncode"] == 0
        assert row["prior_buffer"] == row["new_tls"]
        assert row["prior_buffer"]["returncode"] == 2
        assert row["prior_buffer"]["bytes"] == 0
        assert row["prior_buffer"]["sha256"] == native.sha(b"")
        assert row["complete_output_matches_qualified_predecessor"] is True
        assert row["differs_from_original_kernel"] is True
    assert qualification["preserved_buffer"]["object_count"] == 27
    assert qualification["preserved_buffer"]["subject_executions"] == 0
    assert len(qualification["normal_subjects"]["subjects"]) == 27
    assert qualification["normal_subjects"]["native_subject_calls"] == 745
    assert qualification["normal_subjects"]["complete_loaded_text_before_and_after"] is True
    assert len(qualification["compiler_refusals"]) == len(set(qualification["compiler_refusals"])) == 23
    assert qualification["old_producer_new_header_refusals"] == ["fs", "gs"]
    assert len(qualification["compiled_zero_operations"]) == 2
    assert all(r["subject_loaded_in_host"] is False and r["subject_executions"] == 0
               for r in qualification["compiled_zero_operations"])
    assert qualification["privileged_subject_executions"] == 0
    assert qualification["selector_clear_subject_executions"] == 0
    assert qualification["guest_executions"] == 0
    for path, digest in CHECKERS.items():
        row = qualification["checkers"][path]
        assert row == native.identity(ROOT / path) and row["sha256"] == digest
    assert prepared["legacy_boot_stack_checker"] == qualification["checkers"][
        "tools/check_disk_init_boot_stack.py"]
    assert prepared["current_shared_source_inputs"]["project/tools/check_hia_kernel_buffer_stack.py"] == \
        qualification["checkers"]["tools/check_hia_kernel_buffer_stack.py"]
    assert component["compiler"] == qualification["compiler"]
    assert component["standalone_stack"]["checker"] == qualification["checkers"][
        "tools/check_hia_kernel_tls_stack.py"]
    assert component["standalone_stack"] == observed["standalone_stack"]
    assert component["standalone_stack"]["checker"] == observed["guest_stack"]["checker"]
    assert component["native_compiler_invocations"] == 2
    assert component["caller"]["object"]["bytes"] == 10496
    assert component["caller"]["object"]["sha256"] == OBJECT_SHA256
    structure = component["structural_contract"]
    assert (structure["text_bytes"], structure["text_sha256"]) == (9387, TEXT_SHA256)
    assert (structure["metadata_bytes"], structure["metadata_sha256"]) == (352, METADATA_SHA256)
    assert structure["contract"] == 8 and len(structure["records"]) == 1
    assert structure["records"][0]["effects"] == 62
    assert component["standalone_stack"]["export_stack_bytes"] == 4920
    assert component["standalone_stack"]["required_stack_bytes"] == 18880
    assert observed["guest_stack"]["original_export_stack_bytes"] == 4920
    assert observed["guest_stack"]["required_stack_bytes"] == 19024
    assert observed["guest_stack"]["maximum_with_main_return_bytes"] == 4976
    assert observed["guest_stack"]["fixed_stack_bytes"] == 65536
    assert observed["guest_stack"]["minimum_capacity_multiple"] == 3
    assert observed["guest_stack"]["additional_reserve_bytes"] == 4096
    assert observed["guest_executions"] == 2
    assert [r["machine"] for r in observed["cases"]] == ["pc", "q35"]
    totals = observed["totals"]
    configurations = len(normal.configurations(observed["image_binding"]["symbols"]))
    boards = len(normal.MACHINES)
    entries = configurations * normal.STEPS * boards
    applied = configurations * 5 * boards
    assert entries == totals["entries"] == 256
    assert applied == totals["applied_observations"] == 80
    assert totals["precommit_refusals"] == entries - applied == 176
    assert totals["shape_refusals"] == configurations * 5 * boards == 80
    assert totals["stale_expected_refusals"] == configurations * 4 * boards == 64
    assert totals["option_refusals"] == totals["base_limit_refusals"] == configurations * boards == 16
    assert totals["selected_zero_applied"] == 64
    assert totals["selected_data16_applied"] == 16
    assert totals["applied_with_nonzero_unselected_selector"] == 40
    assert totals["set_fs_applied"] == totals["set_gs_applied"] == 40
    assert totals["repeated_applied_calls_same_allocation"] == configurations * 2 * boards == 32
    assert totals["refusals_preserving_old_applied_receipt"] == 176
    assert totals["nonzero_returns_authorized_by_oracle"] == 0
    assert totals["applied_observed_base_changes"] == 44
    assert totals["applied_observed_base_unchanged"] == 36
    assert totals["source_admitted_wrmsr_paths"] == applied
    assert totals["source_admitted_selector_clear_paths"] == applied
    assert totals["source_admitted_fs_clear_paths"] == totals["source_admitted_gs_clear_paths"] == 40
    assert totals["source_precommit_no_wrmsr_paths"] == 176
    assert totals["complete_root_bytes_compared"] == entries * 2 * (
        normal.EXPECTED_BACKING + normal.RECEIPT_BACKING) == 114688
    assert totals["complete_guard_bytes_compared"] == entries * 8 * normal.GUARD_BYTES == 65536
    assert totals["observed_hardware_states"] == 512
    assert observed["normal_selector_clear_and_base_write_subset_qualified"] is True
    assert observed["normal_selected_data16_clear_qualified"] is True
    assert observed["old_applied_receipt_survival_observed"] is True
    assert observed["oracle_rejects_stale_applied_on_nonzero_return"] is True
    assert observed["wrmsr_instruction_execution_count_directly_traced"] is False
    assert observed["selector_clear_instruction_execution_count_directly_traced"] is False
    assert observed["additional_native_compiler_invocations"] == 0
    assert all(r["observations"]["complete_loaded_subject_text_unchanged"]
               for r in observed["cases"])
    for report in (qualification, component, observed):
        assert report["runtime_qualified"] is False
        assert report["full_linux_acceptance"] == "HOLD"


def record(args):
    upstream = args.upstream.resolve()
    seed_checkout = args.seed_checkout.resolve()
    seed_path, producer_path, native_path, normal_path = [
        p.resolve() for p in (args.seed_report, args.producer_report,
                             args.native_report, args.normal_report)]
    kernel_dir = args.kernel_compiler_dir.resolve()
    environment, output = args.environment.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    git = Path(shutil.which("git") or "").resolve()
    assert git.is_file()
    tools_before = dict(git=native.identity(git), python=native.identity(Path(sys.executable)))
    commands = []

    def git_output(label, checkout, *arguments):
        argv = [str(git), "-C", str(checkout), *arguments]
        completed = subprocess.run(argv, capture_output=True, timeout=60,
                                   env=dict(os.environ, LC_ALL="C"))
        stem = output / "git-commands" / label
        stem.parent.mkdir(parents=True, exist_ok=True)
        stdout, stderr = stem.with_suffix(".stdout"), stem.with_suffix(".stderr")
        stdout.write_bytes(completed.stdout); stderr.write_bytes(completed.stderr)
        row = dict(argv=argv, returncode=completed.returncode,
                   stdout=native.identity(stdout), stderr=native.identity(stderr))
        native.write_json(stem.with_suffix(".json"), row)
        commands.append(row)
        assert completed.returncode == 0 and completed.stderr == b"", label
        return completed.stdout

    def checkout_state(label, checkout, expected):
        assert Path(git_output(label + "-root", checkout, "rev-parse", "--show-toplevel").decode().strip()).resolve() == checkout
        head = git_output(label + "-head", checkout, "rev-parse", "HEAD").decode().strip()
        assert head == expected, (label, head, expected)
        tree = git_output(label + "-tree", checkout, "rev-parse", "HEAD^{tree}").decode().strip()
        status = git_output(label + "-status", checkout, "status", "--porcelain",
                            "--untracked-files=all", "-z")
        if status:
            print("KERNEL_TLS_SET_UNEXPECTED_GIT_STATUS", label, repr(status), file=sys.stderr)
        assert status == b"", label
        return dict(commit=head, tree=tree, strict_git_status_empty=True)

    expected = os.environ.get("GITHUB_SHA")
    assert expected
    checkouts = {
        "project": checkout_state("project-before", ROOT, expected),
        "upstream": checkout_state("upstream-before", upstream, PIN),
        "seed_archive": checkout_state("archive-before", seed_checkout, seed_support.COMMIT),
    }
    before = {str(p): native.identity(p) for p in (
        seed_path, producer_path, native_path, normal_path,
        kernel_dir / "kernel-bootstrap-report.json", kernel_dir / "report.json")}
    prepared = seed_support.verify_prepared(seed_path)
    kernel_binding = original_kernel.validate_compiler(kernel_dir)
    kernel_bootstrap = json.loads((kernel_dir / "kernel-bootstrap-report.json").read_bytes())
    assert kernel_bootstrap["status"] == "PASS" and kernel_bootstrap["returncode"] == 0
    assert kernel_bootstrap["compiler"] == kernel_binding
    assert kernel_bootstrap["source"] == dict(commit=PIN,
        tree=checkouts["upstream"]["tree"], worktree_clean=True)
    lock = json.loads(original_kernel.LOCK.read_bytes())
    command = kernel_bootstrap["command"]
    assert Path(command[0]).resolve() == Path(sys.executable).resolve()
    assert command[1:] == ["-B", str(upstream / lock["qualification_script"]),
                           "--output", str(kernel_dir)]
    qualification = producer.verify(producer_path)
    assert Path(qualification["upstream_root"]).resolve() == upstream
    assert qualification["upstream_commit"] == PIN
    assert qualification["original_kernel"] == native.identity(kernel_dir / "compiler-rebuilt-2")
    component = native.verify(native_path)
    observed = normal.verify(normal_path)
    assert component["compiler_qualification"] == native.identity(producer_path)
    assert observed["native_report"] == native.identity(native_path)
    check_campaign(prepared, qualification, component, observed)
    for name, row in prepared["source_files"].items():
        assert Path(row["original"]["path"]).resolve() == seed_checkout / seed_support.PREFIX / name
    paths = source_paths(upstream)
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.suffix == ".py" and (path.is_relative_to(ROOT) or path.is_relative_to(upstream)):
                assert path in paths, ("actual import missing from CI closure", str(path))
    sources = {}
    for index, path in enumerate(sorted(paths)):
        key = source_key(path, upstream)
        assert key not in sources
        checkout = upstream if key.startswith("upstream/") else ROOT
        relative = key.split("/", 1)[1]
        data = path.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        actual = git_output("source-blob-" + str(index), checkout,
                            "rev-parse", "HEAD:" + relative).decode().strip()
        assert actual == blob, key
        saved = output / "inputs" / key
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(data)
        assert saved.read_bytes() == data
        sources[key] = dict(original=native.identity(path), saved=native.identity(saved), git_blob=blob)
    expected_producer_paths = {producer.source_key(p, upstream) for p in producer.source_paths(upstream)}
    assert set(qualification["source_inputs"]) == expected_producer_paths
    for key, row in qualification["source_inputs"].items():
        assert sources[key]["original"] == row["original"]
        assert native.checked_bytes(row["original"]) == native.checked_bytes(row["saved"])
    for report in (component, observed):
        for relative, row in report["source_inputs"].items():
            assert sources["project/" + relative]["original"] == row["original"]
            assert native.checked_bytes(row["original"]) == native.checked_bytes(row["saved"])
    environments = inventory(environment)
    assert set(environments) == {
        "source-commit.txt", "upstream-commit.txt", "seed-archive-commit.txt",
        "qemu-version.txt", "qemu-sha256.txt", "packages.txt"}
    assert Path(environments["source-commit.txt"]["path"]).read_text().strip() == expected
    assert Path(environments["upstream-commit.txt"]["path"]).read_text().strip() == PIN
    assert Path(environments["seed-archive-commit.txt"]["path"]).read_text().strip() == seed_support.COMMIT
    assert normal.QEMU_SHA256 in Path(environments["qemu-sha256.txt"]["path"]).read_text()
    assert "10.0.13" in Path(environments["qemu-version.txt"]["path"]).read_text()
    directories = {
        "seed_archive_preparation": seed_path.parent,
        "original_kernel_bootstrap": kernel_dir,
        "new_kernel_tls_producer": producer_path.parent,
        "set_native": native_path.parent,
        "set_normal": normal_path.parent,
        "environment": environment,
    }
    assert len(set(directories.values())) == len(directories)
    assert all(output != d and output not in d.parents and d not in output.parents
               for d in directories.values())
    inventories = {name: inventory(directory) for name, directory in directories.items()}
    assert {p: native.identity(p) for p in before} == before
    for row in sources.values():
        assert native.checked_bytes(row["original"]) == native.checked_bytes(row["saved"])
    assert tools_before == dict(git=native.identity(git), python=native.identity(Path(sys.executable)))
    assert checkout_state("project-after", ROOT, expected) == checkouts["project"]
    assert checkout_state("upstream-after", upstream, PIN) == checkouts["upstream"]
    assert checkout_state("archive-after", seed_checkout, seed_support.COMMIT) == checkouts["seed_archive"]
    artifacts = inventory(output)
    native.write_json(output / "artifacts.json", artifacts)
    assert len(inventories["new_kernel_tls_producer"]) == qualification["artifact_files_reread"] + 2
    assert len(inventories["set_native"]) == component["artifact_files_reread"] + 2
    assert len(inventories["set_normal"]) == observed["artifact_files_reread"] + 2
    receipt = dict(
        schema="heptakernel.kernel-tls-set-normal-ci.v1", status="PASS",
        source_commit=expected, checkouts=checkouts, strict_git_status_empty=True,
        seed_preparation=native.identity(seed_path),
        producer_archive_commit=seed_support.COMMIT,
        producer_archive_sha256=seed_support.ARCHIVE_SHA256,
        producer_archive_members_reread=prepared["archive_members_reread"],
        historical_seed_ordinary_calls=745, historical_seed_calls_reexecuted=False,
        historical_seed_calls_added_to_new_campaign=False,
        original_kernel_bootstrap=native.identity(kernel_dir / "kernel-bootstrap-report.json"),
        original_kernel_qualification=native.identity(kernel_dir / "report.json"),
        original_kernel_release_binding=kernel_binding,
        original_kernel_bootstrap_counts_kept_separate=True,
        producer_report=native.identity(producer_path),
        producer_profile=qualification["profile"], producer_compiler=qualification["compiler"],
        producer_stages=qualification["stages"], producer_shape=qualification["candidate_shape"],
        producer_capacities=qualification["capacities"], checkers=qualification["checkers"],
        current_producer_qualification_executed=True,
        new_producer_ordinary_subjects=27, new_producer_ordinary_host_calls=745,
        new_producer_privileged_subject_executions=0, new_producer_guest_executions=0,
        original_privileged_objects_preserved=37, original_typed_objects_preserved=27,
        old_header_comparisons=qualification["preserved"]["prior_kernel_header_comparisons"],
        old_header_comparison_count=35, old_header_predecessor_and_new_refused=35,
        source_refusals=qualification["compiler_refusals"], source_refusal_count=23,
        old_seed_new_header_refusals=qualification["old_producer_new_header_refusals"],
        compiled_zero_operations=qualification["compiled_zero_operations"],
        compiled_zero_objects_host_loaded=False, compiled_zero_subject_executions=0,
        producer_source_inputs={key: dict(row, git_blob=sources[key]["git_blob"])
                                for key, row in qualification["source_inputs"].items()},
        producer_source_inputs_reread=len(qualification["source_inputs"]),
        producer_source_inputs_by_repository={
            prefix: sum(key.startswith(prefix + "/") for key in qualification["source_inputs"])
            for prefix in ("project", "upstream")},
        producer_declared_artifact_files=qualification["artifact_files_reread"],
        native_report=native.identity(native_path), normal_report=native.identity(normal_path),
        native_set_compiler_invocations=2, set_host_subject_calls=0, set_host_privileged_calls=0,
        original_object=component["caller"]["object"],
        original_text_sha256=TEXT_SHA256, original_text_bytes=9387,
        original_metadata_sha256=METADATA_SHA256, original_metadata_bytes=352,
        subject_objects=1, abi_records=1, imports=0, external_relocations=0,
        contract=8, effects=62, standalone_stack=component["standalone_stack"],
        normal_fixture_stack=observed["guest_stack"], normal_component_qualified=True,
        normal_guest_executions=2, normal_privileged_guest_subject_entries=256,
        normal_totals=observed["totals"], qemu=observed["qemu"],
        source_inputs=sources, source_inputs_reread=len(sources),
        source_inputs_by_repository={prefix: sum(k.startswith(prefix + "/") for k in sources)
                                    for prefix in ("project", "upstream")},
        complete_retained_inventories=inventories,
        ci_collection_inventory=native.identity(output / "artifacts.json"),
        artifact_files_reread=sum(len(rows) for rows in inventories.values()) + len(artifacts),
        tools=tools_before, git_commands=commands,
        additional_native_compiler_invocations_during_receipt=0,
        additional_subject_calls_during_receipt=0,
        additional_guest_boots_during_receipt=0,
        producer_scope=producer.SCOPE, native_compile_scope=native.SCOPE,
        normal_scope=normal.SCOPE,
        default_syscall_158_integrated=False, runtime_qualified=False,
        full_hia_rewrite_complete=False, full_linux_acceptance="HOLD")
    receipt_path = output / "receipt.json"
    native.write_json(receipt_path, receipt)
    assert json.loads(receipt_path.read_bytes()) == receipt
    current = {str(p.relative_to(output)) for p in output.rglob("*")
               if p.is_file() and p not in (receipt_path, output / "artifacts.json")}
    assert set(artifacts) == current
    assert json.loads((output / "artifacts.json").read_bytes()) == artifacts
    for row in artifacts.values():
        native.checked_bytes(row)
    for name, rows in inventories.items():
        assert inventory(directories[name]) == rows
    assert {p: native.identity(p) for p in before} == before
    print("KERNEL_TLS_SET_NORMAL_CI_RECEIPT_BEGIN")
    print(json.dumps(receipt, sort_keys=True))
    print("KERNEL_TLS_SET_NORMAL_CI_RECEIPT_END")
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("seed-report", "producer-report", "kernel-compiler-dir",
                 "native-report", "normal-report", "upstream", "seed-checkout",
                 "environment", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    record(parser.parse_args())
