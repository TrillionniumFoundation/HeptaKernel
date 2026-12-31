#!/usr/bin/env python3
"""Read-only dependency/YAML review; writes only an isolated review bundle."""
import copy
import difflib
import hashlib
import json
from pathlib import Path
import re
import yaml

ROOT = Path("/tmp/heptakernel-a10c-ci-path-filter-v1")
SOURCE = ROOT / "source"
WORKFLOW = ".github/workflows/native-linux-vfs-entry.yml"
EXCLUDED = ["tests/linux_atomic64_core_native_transport_v1.c", "tests/test_linux_atomic64_core_v1.py"]
ADDED_LOCKS = ["compatibility/linux-shmem-reference-lock.json", "compatibility/linux-source-lock.json"]

def need(value, reason):
    if not value:
        raise ValueError(reason)

def ident(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                git_blob_sha1=hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest())

def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def matches(path, patterns):
    included = False
    for pattern in patterns:
        negative = pattern.startswith("!")
        p = pattern[1:] if negative else pattern
        need(not any(c in p for c in "?[+"), "unsupported pattern")
        expression = re.escape(p).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
        if re.fullmatch(expression, path):
            included = not negative
    return included

scan = json.loads((ROOT / "import-scan-r4.json").read_text())
need(scan["unresolved"] == {} and len(scan["read_sources"]) == 60, "static import closure changed")
identities = []
for item in json.loads((ROOT / "fetched-source-identities.json").read_text()):
    data = (SOURCE / item["path"]).read_bytes()
    value = ident(data)
    need(value["git_blob_sha1"] == item["expected_git_blob_sha1"], "source Git identity differs: " + item["path"])
    identities.append(dict(path=item["path"], **value))
old = (SOURCE / WORKFLOW).read_bytes()
need(ident(old)["git_blob_sha1"] == "d2ce7003e0d53b12d0260c17679b5a297967a6b8", "old workflow differs")
old_text = old.decode()
needle = "      - tests/**\n"
replacement = needle + "".join("      - '!" + path + "'\n" for path in EXCLUDED)
need(old_text.count(needle) == 2, "unexpected test filters")
new_text = old_text.replace(needle, replacement)
lock_needle = "      - compatibility/hia-*-lock.json\n"
need(new_text.count(lock_needle) == 2, "unexpected existing lock filters")
new_text = new_text.replace(lock_needle, lock_needle + "".join("      - " + p + "\n" for p in ADDED_LOCKS))
new = new_text.encode()
before = yaml.load(old_text, Loader=yaml.BaseLoader)
after = yaml.load(new_text, Loader=yaml.BaseLoader)
a, b = copy.deepcopy(before), copy.deepcopy(after)
for event in ("push", "pull_request"):
    expected = list(a["on"][event]["paths"])
    index = expected.index("tests/**") + 1
    expected[index:index] = ["!" + path for path in EXCLUDED]
    lock_index = expected.index("compatibility/hia-*-lock.json") + 1
    expected[lock_index:lock_index] = ADDED_LOCKS
    need(b["on"][event]["paths"] == expected, "unexpected path edit")
    del a["on"][event]["paths"]
    del b["on"][event]["paths"]
need(a == b, "non-path YAML changed")
need(old_text.split("permissions:", 1)[1] == new_text.split("permissions:", 1)[1], "job body bytes changed")
old_patterns = before["on"]["push"]["paths"]
new_patterns = after["on"]["push"]["paths"]
need(new_patterns == after["on"]["pull_request"]["paths"], "push/PR mismatch")
need(not set(EXCLUDED).intersection(scan["read_sources"]), "excluded import")
for name in scan["read_sources"]:
    text = (SOURCE / name).read_text()
    for path in EXCLUDED:
        need(path not in text and Path(path).stem not in text, "excluded input mentioned by " + name)
tests = sorted({x["value"] for x in scan["literal_repo_paths"] if x["value"].startswith("tests/")})
need(all(matches(path, new_patterns) for path in scan["read_sources"]), "import trigger dropped")
need(all(matches(path, new_patterns) for path in tests), "literal test trigger dropped")
need(all(not matches(path, new_patterns) for path in EXCLUDED), "ineffective exclusion")
raw = json.loads((ROOT / "queued-diagnosis-raw.json").read_text())
changed = raw["commit_connector_file_list"]
old_matches = [p for p in changed if matches(p, old_patterns)]
new_matches = [p for p in changed if matches(p, new_patterns)]
need(old_matches == EXCLUDED and new_matches == [], "observed diff replay differs")
positive = ["Makefile", WORKFLOW, "src/x86_linux_vfs_entry_snapshot.hepta",
    "tools/linux_vfs_entry.mk", "tools/any_future_shared_build.mk", "arch/x86_64/boot.S",
    "compatibility/hia-toolchain-lock.json", "compatibility/hia-kernel-toolchain-lock.json",
    "compatibility/hia-syscall-capture-toolchain-lock.json",
    "tests/test_x86_linux_vfs_entry_snapshot.py", "tests/test_guest_native_linux_vfs_entry.py",
    "tests/fixtures/vfs_native_file_exec_capture.inc.S",
    "tests/linux_reference/shmem_exec_init.c", "tests/linux_reference/shmem_exec.config",
    "tests/future_low32_dependency.py", "tests/boot-cases.json",
    "tests/linux_atomic64_core_native_transport_v1.c.changed",
    "tests/test_linux_atomic64_core_v1.py.changed", "docs/native-linux-vfs-entry.md", *ADDED_LOCKS]
need(all(matches(p, new_patterns) for p in positive), "positive trigger dropped")
need(all(not matches(p, old_patterns) and matches(p, new_patterns) for p in ADDED_LOCKS), "single-lock trigger repair failed")
need(any(matches(p, new_patterns) for p in EXCLUDED + [positive[0]]), "mixed relevant change suppressed")
verify = (SOURCE / ".github/workflows/verify.yml").read_bytes()
need(ident(verify)["git_blob_sha1"] == "5ef61d320a0d0b7b71112fdc2d1c5bdf017c6812", "verify differs")
make = (SOURCE / "Makefile").read_text()
report = dict(schema="heptakernel.low32-ci-path-filter-review.v1", status="PASS",
    reviewed_commit="7a279667820f259ac78cb3d6b448cd160fc1cbe8",
    workflow=WORKFLOW, old_workflow=ident(old), new_workflow=ident(new),
    exact_exclusions=EXCLUDED, added_positive_locks=ADDED_LOCKS, original_positive_patterns_retained=old_patterns,
    final_patterns=new_patterns, non_path_yaml_unchanged=True,
    all_bytes_from_permissions_onward_unchanged=True, dispatch_unchanged=True,
    branch_filters_unchanged=True, pull_request_event_retained=True,
    static_python_sources=60, unresolved_static_imports=scan["unresolved"],
    checked_source_identities=identities, preserved_import_paths=scan["read_sources"],
    preserved_test_literals=tests, dynamic_operations=scan["dynamic_operations"],
    external_imports=scan["external_imports"],
    target_dependencies=dict(
        targets=["test-linux-vfs-entry-snapshot", "test-guest-native-linux-vfs-entry"],
        direct_prerequisites=["check-compiler", "build"], make_include="tools/linux_vfs_entry.mk",
        root_make_include_directives=sum(s.startswith(("include ", "-include ")) for s in make.splitlines()),
        shared_tools_source_arch_and_existing_lock_patterns_preserved=True),
    frozen_chain=["test_guest_native_linux_vfs_entry.frozen", "test_guest_native_raw_file_exec.frozen",
                  "test_guest_native_vfs_fcntl_exec.frozen", "test_guest_native_vfs_fcntl_syscalls.frozen"],
    dynamic_input_scope=dict(
        fixed_guest_prefixes=["guest-open", "guest-open-pio", "guest-open-seek",
                             "guest-open-truncate", "guest-open-replace", "guest-open-otrunc"],
        retained_test_glob="tests/*guest_open*.py",
        copied_trees=["arch", "src", "tests", "tools", "compatibility"],
        qualification="Both excluded files may still be copied into the isolated workspace. They are not imported, compiled, or hashed by the low32 frozen chain; this review does not claim no transport reads."),
    repaired_filter_gap=dict(
        paths=["compatibility/linux-shmem-reference-lock.json", "compatibility/linux-source-lock.json"],
        evidence="linux_shmem_exec_reference.source_paths and build_linux_shmem_reference.validate_reference read these. Both are now explicit positive paths for push and pull_request.",
        both_single_lock_changes_now_trigger=True),
    data_checks=dict(positive_paths=positive, positive_count=len(positive),
                     negative_paths=EXCLUDED, added_lock_paths=ADDED_LOCKS,
                     each_added_lock_alone_triggers=True, mixed_relevant_change_still_triggers=True,
                     observed_head=raw["inspected_head"], observed_head_changed_files=changed,
                     old_matching_paths=old_matches, new_matching_paths=new_matches,
                     actual_github_runs=0, path_model_only=True),
    verify=dict(modified=False, original_identity=ident(verify),
                evidence="verify.yml runs tests/test_closure.py and tools/check_closure.py. row_ready calls evidence_problems before status handling; coverage.json includes validation evidence.",
                blanket_docs_ignore_proven_safe=False, blanket_validation_ignore_safe=False),
    github_path_syntax="https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushpull_requestpull_request_targetpathspaths-ignore",
    all_ci_fanout_or_capacity_claim=False, source_modules_executed=0, make_invocations=0,
    new_compiler_invocations=0, new_native_subject_invocations=0, new_guest_executions=0,
    refs_updated=0, runs_cancelled=0)
output = ROOT / "review-r2"
output.mkdir(exist_ok=False)
(output / "native-linux-vfs-entry.before.yml").write_bytes(old)
(output / "native-linux-vfs-entry.after.yml").write_bytes(new)
(output / "path-filter.patch").write_text("".join(difflib.unified_diff(
    old_text.splitlines(keepends=True), new_text.splitlines(keepends=True),
    fromfile="a/" + WORKFLOW, tofile="b/" + WORKFLOW)))
dump(output / "dependency-review.json", report)
(output / "import-scan.json").write_bytes((ROOT / "import-scan-r4.json").read_bytes())
dump(output / "source-identities.json", identities)
print(json.dumps(dict(status="PASS", old=ident(old), new=ident(new),
    checked_sources=len(identities), imported_modules=60, positive_path_checks=len(positive),
    observed_head_matching_paths_before=len(old_matches), observed_head_matching_paths_after=len(new_matches),
    new_compiler_invocations=0, new_native_subject_invocations=0, new_guest_executions=0), sort_keys=True))
