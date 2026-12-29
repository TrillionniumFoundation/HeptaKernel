#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check source-byte import caching against the retained original AST scanner."""
from __future__ import annotations
import argparse, ast, ctypes, hashlib, importlib, json, os, statistics, subprocess, sys, tempfile, time
from pathlib import Path
from unittest import mock
assert __debug__ and not sys.flags.optimize
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import hia_python_imports as cached

LEGACY_BLOCK = "    pending=[Path(__file__).resolve()];seen=set()\n    while pending:\n        path=pending.pop().resolve()\n        if path in seen:continue\n        assert path.is_relative_to(ROOT) and path.is_file()\n        seen.add(path)\n        for node in ast.walk(ast.parse(path.read_bytes())):\n            names=[]\n            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]\n            elif isinstance(node,ast.ImportFrom) and node.module:\n                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]\n            for name in names:\n                suffix=Path(*name.split('.')).with_suffix('.py')\n                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):\n                    if candidate.is_file():pending.append(candidate)\n"
REFERENCE_LOOP_SHA256 = hashlib.sha256(LEGACY_BLOCK.encode()).hexdigest()
SCHEMA = "heptakernel.source-byte-import-cache-check.v1"

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def legacy(root, seeds):
    """Execute the frozen original loop, once for each original single seed."""
    root = Path(root).resolve()
    result = set()
    for seed in seeds:
        namespace = dict(ROOT=root, Path=Path, ast=ast, __file__=str(seed))
        exec(compile("def retained_scan():\n" + LEGACY_BLOCK + "    return seen\n",
                     "<retained-original-source-scan>", "exec"), namespace)
        result |= namespace["retained_scan"]()
    return result

def equivalent(root, seeds):
    before = legacy(root, seeds)
    after = cached.local_import_closure(root, seeds)
    assert after == before, (before, after)
    return after

def write(root, relative, raw):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path

def failure(function, expected):
    try:
        function()
    except expected as error:
        return dict(type=type(error).__name__, line=getattr(error, "lineno", None),
                    offset=getattr(error, "offset", None), text=getattr(error, "text", None))
    raise AssertionError("Expected refusal: " + expected.__name__)

def names_and_order(root):
    source = (b"import alpha as a, beta\nfrom pkg import child as c\n"
              b"from .rel import thing\nfrom . import ignored\n"
              b"from pkg import *\nif False:\n    import latent\n")
    expected = ("alpha", "beta", "pkg", "pkg.child", "rel", "rel.thing", "pkg", "pkg.*", "latent")
    assert cached.import_names(source) == expected
    assert isinstance(cached.import_names(source), tuple)
    seed = write(root, "seed.py", source)
    for name in ("alpha.py", "tools/beta.py", "tests/pkg.py", "pkg/child.py",
                 "tools/rel.py", "tests/rel/thing.py", "latent.py"):
        write(root, name, b"")
    result = equivalent(root, [seed])
    assert len(result) == 8
    return dict(import_names=list(expected), members=sorted(str(p.relative_to(root)) for p in result))

def candidates_and_cycles(root):
    seed = write(root, "seed.py", b"import shared\n")
    for name in ("shared.py", "tools/shared.py", "tests/shared.py"):
        write(root, name, b"import leaf\n")
    write(root, "tests/leaf.py", b"import seed\n")
    seen = equivalent(root, [seed])
    assert len(seen) == 5
    return dict(members=sorted(str(p.relative_to(root)) for p in seen))

def reread_and_restat(root):
    seed = write(root, "seed.py", b"import leaf\n")
    write(root, "tools/leaf.py", b"")
    equivalent(root, [seed])
    cached._cached_import_names.cache_clear()
    cached.local_import_closure(root, [seed])
    first = cached._cached_import_names.cache_info()
    reads, checks = [], []
    original_read, original_is_file = Path.read_bytes, Path.is_file
    def read(path):
        reads.append(str(path))
        return original_read(path)
    def is_file(path):
        checks.append(str(path))
        return original_is_file(path)
    with mock.patch.object(Path, "read_bytes", read), mock.patch.object(Path, "is_file", is_file):
        seen = cached.local_import_closure(root, [seed])
    second = cached._cached_import_names.cache_info()
    assert len(reads) == len(seen) == 2
    assert set(reads) == {str(path) for path in seen}
    assert len(checks) == 5
    assert second.hits - first.hits == 2 and second.misses == first.misses
    return dict(warm_source_reads=reads, warm_file_checks=checks, before=first._asdict(), after=second._asdict())

def new_and_deleted_files(root):
    seed = write(root, "seed.py", b"import appearing\n")
    assert equivalent(root, [seed]) == {seed}
    initial = cached._cached_import_names.cache_info()
    appearing = write(root, "tools/appearing.py", b"import leaf\n")
    leaf = write(root, "tests/leaf.py", b"")
    assert equivalent(root, [seed]) == {seed, appearing, leaf}
    appearing.unlink()
    assert equivalent(root, [seed]) == {seed}
    assert cached._cached_import_names.cache_info().hits > initial.hits
    seed.unlink()
    assert failure(lambda: legacy(root, [seed]), AssertionError) == failure(
        lambda: cached.local_import_closure(root, [seed]), AssertionError)
    return dict(new_candidate_observed=True, deleted_candidate_removed=True, deleted_seed_refused=True)

def same_size_same_mtime(root):
    seed = write(root, "seed.py", b"import first\n")
    first = write(root, "first.py", b"")
    other = write(root, "other.py", b"")
    assert equivalent(root, [seed]) == {seed, first}
    old = seed.stat()
    seed.write_bytes(b"import other\n")
    os.utime(seed, ns=(old.st_atime_ns, old.st_mtime_ns))
    new = seed.stat()
    assert new.st_size == old.st_size and new.st_mtime_ns == old.st_mtime_ns
    assert equivalent(root, [seed]) == {seed, other}
    return dict(bytes=old.st_size, mtime_ns=old.st_mtime_ns, content_change_observed=True)

def syntax_error_recovery(root):
    bad = b"import leaf\n(\n"
    seed = write(root, "seed.py", bad)
    leaf = write(root, "leaf.py", b"")
    cached._cached_import_names.cache_clear()
    for _ in range(2):
        expected = failure(lambda: legacy(root, [seed]), SyntaxError)
        observed = failure(lambda: cached.local_import_closure(root, [seed]), SyntaxError)
        assert expected == observed
    info = cached._cached_import_names.cache_info()
    assert info.currsize == 0 and info.misses == 2
    seed.write_bytes(b"import leaf\n")
    assert equivalent(root, [seed]) == {seed, leaf}
    good = cached._cached_import_names.cache_info()
    seed.write_bytes(bad)
    failure(lambda: cached.local_import_closure(root, [seed]), SyntaxError)
    final = cached._cached_import_names.cache_info()
    assert final.currsize == good.currsize and final.misses == good.misses + 1
    return dict(errors_not_cached=True, error=observed, repaired_source_accepted=True,
                cache_after_errors=info._asdict(), cache_after_repair=good._asdict())

def different_roots(root):
    left, right = root / "left", root / "right"
    a = write(left, "seed.py", b"import local\n")
    b = write(right, "seed.py", b"import local\n")
    la = write(left, "local.py", b"import one\n")
    lb = write(right, "local.py", b"import two\n")
    one = write(left, "one.py", b"")
    two = write(right, "two.py", b"")
    cached._cached_import_names.cache_clear()
    assert equivalent(left, [a]) == {a, la, one}
    before = cached._cached_import_names.cache_info()
    assert equivalent(right, [b]) == {b, lb, two}
    after = cached._cached_import_names.cache_info()
    assert after.hits > before.hits
    lb.unlink()
    assert equivalent(right, [b]) == {b}
    assert equivalent(left, [a]) == {a, la, one}
    return dict(shared_bytes_reused=True, root_specific_candidates_rechecked=True,
                before=before._asdict(), after=after._asdict())

def symlinks(root):
    inside = root / "inside"
    seed = write(inside, "seed.py", b"import alias\n")
    target = write(inside, "actual.py", b"")
    (inside / "alias.py").symlink_to(target)
    assert equivalent(inside, [seed]) == {seed, target}
    (inside / "alias.py").unlink()
    assert equivalent(inside, [seed]) == {seed}
    outside = write(root, "outside.py", b"import forbidden\n")
    (inside / "alias.py").symlink_to(outside)
    reads = []
    original_read = Path.read_bytes
    def read(path):
        reads.append(path.resolve())
        return original_read(path)
    with mock.patch.object(Path, "read_bytes", read):
        before = failure(lambda: legacy(inside, [seed]), AssertionError)
        after = failure(lambda: cached.local_import_closure(inside, [seed]), AssertionError)
    assert before == after and outside not in reads
    return dict(in_root_alias_resolves=True, out_of_root_alias_refused=True,
                outside_source_not_read=True, cached_source_did_not_hide_new_alias=True)

def outside_and_missing_seeds(root):
    inside = root / "inside"
    inside.mkdir()
    outside = write(root, "outside.py", b"")
    for seed in (outside, inside / "missing.py", inside):
        before = failure(lambda seed=seed: legacy(inside, [seed]), AssertionError)
        after = failure(lambda seed=seed: cached.local_import_closure(inside, [seed]), AssertionError)
        assert before == after
    return dict(outside_seed_refused=True, missing_seed_refused=True, directory_seed_refused=True)

def large_sources(root):
    prefix = b"import leaf\n#"
    limit = cached.MAX_CACHED_SOURCE_BYTES
    equal = prefix + b"x" * (limit - len(prefix))
    large = equal + b"x"
    assert len(equal) == limit == 256 * 1024 and len(large) == limit + 1
    cached._cached_import_names.cache_clear()
    expected = ("leaf",)
    assert cached.import_names(equal) == cached.import_names(equal) == expected
    before = cached._cached_import_names.cache_info()
    assert before.currsize == 1 and before.hits == 1 and before.misses == 1
    assert cached.import_names(large) == cached.import_names(large) == expected
    after = cached._cached_import_names.cache_info()
    assert after == before
    seed = write(root, "seed.py", large)
    leaf = write(root, "leaf.py", b"")
    assert equivalent(root, [seed]) == {seed, leaf}
    return dict(cache_threshold=limit, threshold_cached=True, oversized_source_not_cached=True,
                before_large=before._asdict(), after_large=after._asdict())

def bounded_immutable_cache(root):
    cached._cached_import_names.cache_clear()
    sources = [("import item_%03d\n" % index).encode() for index in range(257)]
    for source in sources:
        value = cached.import_names(source)
        assert isinstance(value, tuple) and all(isinstance(name, str) for name in value)
    filled = cached._cached_import_names.cache_info()
    assert filled.maxsize == filled.currsize == 256 and filled.misses == 257
    cached.import_names(sources[-1])
    cached.import_names(sources[0])
    final = cached._cached_import_names.cache_info()
    assert final.hits == filled.hits + 1 and final.misses == filled.misses + 1
    value = cached.import_names(sources[0])
    def change():
        value[0] = "changed"
    failure(change, TypeError)
    assert cached.import_names(sources[0]) == ("item_000",)
    return dict(filled=filled._asdict(), final=final._asdict(), returned_tuple_immutable=True)

def byte_encoding(root):
    raw = b"# coding: latin-1\nimport caf\xe9\n"
    seed = write(root, "seed.py", raw)
    dependency = write(root, "café.py", b"")
    assert cached.import_names(raw) == ("café",)
    assert equivalent(root, [seed]) == {seed, dependency}
    return dict(original_bytes_encoding_preserved=True)

TESTS = (
 ("import forms and AST order", names_and_order),
 ("three candidates and cycles", candidates_and_cycles),
 ("warm reads and existence checks", reread_and_restat),
 ("new files and deleted files", new_and_deleted_files),
 ("same size and mtime, different bytes", same_size_same_mtime),
 ("syntax errors and recovery", syntax_error_recovery),
 ("same bytes across different roots", different_roots),
 ("in-root and escaping symlinks", symlinks),
 ("outside, missing and directory seeds", outside_and_missing_seeds),
 ("large source cache boundary", large_sources),
 ("bounded immutable LRU entries", bounded_immutable_cache),
 ("source encoding bytes", byte_encoding))

BASELINE_WORKER = r'''
import ctypes,hashlib,importlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve()
names=json.loads(sys.argv[2])
sys.path[:0]=[str(root/"tools"),str(root/"tests")]
def audit(event,args):
    assert event!="ctypes.dlopen","Unexpected native library load"
    assert event not in ("subprocess.Popen","os.system","os.exec","os.posix_spawn"),event
sys.addaudithook(audit)
result={}
for relative in names:
    module=importlib.import_module(Path(relative).stem)
    assert Path(module.__file__).resolve()==root/relative
    paths=module.source_paths()
    assert paths==sorted(set(paths))
    members=[]
    for path in paths:
        assert path.is_relative_to(root) and path.is_file()
        raw=path.read_bytes()
        members.append(dict(path=str(path.relative_to(root)),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
    result[relative]=dict(source_sha256=hashlib.sha256((root/relative).read_bytes()).hexdigest(),members=members)
print(json.dumps(result,sort_keys=True))
'''

def time_call(function):
    wall, cpu = time.perf_counter_ns(), time.process_time_ns()
    value = function()
    return value, dict(wall_ns=time.perf_counter_ns() - wall, cpu_ns=time.process_time_ns() - cpu)

def real_components(args):
    patch = json.loads(args.patch_report.read_bytes())
    assert patch["status"] == "PASS" and len(patch["files"]) == 7
    before_inputs = {}
    for row in patch["files"]:
        original = (args.before_source / row["path"]).read_bytes()
        assert hashlib.sha256(original).hexdigest() == row["before_sha256"]
        current = (ROOT / row["path"]).read_bytes()
        assert hashlib.sha256(current).hexdigest() == row["after_sha256"]
        old_tree, new_tree = ast.parse(original), ast.parse(current)
        old_node = next(n for n in old_tree.body if isinstance(n, ast.FunctionDef) and n.name == "source_paths")
        new_node = next(n for n in new_tree.body if isinstance(n, ast.FunctionDef) and n.name == "source_paths")
        old_function = ast.get_source_segment(original.decode(), old_node)
        new_function = ast.get_source_segment(current.decode(), new_node)
        assert old_function == row["old_function"]
        begin = old_function.index("    pending=")
        end = old_function.index("    return sorted(paths|seen)")
        assert old_function[begin:end] == LEGACY_BLOCK
        restored = current.decode().replace("from hia_python_imports import local_import_closure\n", "", 1)
        assert restored.count(new_function) == 1
        restored = restored.replace(new_function, old_function, 1)
        assert restored.encode() == original
        before_inputs[row["path"]] = identity(args.before_source / row["path"])
    baseline_id = identity(args.baseline_report)
    baseline_report = json.loads(args.baseline_report.read_bytes())
    assert baseline_report["status"] == "BUILT" and baseline_report["native_linked_object_count"] == 101
    for row in patch["files"]:
        raw = (args.baseline_root / row["path"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == row["before_sha256"]
        assert baseline_report["source_inputs"][row["path"]]["sha256"] == row["before_sha256"]
    names = [row["path"] for row in patch["files"]]
    command = [sys.executable, "-I", "-S", "-B", "-c", BASELINE_WORKER, str(args.baseline_root), json.dumps(names)]
    worker = subprocess.run(command, capture_output=True, text=True, timeout=300)
    assert worker.returncode == 0, worker.stderr
    assert not worker.stderr
    baseline = json.loads(worker.stdout)
    result = {}
    for row in patch["files"]:
        relative = row["path"]
        module = importlib.import_module(Path(relative).stem)
        assert Path(module.__file__).resolve() == ROOT / relative
        namespace = dict(module.__dict__)
        exec(compile(row["old_function"], "<frozen-original-source-paths>", "exec"), namespace)
        original = namespace["source_paths"]
        expected = original()
        assert expected == module.source_paths()
        names_after = sorted(str(path.relative_to(ROOT)) for path in expected)
        names_before = [entry["path"] for entry in baseline[relative]["members"]]
        assert set(names_after) - set(names_before) == {"tools/hia_python_imports.py"}
        assert set(names_before) - set(names_after) == set()
        for entry in baseline[relative]["members"]:
            expected_identity = baseline_report["source_inputs"][entry["path"]]
            assert entry["bytes"] == expected_identity["bytes"] and entry["sha256"] == expected_identity["sha256"]
            if entry["path"] not in names:
                current_identity = identity(ROOT / entry["path"])
                assert current_identity["bytes"] == entry["bytes"] and current_identity["sha256"] == entry["sha256"]
        rounds = []
        for iteration in range(args.rounds):
            previous, original_time = time_call(original)
            assert previous == expected
            cached._cached_import_names.cache_clear()
            cold, cold_time = time_call(module.source_paths)
            cold_cache = cached._cached_import_names.cache_info()._asdict()
            warm, warm_time = time_call(module.source_paths)
            warm_cache = cached._cached_import_names.cache_info()._asdict()
            assert cold == warm == previous
            rounds.append(dict(iteration=iteration, original=original_time, cached_cold=cold_time,
                cached_warm=warm_time, cold_cache=cold_cache, warm_cache=warm_cache,
                warm_hit_delta=warm_cache["hits"]-cold_cache["hits"],
                warm_miss_delta=warm_cache["misses"]-cold_cache["misses"]))
        medians = {kind: {clock: statistics.median(sample[kind][clock] for sample in rounds)
            for clock in ("wall_ns", "cpu_ns")} for kind in ("original", "cached_cold", "cached_warm")}
        result[relative] = dict(before_sha256=row["before_sha256"], after_sha256=row["after_sha256"],
            original_function_sha256=hashlib.sha256(row["old_function"].encode()).hexdigest(),
            exact_inverse_restores_original=True, exact_current_tree_reference_equivalence=True,
            original_members=names_before, current_members=names_after,
            added_members=["tools/hia_python_imports.py"], removed_members=[],
            rounds=rounds, medians=medians)
    assert identity(args.baseline_report) == baseline_id
    for relative, row in before_inputs.items():
        assert identity(args.before_source / relative) == row
    return dict(components=result, baseline_report=baseline_id, baseline_root=str(args.baseline_root),
        baseline_source_identities=baseline, retained_before_inputs=before_inputs,
        original_reference_loop_sha256=REFERENCE_LOOP_SHA256,
        baseline_worker=dict(argv=command, returncode=worker.returncode,
            stdout_sha256=hashlib.sha256(worker.stdout.encode()).hexdigest(), stderr=worker.stderr),
        timing_scope="Unprofiled source_paths wall/process CPU times. Cold clears only the Python AST-name cache; OS page caches are not flushed. Imports and full runtime verification are excluded.",
        parser_cache_only=True, filesystem_state_cached=False, validator_or_proof_results_cached=False)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    for name in ("patch-report", "before-source", "baseline-root", "baseline-report"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    assert 1 <= args.rounds <= 10
    integration = (args.patch_report, args.before_source, args.baseline_root, args.baseline_report)
    assert all(integration) or not any(integration)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    assert not args.output.exists()
    original_helper = identity(ROOT / "tools/hia_python_imports.py")
    result = dict(schema=SCHEMA, status="FAIL", reference_loop_sha256=REFERENCE_LOOP_SHA256,
        helper=original_helper, test_source=identity(Path(__file__)), python=identity(Path(sys.executable)),
        unit_tests=[], component_tests=None, guest_executions=0, privileged_executions=0,
        native_hia_payload_calls=0, original_tests_or_validators_weakened=False)
    loads = []
    def audit(event, arguments):
        if event == "ctypes.dlopen":
            loads.append(str(arguments[0]))
            raise AssertionError("Import-closure checks may not load native payloads")
    sys.addaudithook(audit)
    try:
        with tempfile.TemporaryDirectory(prefix="import-cache-unit-", dir=args.output.parent) as temporary:
            for index, (name, function) in enumerate(TESTS):
                root = Path(temporary) / str(index)
                root.mkdir()
                cached._cached_import_names.cache_clear()
                details, timing = time_call(lambda: function(root))
                result["unit_tests"].append(dict(name=name, status="PASS", details=details, timing=timing))
        if all(integration):
            result["component_tests"] = real_components(args)
        assert identity(ROOT / "tools/hia_python_imports.py") == original_helper and not loads
        result.update(status="PASS", unit_test_groups=len(TESTS), native_loader_events=loads)
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        with args.output.open("x") as stream:
            json.dump(result, stream, sort_keys=True, indent=2)
            stream.write("\n")
    print(json.dumps(dict(status=result["status"], output=str(args.output),
        unit_test_groups=len(result["unit_tests"]), real_components=len(
            (result.get("component_tests") or {}).get("components", {}))), sort_keys=True))

if __name__ == "__main__":
    main()
