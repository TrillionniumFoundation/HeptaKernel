#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""VM-state model verifier with explicit runtime Suite container adaptation."""
from __future__ import annotations

import argparse
import ast
from collections import Counter
from datetime import datetime, timezone
import hashlib
import gzip
import gc
import resource
import importlib
import json
from pathlib import Path
import sys
import time
import traceback

EXPECTED = json.loads(r'''{
  "default_task_pool_pair_oracle": {
    "path": "tests/default_task_pool_pair_oracle.py",
    "bytes": 26379,
    "sha256": "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4",
    "git_blob": "c96dc5e12b33124648e1a16e2d76aa9b3bc0481e"
  },
  "default_task_pool_pair_cases": {
    "path": "tests/default_task_pool_pair_cases.py",
    "bytes": 37636,
    "sha256": "e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85",
    "git_blob": "0d3031ef96f8ddeb2aa21f984509cc8d4493cb5e"
  },
  "default_task_domain_owner_oracle": {
    "path": "tests/default_task_domain_owner_oracle.py",
    "bytes": 14929,
    "sha256": "6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3",
    "git_blob": "1317755393f171f70a79cfa27a83c77d55811519"
  },
  "default_task_domain_owner_cases": {
    "path": "tests/default_task_domain_owner_cases.py",
    "bytes": 30251,
    "sha256": "61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1",
    "git_blob": "0a0ddbaf0dd3380671fc014eec274d5c081d5af7"
  },
  "default_task_domain_paging_oracle": {
    "path": "tests/default_task_domain_paging_oracle.py",
    "bytes": 8036,
    "sha256": "26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e",
    "git_blob": "285eabaf5859c436aba1370ce2d64166c0f5f5f6"
  },
  "default_task_domain_paging_cases": {
    "path": "tests/default_task_domain_paging_cases.py",
    "bytes": 28345,
    "sha256": "507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4",
    "git_blob": "38708401cde571823ef87c051b166a352620d570"
  },
  "default_task_domain_vm_state_oracle": {
    "path": "tests/default_task_domain_vm_state_oracle.py",
    "bytes": 10722,
    "sha256": "80bc1c1cd05b14a7fffc3ef414bc33e2e6f6cfb558940f7543d343cf1723349b",
    "git_blob": "193e2219ea2b197d21131c5618fd91853c592328"
  },
  "default_task_domain_vm_state_cases": {
    "path": "tests/default_task_domain_vm_state_cases.py",
    "bytes": 38877,
    "sha256": "af7b3234e294a931789ab496224f2ab04821961bb68ce87f4c62d099199bca7a",
    "git_blob": "4af1199c59d21e742c9b6289de20a5835f13dfd7"
  }
}''')
ALLOWED_MODELS = frozenset(EXPECTED)
FORBIDDEN = frozenset(("ctypes", "subprocess"))
CAMPAIGNS = {
    "vm-state": ("default_task_domain_vm_state_oracle", "default_task_domain_vm_state_cases",
                 4461, {"init": 269, "check": 2403, "stage_check": 1789}, 2636, 6555),
}


def now():
    return datetime.now(timezone.utc).isoformat()


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def hook(event, args):
    if event == "import":
        name = args[0]
        root = name.split(".", 1)[0]
        if root in FORBIDDEN or ("build_support" in name) or (
                name not in ALLOWED_MODELS and root not in sys.stdlib_module_names
                and root not in sys.builtin_module_names):
            raise RuntimeError("Model-only import refused: " + name)
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork",
                 "os.forkpty", "ctypes.dlopen", "ctypes.dlsym"):
        raise RuntimeError("Model-only process/native boundary refused: " + event)


def source_inventory(root, output=None):
    rows = {}
    for module, expected in EXPECTED.items():
        raw = (root / expected["path"]).read_bytes()
        actual = {"path": expected["path"], **identity(raw)}
        assert actual == expected, (module, actual, expected)
        rows[module] = actual
        if output is not None:
            target = output / "inputs" / expected["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            assert target.read_bytes() == raw
        tree = ast.parse(raw, filename=expected["path"])
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".", 1)[0]
                assert top not in FORBIDDEN and "build_support" not in name
                assert name in ALLOWED_MODELS or top in sys.stdlib_module_names, name
                imports.add(name)
        rows[module]["literal_imports"] = sorted(imports)
    return rows



class RootStore:
    """Exact ordinary byte custody; compressed blocks are inert data only."""

    def __init__(self, output):
        self.root = output / "root-blocks"
        self.root.mkdir()
        self.put_roots = self.get_roots = 0

    def put(self, raw):
        assert isinstance(raw, bytes)
        references = []
        for offset in range(0, len(raw), 4096):
            chunk = raw[offset:offset + 4096]
            digest = hashlib.sha256(chunk).hexdigest()
            path = self.root / (digest + ".bin.gz")
            if path.exists():
                encoded = path.read_bytes()
            else:
                encoded = gzip.compress(chunk, compresslevel=9, mtime=0)
                with path.open("xb") as target:
                    target.write(encoded)
                assert path.read_bytes() == encoded
            # Content-addressed reuse is accepted only after complete bytes agree.
            assert gzip.decompress(encoded) == chunk
            references.append(digest)
        descriptor = {**identity(raw), "block_bytes": 4096, "blocks": references}
        assert self.get(descriptor) == raw
        self.put_roots += 1
        return descriptor

    def get(self, descriptor):
        assert descriptor["block_bytes"] == 4096
        result = bytearray()
        expected_size = descriptor["bytes"]
        assert len(descriptor["blocks"]) == (expected_size + 4095) // 4096
        for index, digest in enumerate(descriptor["blocks"]):
            assert isinstance(digest, str) and len(digest) == 64
            assert set(digest) <= set("0123456789abcdef")
            raw = gzip.decompress((self.root / (digest + ".bin.gz")).read_bytes())
            assert hashlib.sha256(raw).hexdigest() == digest
            assert len(raw) == min(4096, expected_size - index * 4096)
            result.extend(raw)
        result = bytes(result)
        assert identity(result) == {key: descriptor[key] for key in
                                    ("bytes", "sha256", "git_blob")}
        self.get_roots += 1
        return result

    def finish(self, output):
        rows = []
        for path in sorted(self.root.iterdir()):
            encoded = path.read_bytes()
            raw = gzip.decompress(encoded)
            assert 0 < len(raw) <= 4096
            assert path.name == hashlib.sha256(raw).hexdigest() + ".bin.gz"
            assert encoded[4:8] == bytes(4)
            rows.append(dict(path=str(path.relative_to(output)), mode="100644",
                             compressed=identity(encoded), uncompressed=identity(raw)))
        manifest = dict(schema="heptakernel.model-root-blocks.v1", files=rows,
                        file_count=len(rows), gzip_mtime=0,
                        compressed_bytes=sum(row["compressed"]["bytes"] for row in rows),
                        complete_uncompressed_bytes=sum(row["uncompressed"]["bytes"] for row in rows),
                        every_block_fully_decompressed_and_hashed=True,
                        complete_root_bytes_compared_before_acceptance=True,
                        native_calls=0, compiler_executions=0, guest_executions=0)
        write_json(output / "root-blocks-manifest.json", manifest)
        return {key: value for key, value in manifest.items() if key != "files"}



class DiskRootMap:
    """Insert-ordered mapping; every root read restores complete saved bytes."""

    def __init__(self, store):
        self.store = store
        self.descriptors = {}

    def __contains__(self, key):
        return key in self.descriptors

    def __getitem__(self, key):
        return self.store.get(self.descriptors[key])

    def get(self, key, default=None):
        return self[key] if key in self.descriptors else default

    def __setitem__(self, key, raw):
        # Python dict replacement retains the first insertion order for a root.
        self.descriptors[key] = self.store.put(raw)

    def __iter__(self):
        return iter(self.descriptors)

    def __len__(self):
        return len(self.descriptors)


class DiskRows:
    """Append-only, integer-indexed sequence restoring one original row at a time."""

    def __init__(self, output, store):
        self.root = output / "case-rows"
        self.root.mkdir()
        self.store = store
        self.count = 0

    def append(self, row):
        item = {key: value for key, value in row.items() if key != "before"}
        item["index"] = self.count
        item["before_roots"] = [self.store.put(raw) for raw in row["before"]]
        serialized = (json.dumps(item, sort_keys=True) + "\n").encode("utf-8")
        encoded = gzip.compress(serialized, compresslevel=9, mtime=0)
        path = self.root / (f"{self.count:06d}.json.gz")
        with path.open("xb") as target:
            target.write(encoded)
        assert gzip.decompress(path.read_bytes()) == serialized
        self.count += 1

    def _saved(self, index):
        if not isinstance(index, int):
            raise TypeError("model-row storage supports integer indexing only")
        if index < 0:
            index += self.count
        if not 0 <= index < self.count:
            raise IndexError(index)
        raw = gzip.decompress((self.root / (f"{index:06d}.json.gz")).read_bytes())
        assert raw.endswith(b"\n")
        item = json.loads(raw)
        assert item["index"] == index
        return raw, item

    def records(self):
        names = sorted(path.name for path in self.root.iterdir())
        assert names == [f"{index:06d}.json.gz" for index in range(self.count)]
        for index in range(self.count):
            yield self._saved(index)

    def __getitem__(self, index):
        _, saved = self._saved(index)
        row = {key: value for key, value in saved.items() if key not in ("index", "before_roots")}
        row["before"] = tuple(self.store.get(root) for root in saved["before_roots"])
        for key in ("lengths", "root_ids", "reused"):
            row[key] = tuple(row[key])
        return row

    def __iter__(self):
        for index in range(self.count):
            yield self[index]

    def __len__(self):
        return self.count


def spool_cases(rows, store, output):
    """Consolidate the already preserved exact rows; no model call occurs."""
    assert isinstance(rows, DiskRows) and rows.store is store
    path = output / "complete-case-roots.jsonl.gz"
    with path.open("xb") as binary:
        with gzip.GzipFile(filename="", mode="wb", fileobj=binary, mtime=0) as compressed:
            for raw, _ in rows.records():
                compressed.write(raw)
    count = len(rows)
    gc.collect()
    return path, count


def iter_spooled(path, store):
    with gzip.open(path, "rb") as source:
        for ordinal, line in enumerate(source):
            assert line.endswith(b"\n")
            item = json.loads(line)
            assert item["index"] == ordinal
            descriptors = item.pop("before_roots")
            item["before"] = tuple(store.get(root) for root in descriptors)
            yield item, descriptors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--campaign", choices=CAMPAIGNS, required=True)
    args = parser.parse_args()
    root, output = args.root.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {
        "schema": "heptakernel.default-task-domain-vm-state-model-only.v1",
        "status": "MODEL_ONLY_FAIL", "campaign": args.campaign,
        "started_at": now(), "phase": "source-verification",
        "python_model_processes": 1, "campaign_invocations": 0,
        "model_rows_recomputed": 0, "native_calls": 0, "compiler_executions": 0,
        "guest_executions": 0, "physical_accesses": 0, "ctypes_loads": 0,
        "build_support_imports": 0, "runner_imports": 0,
        "host_qualified": False, "runtime_qualified": False,
        "full_linux_acceptance": "HOLD",
        "all_counts_are_python_model_only": True,
        "complete_roots_retained_in_content_addressed_blocks": True,
        "root_continuity_requires_complete_byte_equality": True,
        "auditor_attempt": 3, "prior_sigkill_cause": "SIGKILL_CAUSE_UNCONFIRMED",
        "suite_method_logic_unchanged": True, "runtime_only_storage_factory": True,
        "storage_adapted_campaign": True, "unadapted_campaign_execution": False,
        "original_campaign_function_called_once_with_storage_adapter": True,
        "stage_commit_authorized": False, "actual_activation": False,
        "default_vm_syscalls_qualified": False, "fault_probes_executed": 0,
        "subject_machine_code_executions": 0,
        "isolated_python": bool(sys.flags.isolated), "no_site": bool(sys.flags.no_site),
        "no_bytecode_writes": bool(sys.flags.dont_write_bytecode),
    }
    started = time.monotonic()
    code = 1
    before = None
    try:
        assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
        assert __debug__ and not sys.flags.optimize
        before = source_inventory(root, output)
        report["source_inputs_before"] = before
        write_json(output / "source-before.json", before)
        report["python"] = {"path": str(Path(sys.executable).resolve()),
                            **identity(Path(sys.executable).resolve().read_bytes()),
                            "version": sys.version}
        report["driver"] = {"path": str(Path(__file__).resolve()),
                            **identity(Path(__file__).read_bytes())}
        write_json(output / "report.json", report)
        sys.addaudithook(hook)
        sys.path.insert(0, str(root / "tests"))
        modules = {name: importlib.import_module(name) for name in EXPECTED}
        assert set(name for name in sys.modules if name.startswith("default_task_")) == ALLOWED_MODELS
        assert not any(name.split(".", 1)[0] in FORBIDDEN or "build_support" in name
                       for name in sys.modules)
        for name, module in modules.items():
            assert Path(module.__file__).resolve() == root / EXPECTED[name]["path"]
        model_name, cases_name, calls, entries, reuses, allocations = CAMPAIGNS[args.campaign]
        model, cases = modules[model_name], modules[cases_name]
        seed = bytes(cases.DEFAULT_SEED)
        (output / "seed.bin").write_bytes(seed)
        report["phase"] = "campaign-generation"
        report["campaign_invocations"] += 1
        write_json(output / "report.json", report)
        block_store = RootStore(output)
        original_suite = cases.Suite
        original_add = original_suite.add
        original_init = original_suite.__init__
        original_campaign = cases.campaign
        factories_used = []

        def storage_factory(seed_value):
            # The original constructor/add bodies run with explicitly adapted containers.
            suite = original_suite(seed_value)
            assert type(suite) is original_suite and type(suite).add is original_add
            assert not suite.rows and not suite.states
            assert not factories_used
            suite.rows = DiskRows(output, block_store)
            suite.states = DiskRootMap(block_store)
            factories_used.append(True)
            return suite

        try:
            cases.Suite = storage_factory
            rows, design = original_campaign(seed)
        finally:
            cases.Suite = original_suite
        assert factories_used == [True]
        assert cases.campaign is original_campaign and cases.Suite is original_suite
        assert original_suite.add is original_add and original_suite.__init__ is original_init
        write_json(output / "design.json", design)
        report["phase"] = "serialize-complete-model-roots"
        report["generated_model_rows"] = len(rows)
        report["peak_rss_kib_after_campaign"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        write_json(output / "report.json", report)
        prepared_path, rows_count = spool_cases(rows, block_store, output)
        del rows
        report["phase"] = "complete-model-row-recomputation"
        report["prepared_complete_roots"] = identity(prepared_path.read_bytes())
        write_json(output / "report.json", report)
        by_entry, categories, result_counts = Counter(), Counter(), Counter()
        model_paths, model_stages = Counter(), Counter()
        states, names = {}, set()
        reuse_count = root_arguments = changed_roots = 0
        inventory_path = output / "recomputed-inventory.jsonl"
        with inventory_path.open("x", encoding="utf-8") as inventory:
            for ordinal, (row, before_descriptors) in enumerate(iter_spooled(prepared_path, block_store)):
                report["current_model_row"] = {"index": ordinal, "name": row["name"]}
                assert row["name"] not in names
                names.add(row["name"])
                before_roots = tuple(row["before"])
                lengths, ids = tuple(row["lengths"]), tuple(row["root_ids"])
                sizes = model.SIZES[row["entry"]]
                assert len(ids) == len(set(ids)) == len(lengths) == len(before_roots) == len(sizes)
                assert all(isinstance(x, bytes) for x in before_roots)
                assert all(0 <= length <= len(raw) for length, raw in zip(lengths, before_roots, strict=True))
                reused = tuple(root_id for root_id in ids if root_id in states)
                assert reused == tuple(row["reused"])
                for root_id, raw in zip(ids, before_roots, strict=True):
                    if root_id in states:
                        assert block_store.get(states[root_id]) == raw, (row["name"], root_id, "model root continuity")
                result, after, info = model.predict(row["entry"], before_roots, lengths)
                assert isinstance(result, int) and 0 <= result <= model.MASK
                after = tuple(after)
                assert len(after) == len(before_roots)
                assert all(isinstance(raw, bytes) for raw in after)
                assert all(len(left) == len(right) for left, right in zip(before_roots, after, strict=True))
                assert all(left[size:] == right[size:]
                           for left, right, size in zip(before_roots, after, sizes, strict=True))
                if row["entry"] not in ("init", "domain_init") or result:
                    assert after == before_roots, (row["name"], "read-only or refused operation changed root")
                else:
                    written = 2 if row["entry"] == "init" else 1
                    assert all(left == right for index, (left, right) in enumerate(zip(before_roots, after, strict=True))
                               if index != written)
                if lengths != tuple(sizes):
                    assert result == (-22 & model.MASK) and after == before_roots
                canonical_info = json.loads(json.dumps(info, sort_keys=True))
                assert canonical_info["model_import_path"] in (
                    [], [model.PAGING_CHECK], [model.OWNER_CHECK],
                    [model.OWNER_CHECK, model.OWNER_CHECK])
                assert canonical_info["modeled_direct_provider_calls"] == len(
                    canonical_info["model_import_path"])
                assert canonical_info["observed_import_calls"] is False
                assert canonical_info["stage_commit_authorized"] is False
                assert canonical_info["actual_activation"] is False
                assert all(isinstance(canonical_info[key], bool) for key in
                           ("vm_initialized", "vm_check_passed", "vm_stage_check_passed"))
                assert canonical_info["vm_initialized"] == (row["entry"] == "init" and result == 0)
                assert canonical_info["vm_check_passed"] == (row["entry"] == "check" and result == 0)
                assert canonical_info["vm_stage_check_passed"] == (row["entry"] == "stage_check" and result == 0)
                after_descriptors = [block_store.put(raw) for raw in after]
                item = {
                    "index": ordinal, "name": row["name"], "entry": row["entry"],
                    "category": row["category"], "lengths": lengths, "root_ids": ids,
                    "reused": reused, "result_u64": str(result),
                    "model_only_info": canonical_info,
                    "before_root_blocks": before_descriptors,
                    "after_root_blocks": after_descriptors,
                    "roots": [{"before": identity(left), "after": identity(right)}
                              for left, right in zip(before_roots, after, strict=True)],
                }
                inventory.write(json.dumps(item, sort_keys=True) + "\n")
                inventory.flush()
                for root_id, descriptor in zip(ids, after_descriptors, strict=True):
                    states[root_id] = descriptor
                by_entry[row["entry"]] += 1
                categories[row["category"]] += 1
                result_counts[str(result)] += 1
                model_paths.update(canonical_info["model_import_path"])
                model_stages[str(canonical_info.get("stage", ""))] += 1
                reuse_count += len(reused)
                root_arguments += len(ids)
                changed_roots += sum(left != right for left, right in zip(before_roots, after, strict=True))
                report["model_rows_recomputed"] += 1
                if report["model_rows_recomputed"] % 128 == 0:
                    write_json(output / "report.json", report)
        assert rows_count == calls == cases.EXPECTED_CALLS == design["planned_calls"]
        assert by_entry == entries == cases.EXPECTED_ENTRIES == design["by_entry"]
        assert categories == cases.EXPECTED_CATEGORIES == design["by_category"]
        assert reuse_count == reuses == cases.EXPECTED_REUSES == design["planned_root_reuses"]
        assert len(states) == allocations == cases.EXPECTED_ALLOCATIONS == design["planned_distinct_allocations"]
        assert root_arguments == reuse_count + len(states)
        assert root_arguments == design["planned_root_arguments"] == 9191
        assert len(categories) == 25
        assert design["stage_consistency_does_not_authorize_commit"] is True
        assert design["all_declared_lengths_fully_allocated"] is True
        assert design["actual_subject_calls"] == design["actual_guest_executions"] == 0
        block_manifest = block_store.finish(output)
        report.update(
            status="MODEL_ONLY_PASS", phase="complete",
            root_block_inventory=block_manifest,
            root_block_puts=block_store.put_roots, root_block_restores=block_store.get_roots,
            complete_case_rows_spooled=rows_count,
            peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            by_entry=dict(sorted(by_entry.items())), by_category=dict(sorted(categories.items())),
            result_u64_counts=dict(sorted(result_counts.items())),
            model_stage_counts=dict(sorted(model_stages.items())),
            model_import_path_counts=dict(sorted(model_paths.items())),
            root_arguments=root_arguments, root_reuses=reuse_count,
            distinct_model_roots=len(states), changed_model_roots=changed_roots,
            inventory=identity(inventory_path.read_bytes()),
            case_literal_assertions_executed=True,
            actual_native_import_count_observed=False)
        code = 0
    except BaseException as error:
        report.update(status="MODEL_ONLY_FAIL", error=repr(error),
                      traceback=traceback.format_exc())
        traceback.print_exc()
    finally:
        try:
            after = source_inventory(root)
            report["source_inputs_after"] = after
            write_json(output / "source-after.json", after)
            assert before is None or before == after
            report["source_bytes_unchanged"] = before == after
            for module, row in (before or {}).items():
                assert identity((output / "inputs" / row["path"]).read_bytes()) == {
                    key: row[key] for key in ("bytes", "sha256", "git_blob")}
        except BaseException as error:
            report.update(status="MODEL_ONLY_FAIL", source_readback_error=repr(error))
            code = 1
            traceback.print_exc()
        report["ended_at"] = now()
        report["duration_seconds"] = time.monotonic() - started
        report["exit_code"] = code
        report["imported_project_modules"] = sorted(
            name for name in sys.modules if name in ALLOWED_MODELS)
        write_json(output / "report.json", report)
        print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
