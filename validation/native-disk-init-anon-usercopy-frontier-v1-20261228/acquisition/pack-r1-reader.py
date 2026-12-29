#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay retained ordinary anon/usercopy observations; never load HIA objects."""
from pathlib import Path, PurePosixPath
import argparse, collections, copy, ctypes as C, gzip, hashlib, importlib, json, re, sys, tarfile, tempfile, types
assert __debug__ and not sys.flags.optimize
SCHEMA = "heptakernel.native-anon-usercopy-frontier.v1"
NAMES = ("anon-model", "anon-ownership", "anon-coordinator", "anon-zero-readers", "usercopy-plan")
TRACE_COUNTS = {"anon-model": 962, "anon-ownership": 924, "anon-coordinator": 532, "usercopy-plan": 834}
SOURCE_PINS = {
 "anon-model": ("tests/test_disk_init_anon_model.py", "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a"),
 "anon-ownership": ("tests/test_disk_init_anon_ownership.py", "34126afdfcabf7a6369076cb88a6645fafc95a55870419989e5d9b3ce884bcb6"),
 "anon-coordinator": ("tests/test_disk_init_anon_coordinator.py", "d3c5c645c9b3522eb8adff716e510b0da7eac3b3fb2f717a007acb8df5377227"),
 "anon-zero-readers": ("tests/test_disk_init_anon_zero_readers.py", "bfa24fe1083f6bc7d5609953b8307b7979375016cf3b1d2f8da8f959d33f69ce"),
 "usercopy-plan": ("tests/test_disk_init_usercopy_plan.py", "fa2e9148ddd33d4d354183b011cf762cbd012ca38e9f8a603d6c36ba3f6c74cc")}
SCOPE = dict(additional_native_calls=0, new_compilations=0, guest_executions=0,
             privileged_executions=0, default_runtime_adopted=False,
             runtime_qualified=False, full_linux_acceptance="HOLD")
ROOT_BYTES = {"anon-model": 3331983, "anon-ownership": 26937155,
              "anon-coordinator": 34603014, "usercopy-plan": 54792195}
GUARD_BYTES = {"anon-model": 0, "anon-ownership": 177408,
               "anon-coordinator": 102144, "usercopy-plan": 0}

def strict(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, ("duplicate JSON key", key)
        result[key] = value
    return result

def constant(value):
    raise ValueError("Non-finite JSON constant: " + value)

def read_json(raw):
    return json.loads(raw, object_pairs_hook=strict, parse_constant=constant)

def normal(value):
    return read_json(json.dumps(value, allow_nan=False))

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    h, size = hashlib.sha256(), 0
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1 << 20):
            h.update(chunk)
            size += len(chunk)
    return dict(bytes=size, sha256=h.hexdigest())

def full_identity(path):
    path = Path(path).resolve()
    return dict(path=str(path), **identity(path))

def safe(name):
    p = PurePosixPath(name)
    assert name and not name.startswith("/") and "\\" not in name
    assert str(p) == name and all(x not in ("", ".", "..") for x in p.parts)
    return name

def all_objects(value, prefix=""):
    if isinstance(value, dict):
        if "path" in value and "object_sha256" in value:
            yield prefix, value
        for key, child in value.items():
            yield from all_objects(child, prefix + "/" + str(key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from all_objects(child, prefix + "/" + str(index))

def bind_candidate(candidate_path, reports, full=full_identity, read=None):
    if read is None:
        read = lambda p: Path(p).read_bytes()
    candidate_id = full(candidate_path)
    candidate = read_json(read(candidate_path))
    assert candidate["status"] == "BUILT" and candidate["native_linked_object_count"] == 102
    inv = candidate["inventory_extension"]
    paths, hashes = inv["object_paths"], inv["object_sha256"]
    assert len(paths) == len(set(paths)) == len(hashes) == 102
    assert (inv["original_native_objects"], inv["added_native_objects"], inv["current_native_objects"]) == (101, 1, 102)
    assert inv["original_inventory_preserved"] and inv["original_object_order_preserved"]
    objects = [full(path) for path in paths]
    assert [row["sha256"] for row in objects] == hashes
    baseline_id = candidate["baseline_report"]
    assert full(baseline_id["path"]) == baseline_id
    baseline = read_json(read(baseline_id["path"]))
    assert baseline["status"] == "BUILT" and baseline["native_linked_object_count"] == 101
    assert baseline["native"]["object_paths"] == paths[:101]
    assert baseline["native"]["object_sha256"] == hashes[:101]
    images = {key: candidate["executable"][key] for key in ("linked", "image")}
    for row in images.values():
        assert full(row["path"]) == row
    for relative, row in candidate["source_inputs"].items():
        assert full(row["path"]) == row
    subjects = {}
    for name, report in reports.items():
        seen, rows = set(), []
        for key, descriptor in all_objects(report):
            path = descriptor["path"]
            if path in seen:
                continue
            seen.add(path)
            obj = full(path)
            assert obj["sha256"] == descriptor["object_sha256"], (name, key)
            source = descriptor.get("source")
            if source:
                assert full(source["path"]) == source
                if "source_sha256" in descriptor:
                    assert source["sha256"] == descriptor["source_sha256"]
            source_hash = descriptor.get("source_sha256", source["sha256"] if source else None)
            matches = [dict(index=index, **row) for index, row in enumerate(objects)
                       if row["sha256"] == obj["sha256"]]
            source_matches = [relative for relative, row in candidate["source_inputs"].items()
                              if source_hash and row["sha256"] == source_hash]
            if "/host_link/doubles/" in key:
                role = "controlled_terminal_double"
            elif "/privileged/" in key or (name == "anon-zero-readers" and key == "/complete_owner_compile"):
                role = "compiled_complete_owner_not_executed_by_this_campaign"
            elif name == "anon-zero-readers":
                role = "executed_reader_helper_only"
            else:
                role = "ordinary_component_or_ordinary_provider"
            rows.append(dict(report_key=key, object=obj, source=source, source_sha256=source_hash,
                role=role, complete_object_matches=matches,
                complete_object_member_of_candidate=bool(matches),
                source_present_in_candidate_input_manifest=source_matches))
        assert rows, name
        subjects[name] = dict(objects=rows, report=full(report["output"] + "/report.json")
            if "output" in report else None, candidate_image_executions_by_this_campaign=0)
    assert full(candidate_path) == candidate_id
    for row in objects:
        assert full(row["path"]) == row
    return dict(schema=SCHEMA + ".candidate-binding", status="BOUND",
        candidate_report=candidate_id, baseline_report=baseline_id, images=images,
        candidate_objects=objects, native_objects_checked=102, subjects=subjects,
        binding_only=True, original_runtime_verifier_rerun=False,
        all_complete_candidate_objects_and_sources_reread=True, **SCOPE)

def check_package(package):
    assert package["schema"] == SCHEMA and package["scope"] == SCOPE
    assert package["trace_counts"] == TRACE_COUNTS
    assert package["trace_records"] == 3252 and package["original_native_or_helper_calls"] == 35832
    assert package["zero_reader_original_helper_calls"] == 32580
    assert package["zero_reader_saved_per_call_observations"] == 0
    assert package["zero_reader_report_cases"] == 4
    assert package["original_tests_and_gates_changed"] is False
    assert set(package["reports"]) == set(NAMES)
    assert package["r1_directory_existed"] is False

def check_report(name, report):
    assert report["status"] == "PASS" and report["full_linux_acceptance"] == "HOLD"
    if name == "anon-zero-readers":
        assert report["helper_only"] is True
        for key in ("complete_zero_entry_calls", "page_zero_operations",
                    "control_register_or_msr_accesses", "actual_guest_executions"):
            assert report[key] == 0
        assert report["host_physical_provenance_claimed"] is False
        assert report["counts"]["native_helper_calls"] == 32580 and len(report["cases"]) == 4
        return
    for key in ("actual_runtime_graph",):
        assert report[key] is False
    assert report["guest_boots"] == report["syscalls_executed"] == report["live_page_tables_modified"] == 0
    call_key = "native_calls" if name in ("anon-model", "anon-ownership") else "native_entry_calls"
    assert report["counts"][call_key] == TRACE_COUNTS[name]
    root_key = "complete_readonly_root_bytes_compared" if name == "anon-ownership" else "complete_root_bytes_compared"
    assert report["counts"][root_key] == ROOT_BYTES[name]
    if name == "anon-coordinator":
        assert report["actual_privileged_terminals_native"] is False
        assert report["real_privileged_terminal_calls"] == 0
        assert report["default_mmap_integrated"] is report["default_mprotect_integrated"] is False
        assert report["provider_count_scope"] == "predicted from independent model, not individually instrumented native calls"
    elif name == "usercopy-plan":
        assert report["runtime_qualified"] is report["physical_memory_access"] is False
        assert report["user_bytes_copied"] == report["privileged_host_executions"] == 0
    else:
        assert report["default_mmap_integrated"] is False

def unpack(archive, expected_sha, work):
    before = identity(archive)
    assert re.fullmatch("[0-9a-f]{64}", expected_sha) and before["sha256"] == expected_sha
    observed, total = {}, 0
    with tarfile.open(archive, "r:xz") as incoming:
        for member in incoming:
            name = safe(member.name)
            assert name not in observed and member.isfile() and not member.issparse() and not member.linkname
            assert member.mode == 0o644 and len(observed) < 10000 and 0 <= member.size <= 1024 ** 3
            total += member.size
            assert total <= 2 * 1024 ** 3
            destination = work / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            count, digest = 0, hashlib.sha256()
            with incoming.extractfile(member) as source, destination.open("xb") as target:
                while chunk := source.read(1 << 20):
                    target.write(chunk)
                    count += len(chunk)
                    digest.update(chunk)
            assert count == member.size
            observed[name] = dict(bytes=count, sha256=digest.hexdigest(), mode=0o644)
    manifest = read_json((work / "MANIFEST.json").read_bytes())
    assert manifest["schema"] == SCHEMA + ".manifest"
    assert set(observed) == set(manifest["files"]) | {"MANIFEST.json"}
    for name, row in manifest["files"].items():
        assert observed[name] == row
    assert identity(archive) == before
    return manifest, dict(archive=before, members=len(observed), uncompressed_bytes=total,
        all_members_read_back=True, links_duplicates_traversal_and_missing_members_rejected=True)

def checked(work, manifest, member, expected=None):
    path = work / safe(member)
    row = manifest["files"][member]
    got = identity(path)
    assert got == {key: row[key] for key in ("bytes", "sha256")}
    if expected is not None:
        assert got == {key: expected[key] for key in ("bytes", "sha256")}
    return path

def restore_paths(work, manifest, package):
    aliases = read_json(checked(work, manifest, "PATH_BINDINGS.json").read_bytes())
    assert aliases["schema"] == SCHEMA + ".paths"
    for absolute, row in aliases["files"].items():
        assert Path(absolute).is_absolute()
        checked(work, manifest, row["member"], row)
    def resolve(absolute):
        assert str(absolute) in aliases["files"], ("unretained identity", str(absolute))
        return work / safe(aliases["files"][str(absolute)]["member"])
    def mapped_full(absolute):
        return dict(path=str(absolute), **identity(resolve(absolute)))
    sources = read_json(checked(work, manifest, "SOURCE_BINDINGS.json").read_bytes())
    assert sources["schema"] == SCHEMA + ".sources" and len(sources["files"]) == package["source_files"]
    for relative, row in sources["files"].items():
        assert row["original"]["path"] == package["source_root"] + "/" + safe(relative)
        for member in row["copies"]:
            checked(work, manifest, member, row["original"])
        checked(work, manifest, "frozen/" + relative, row["original"])
    return resolve, mapped_full, sources

def relocate_identities(value, frozen, sources):
    if isinstance(value, list):
        return [relocate_identities(child, frozen, sources) for child in value]
    if not isinstance(value, dict):
        return value
    result = {key: relocate_identities(child, frozen, sources) for key, child in value.items()}
    if set(("path", "sha256", "bytes")) <= set(result):
        path = Path(result["path"])
        if path.is_relative_to(frozen):
            relative = str(path.relative_to(frozen))
            original = sources["files"][relative]["original"]
            assert identity(path) == {key: original[key] for key in ("bytes", "sha256")}
            assert result["bytes"] == original["bytes"] and result["sha256"] == original["sha256"]
            result["path"] = original["path"]
    return result

def check_receipts(work, manifest, package, reports, resolve):
    path = checked(work, manifest, "runs/acquisition/root-pty-receipts.json")
    assert identity(path)["sha256"] == "16c90284b3c8c8a661cecef24868534c13d8d17b291d9f0475026b751ac3ee9d"
    receipt = read_json(path.read_bytes())
    assert receipt["schema"] == "heptakernel.native-anon-usercopy-root-acquisition.v1"
    assert receipt["streams"] == "PTY combined stdout and stderr; no separate empty stderr claim"
    assert len(receipt["attempts"]) == 10
    seen, result = set(), []
    for attempt in receipt["attempts"]:
        name, round_number = attempt["name"], attempt["round"]
        assert name in NAMES and round_number in (1, 2) and (name, round_number) not in seen
        seen.add((name, round_number))
        launch, observation = attempt["launch"], attempt["observation"]
        status = observation["status"]
        assert launch["cwd"] == package["source_root"] and launch["executable"] == "/usr/bin/python3"
        assert launch["host"] == observation["host"] == "ai395"
        arguments = launch["args"]
        prefix = ["-I", "-S", "-B"] if round_number == 1 else ["-B"]
        assert arguments[:len(prefix)] == prefix and arguments[len(prefix)] == SOURCE_PINS[name][0]
        assert status["state"] == "exited" and status["exit_code"] == (1 if round_number == 1 else 0)
        assert observation["output_complete"] and status["output_complete"] and status["capture_error"] is None
        assert not observation["text_is_lossy"] and not observation["truncated_before_offset"] and not observation["utf8_pending"]
        raw = resolve(observation["archive_path"]).read_bytes()
        assert raw == observation["text"].encode() and sha(raw) == observation["chunk_sha256"]
        assert observation["offset"] == 0
        assert len(raw) == observation["next_offset"] == observation["available_end"]
        assert len(raw) == status["bytes_seen"] == status["bytes_stored"]
        if round_number == 1:
            assert "ModuleNotFoundError" in observation["text"]
        else:
            summary = read_json(raw.decode().strip())
            assert summary["status"] == "PASS" and summary["counts"] == reports[name]["counts"]
            if "native_return_counts" in summary:
                assert summary["native_return_counts"] == reports[name]["native_return_counts"]
        result.append(dict(name=name, round=round_number, session_id=observation["session_id"],
            exit_code=status["exit_code"], combined_output_bytes=len(raw), combined_output_sha256=sha(raw)))
    assert seen == {(name, number) for name in NAMES for number in (1, 2)}
    return result

class ProbePassed(Exception):
    pass

class Trace:
    """Supply only recorded return values/bytes to unchanged original checks."""
    def __init__(self, name, rows, resolve, probe=False):
        self.name, self.rows, self.resolve, self.probe = name, iter(rows), resolve, probe
        self.current = next(self.rows, None)
        self.inflight = False
        self.records = self.root_bytes = self.guard_bytes = 0
        self.first = copy.deepcopy(self.current)

    def roots(self, field):
        items = self.current[field]
        assert len(items) == 3
        result = []
        for item in items:
            if self.name == "usercopy-plan":
                assert set(item) == {"path", "bytes", "sha256"}
                raw = self.resolve(item["path"]).read_bytes()
                assert len(raw) == item["bytes"] and sha(raw) == item["sha256"]
            else:
                assert isinstance(item, str) and re.fullmatch("(?:[0-9a-f]{2})*", item)
                raw = bytes.fromhex(item)
            result.append(raw)
        return result

    def call(self, key, *arguments):
        row = self.current
        assert row is not None and not self.inflight and len(arguments) == 6
        assert row["index"] == self.records + 1
        if self.name == "anon-model":
            assert key == row["kind"]
        elif self.name == "anon-coordinator":
            assert key == (row["variant"], row["entry"])
        else:
            assert key == self.name
        before, after = self.roots("before"), self.roots("after")
        lengths = [len(raw) for raw in before]
        assert [int(arguments[index]) for index in (1, 3, 5)] == lengths
        assert [len(raw) for raw in after] == lengths
        if "root_lengths" in row:
            assert row["root_lengths"] == lengths
        assert sum(lengths) == row.get("complete_root_bytes_compared", row.get("complete_readonly_root_bytes_compared"))
        pointers = [int(arguments[index]) for index in (0, 2, 4)]
        assert all(C.string_at(address, len(raw)) == raw for address, raw in zip(pointers, before))
        guards = None
        if self.name in ("anon-ownership", "anon-coordinator"):
            guards = [bytes.fromhex(raw) for raw in row["canaries_observed"]]
            expected = [bytes.fromhex(raw) for raw in row["canaries_expected"]]
            assert len(guards) == len(expected) == 3 and all(len(raw) == 64 for raw in guards + expected)
            assert expected == [bytes([byte]) * 64 for byte in (0x91, 0xa7, 0xb3)]
            assert guards == expected, "saved canary changed"
        for index, (address, raw) in enumerate(zip(pointers, after)):
            C.memmove(address, raw, len(raw))
            if guards is not None:
                C.memmove(address - 32, guards[index][:32], 32)
                C.memmove(address + len(raw), guards[index][32:], 32)
        self.inflight = True
        self.root_bytes += sum(lengths)
        self.guard_bytes += 192 if guards is not None else 0
        value = row["result"] if self.name == "anon-coordinator" else row["status"]
        assert isinstance(value, int) and 0 <= value < (1 << (32 if self.name == "anon-model" else 64))
        return value

    def write(self, text):
        assert self.inflight and self.current is not None
        regenerated = read_json(text)
        assert regenerated == self.current, ("record differs", self.name, self.records + 1,
            sorted(key for key in set(regenerated) | set(self.current) if regenerated.get(key) != self.current.get(key)))
        self.records += 1
        self.inflight = False
        if self.probe:
            raise ProbePassed()
        self.current = next(self.rows, None)

    def finish(self):
        assert self.current is None and not self.inflight
        assert self.records == TRACE_COUNTS[self.name]
        assert self.root_bytes == ROOT_BYTES[self.name] and self.guard_bytes == GUARD_BYTES[self.name]

def campaign(name, module, trace, report, resolve):
    c = module.Campaign.__new__(module.Campaign)
    c.trace, c.names, c.counts = trace, set(), collections.Counter()
    if name == "anon-model":
        c.native = {kind: (lambda *args, key=kind: trace.call(key, *args)) for kind in ("map", "shadow")}
        c.statuses = {kind: collections.Counter() for kind in c.native}
        c.histories = []
    elif name == "anon-ownership":
        c.native = lambda *args: trace.call(name, *args)
        c.statuses, c.phases, c.lifetimes = collections.Counter(), collections.Counter(), []
        c.support = importlib.import_module("disk_init_anon_ownership_build_support")
    elif name == "anon-coordinator":
        c.functions = {variant: {entry: (lambda *args, key=(variant, entry): trace.call(key, *args))
            for entry in ("init", "syscall")} for variant in ("success", "publish_refusal", "zero_refusal")}
        c.results, c.predictions, c.lifetimes = collections.Counter(), collections.Counter(), []
    else:
        c.fn = lambda *args: trace.call(name, *args)
        c.returns, c.payloads = collections.Counter(), {}
        payloads = {row["sha256"]: row for row in report["unique_root_payloads"]}
        assert len(payloads) == len(report["unique_root_payloads"]) == 1298
        for digest, row in payloads.items():
            raw = resolve(row["path"]).read_bytes()
            assert sha(raw) == digest and len(raw) == row["bytes"]
        def retain(self, raw):
            digest = sha(raw)
            assert digest in payloads
            row = payloads[digest]
            assert resolve(row["path"]).read_bytes() == raw
            self.payloads.setdefault(digest, row)
            return row
        c.retain = types.MethodType(retain, c)
    return c

def run_cases(name, module, c):
    if name == "anon-model":
        module.admission_cases(c)
        module.transition_cases(c)
        module.shadow_cases(c)
        module.histories(c)
    elif name == "anon-ownership":
        module.positive_cases(c)
        module.admission_cases(c)
        module.owned_state_cases(c)
        module.lifetime_cases(c)
    elif name == "anon-coordinator":
        module.normal_cases(c)
        module.errno_cases(c)
        module.refusal_cases(c)
        module.terminal_cases(c)
        module.lifetime_cases(c)
        module.protect_cases(c)
        module.protect_lifetime_cases(c)
    else:
        snapshots = module.states()
        module.normal_cases(c, snapshots)
        module.request_cases(c, snapshots)
        module.owner_cases(c, snapshots)
        module.interval_samples(c, snapshots)

def replay_campaign(name, module, report, resolve):
    with gzip.open(resolve(report["trace"]["path"]), "rt", encoding="utf-8") as source:
        trace = Trace(name, (read_json(line) for line in source), resolve)
        c = campaign(name, module, trace, report, resolve)
        run_cases(name, module, c)
        trace.finish()
    assert normal(dict(c.counts)) == report["counts"]
    if name == "anon-model":
        assert normal({key: dict(value) for key, value in c.statuses.items()}) == report["native_status_counts"]
        assert normal(c.histories) == report["ordinary_lifetimes"]
        assert set(c.statuses["map"]) == {0, 1, 2, 3, 4, 6, 7, 9, 10}
        assert set(c.statuses["shadow"]) == {0, 1, 2, 3, 4, 5, 6}
    elif name == "anon-ownership":
        assert normal(dict(c.statuses)) == report["native_status_counts"]
        assert normal(dict(c.phases)) == report["phase_counts"]
        assert normal(c.lifetimes) == report["authored_ownership_lifetimes"]
    elif name == "anon-coordinator":
        assert dict(c.results) == report["native_return_counts"]
        assert dict(c.predictions) == report["predicted_provider_counts"]
        assert normal(c.lifetimes) == report["transaction_lifetimes"]
    else:
        assert dict(c.returns) == report["native_return_counts"]
        assert list(c.payloads.values()) == report["unique_root_payloads"]
    return dict(records=trace.records, exact_complete_root_bytes=trace.root_bytes,
        saved_guard_bytes=trace.guard_bytes, original_counts=report["counts"],
        unchanged_original_case_sequence_and_checks=True, every_record_reconstructed_exactly=True,
        same_original_models=True, new_independent_semantic_oracle=False,
        guard_scope="saved observed guard bytes" if trace.guard_bytes else "original runtime assertion; no saved guard bytes",
        **SCOPE), trace.first

def zero_report_check(report):
    expected_counts = dict(native_helper_calls=0, byte_calls=0, word_calls=0,
        capacity_endpoint_calls=0, root_bytes_compared=0, canary_bytes_compared=0)
    expected_cases = []
    for pattern in (0, 1):
        for capacity in (64, 4096):
            byte_calls, word_calls = capacity, capacity - 7
            endpoint_calls = 0
            if capacity == 4096:
                byte_calls += 3992
                word_calls += 3992
                endpoint_calls = 7984
            total = byte_calls + word_calls
            expected_counts["native_helper_calls"] += total
            expected_counts["byte_calls"] += byte_calls
            expected_counts["word_calls"] += word_calls
            expected_counts["capacity_endpoint_calls"] += endpoint_calls
            expected_counts["root_bytes_compared"] += capacity * total
            expected_counts["canary_bytes_compared"] += 64 * total
            expected_cases.append(dict(pattern=pattern, backing_capacity=capacity,
                native_helper_calls=total, all_byte_offsets=True, all_valid_word_offsets=True,
                aligned_and_unaligned_word_offsets=True, roots_and_canaries_unchanged=True))
    assert report["counts"] == expected_counts and report["cases"] == expected_cases
    assert report["random_seed"] == 2026121212
    assert report["logical_used_endpoint_range"] == [105, 4096] and report["logical_used_endpoint_cases"] == 3992
    assert report["backing_capacities"] == [64, 4096]
    assert report["logical_used_is_test_endpoint_not_native_length_argument"] is True
    assert "trace" not in report and "per_call_observations" not in report
    return expected_counts

def zero_check(module, report, resolve, frozen, sources):
    counts = zero_report_check(report)
    source = resolve(report["complete_owner_compile"]["source"]["path"]).read_bytes()
    assert source == (frozen / "src/disk_init_anon_zero.hepta").read_bytes()
    helper = resolve(report["helper_compile"]["source"]["path"]).read_bytes()
    assert module.helper_source(source) == helper
    source_binding = relocate_identities(module.support.source_binding(), frozen, sources)
    assert source_binding == report["source_binding"]
    for key in ("complete_owner_compile", "helper_compile"):
        descriptor = report[key]
        before = module.elf(resolve(descriptor["native"]["path"]).read_bytes())
        after = module.elf(resolve(descriptor["path"]).read_bytes())
        text = before["sections"][".text"]["data"]
        assert text == after["sections"][".text"]["data"]
        assert sha(text) == descriptor["native_binding"]["text_sha256"]
        assert len(text) == descriptor["native_binding"]["text_bytes"]
        assert descriptor["export"] in after["symbols"]
    helper_object = module.elf(resolve(report["helper_compile"]["path"]).read_bytes())
    library = module.elf(resolve(report["shared_library"]["path"]).read_bytes())
    assert helper_object["sections"][".text"]["data"] == library["sections"][".text"]["data"]
    assert module.SYMBOL in library["symbols"]
    assert report["complete_owner_compile"]["export"] not in library["symbols"]
    return dict(status="AGGREGATES_AND_HELPER_IDENTITIES_VERIFIED", reported_original_helper_calls=32580,
        report_cases_checked=4, saved_per_call_observations=0, replayed_native_returns=0,
        saved_root_bytes_checked=0, saved_canary_bytes_checked=0,
        original_aggregate_counts=counts, exact_reader_source_bodies_checked=True,
        complete_helper_object_and_shared_text_checked_without_loading=True,
        complete_zero_owner_executions=0,
        limitation="The original CLI retained four aggregate cases, not the 32,580 return values or per-call root/canary bytes.",
        **SCOPE)

def negative_controls(package, first, reports, modules, resolve):
    accepted, rejected = [], []
    def probe(name, row):
        trace = Trace(name, [row], resolve, probe=True)
        c = campaign(name, modules[name], trace, reports[name], resolve)
        run_cases(name, modules[name], c)
        raise AssertionError("probe returned without consuming an observation")
    for name in TRACE_COUNTS:
        try:
            probe(name, copy.deepcopy(first[name]))
        except ProbePassed:
            accepted.append(name)
        else:
            raise AssertionError("unmodified control was not accepted")
    def reject(label, action):
        try:
            action()
        except ProbePassed:
            raise AssertionError("corrupt saved observation accepted: " + label)
        except (AssertionError, KeyError, ValueError, IndexError, TypeError):
            rejected.append(label)
        else:
            raise AssertionError("negative control accepted: " + label)
    def damaged(name, change):
        row = copy.deepcopy(first[name])
        change(row)
        return lambda: probe(name, row)
    def corrupt_hex(value):
        return f"{int(value[:2], 16) ^ 1:02x}" + value[2:]
    reject("model changed return", damaged("anon-model", lambda r: r.__setitem__("status", r["status"] + 1)))
    reject("model changed output", damaged("anon-model", lambda r: r["after"].__setitem__(1, corrupt_hex(r["after"][1]))))
    reject("model changed case name", damaged("anon-model", lambda r: r.__setitem__("name", "invented-case")))
    reject("ownership changed readonly output", damaged("anon-ownership", lambda r: r["after"].__setitem__(0, corrupt_hex(r["after"][0]))))
    reject("ownership changed saved canary", damaged("anon-ownership", lambda r: r["canaries_observed"].__setitem__(0, "00" + r["canaries_observed"][0][2:])))
    reject("coordinator changed root length", damaged("anon-coordinator", lambda r: r["root_lengths"].__setitem__(2, r["root_lengths"][2] + 1)))
    reject("coordinator changed signed return", damaged("anon-coordinator", lambda r: r.__setitem__("signed_result", 1)))
    reject("coordinator invented provider sequence", damaged("anon-coordinator", lambda r: r["predicted_provider_sequence"].append({"provider": "invented"})))
    reject("usercopy changed root digest", damaged("usercopy-plan", lambda r: r["before"][0].__setitem__("sha256", "0" * 64)))
    reject("usercopy omitted output root", damaged("usercopy-plan", lambda r: r["after"].pop()))
    bad_zero = copy.deepcopy(reports["anon-zero-readers"])
    bad_zero["per_call_observations"] = 32580
    reject("zero readers invented saved observations", lambda: zero_report_check(bad_zero))
    for key, value, label in (
        ("trace_records", 35832, "helper aggregates inflated into trace records"),
        ("zero_reader_saved_per_call_observations", 32580, "zero helper per-call credit invented")):
        bad = copy.deepcopy(package)
        bad[key] = value
        reject(label, lambda bad=bad: check_package(bad))
    for key, value in (("default_runtime_adopted", True), ("guest_executions", 1)):
        bad = copy.deepcopy(package)
        bad["scope"][key] = value
        reject("invented " + key, lambda bad=bad: check_package(bad))
    return dict(unmodified_first_observations_accepted=accepted, rejected=rejected)

def replay(work, manifest, package, controls):
    check_package(package)
    resolve, mapped_full, sources = restore_paths(work, manifest, package)
    reports = {name: read_json(checked(work, manifest, package["reports"][name]["member"],
                package["reports"][name]).read_bytes()) for name in NAMES}
    for name, report in reports.items():
        check_report(name, report)
        for relative, row in report["source_inputs"].items():
            assert mapped_full(row["path"]) == row
        if name in TRACE_COUNTS:
            assert mapped_full(report["trace"]["path"]) == report["trace"]
    receipts = check_receipts(work, manifest, package, reports, resolve)
    binding = read_json(checked(work, manifest, "candidate-binding.json").read_bytes())
    expected_binding = bind_candidate(binding["candidate_report"]["path"], reports, mapped_full,
                                       lambda path: resolve(path).read_bytes())
    assert binding == expected_binding
    events = []
    def audit(event, args):
        if event == "ctypes.dlopen":
            events.append(dict(event=event, library=args[0]))
            raise AssertionError("Saved replay may not load native libraries")
        assert event not in ("subprocess.Popen", "os.system", "os.exec",
                             "os.posix_spawn", "os.fork", "os.forkpty"), event
    sys.addaudithook(audit)
    frozen = work / "frozen"
    sys.path[:0] = [str(frozen / "tests"), str(frozen / "tools")]
    modules = {}
    for name, (relative, digest) in SOURCE_PINS.items():
        path = frozen / relative
        assert identity(path)["sha256"] == digest
        module = importlib.import_module(path.stem)
        assert Path(module.__file__).resolve() == path.resolve()
        modules[name] = module
    review = relocate_identities(modules["anon-model"].adaptation_review(), frozen, sources)
    assert review == reports["anon-model"]["adaptation_review"]
    results, first = {}, {}
    for name in TRACE_COUNTS:
        results[name], first[name] = replay_campaign(name, modules[name], reports[name], resolve)
    zero = zero_check(modules["anon-zero-readers"], reports["anon-zero-readers"], resolve, frozen, sources)
    control_results = negative_controls(package, first, reports, modules, resolve) if controls else None
    origins = {}
    for name, module in tuple(sys.modules.items()):
        filename = getattr(module, "__file__", None)
        if not filename:
            continue
        path = Path(filename).resolve()
        if path == Path(__file__).resolve():
            continue
        assert not path.is_relative_to(Path(package["source_root"])), ("live repository import", filename)
        if path.is_relative_to(frozen):
            relative = str(path.relative_to(frozen))
            expected = sources["files"][relative]["original"]
            assert identity(path) == {key: expected[key] for key in ("bytes", "sha256")}
            origins[name] = relative
    for relative, row in sources["files"].items():
        assert identity(frozen / relative) == {key: row["original"][key] for key in ("bytes", "sha256")}
    assert not events
    return dict(status="PASS", campaigns=results, zero_readers=zero, acquisition=receipts,
        candidate_binding=binding, trace_records=3252, exact_root_bytes_checked=sum(ROOT_BYTES.values()),
        saved_guard_bytes_checked=sum(GUARD_BYTES.values()), original_native_or_helper_entries=35832,
        original_zero_helper_entries_without_saved_per_call_bytes=32580,
        module_origins=origins, restored_source_files=len(sources["files"]), loader_events=events,
        controls=control_results, original_producer_verifiers_rerun=False,
        same_original_oracles_replayed=True, new_independent_semantic_oracle=False, **SCOPE)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    assert not args.output.exists()
    result = dict(schema=SCHEMA + ".replay", status="FAIL")
    try:
        with tempfile.TemporaryDirectory(prefix="anon-usercopy-replay-", dir=args.output.parent) as temporary:
            work = Path(temporary)
            manifest, proof = unpack(args.archive, args.sha256, work)
            package = read_json(checked(work, manifest, "PACKAGE.json").read_bytes())
            result["archive_readback"] = proof
            result["saved_replay"] = replay(work, manifest, package, args.controls)
            result.update(status="PASS", **SCOPE)
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        with args.output.open("x") as stream:
            json.dump(result, stream, sort_keys=True, indent=2)
            stream.write("\n")
    print(json.dumps(dict(status=result["status"], output=str(args.output),
        trace_records=result.get("saved_replay", {}).get("trace_records"), additional_native_calls=0),
        sort_keys=True))

if __name__ == "__main__":
    main()
