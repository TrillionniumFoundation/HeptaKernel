import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
from collections import Counter

if len(sys.argv) != 2:
    raise ValueError("exact private native-base argument required")
BASE = Path(sys.argv[1])
SOURCE = BASE / "host-r1"
OUT = BASE / "host-independent-math-r1"
REPORT_PATH = OUT / "report.json"
CONFIG_TEXT = sys.stdin.read(65537)
if (len(CONFIG_TEXT.encode("utf-8")) > 65536 or
        hashlib.sha256(CONFIG_TEXT.encode("utf-8")).hexdigest() != "4d9cbeacbc39927260f9913b3d51d5d50ad9a1e57b8b0ae9b750cf152b3dffe8"):
    raise ValueError("exact private original input metadata required")
CONFIG = json.loads(CONFIG_TEXT)
MASK64 = (1 << 64) - 1
EINVAL = (1 << 64) - 22
GUARD = 32
MAX_LINE_BYTES = 1024 * 1024
CASES = 3006
CALLS = 24048
EXPECTED_SPAN_BYTES = 9666800
PROFILES = {
    "native_linux_bitmap_zero32_v1": (32, "zero"),
    "native_linux_bitmap_fill32_v1": (32, "fill"),
    "native_linux_bitmap_copy32_v1": (32, "copy"),
    "native_linux_bitmap_zero64_v1": (64, "zero"),
    "native_linux_bitmap_fill64_v1": (64, "fill"),
    "native_linux_bitmap_copy64_v1": (64, "copy"),
}
EXPECTED_COUNTS = dict(zip(PROFILES, (3840, 3840, 4344, 3840, 3840, 4344)))
EXPECTED_SYMBOL_OFFSETS = dict(zip(PROFILES, (14824, 14893, 14962, 15051, 15120, 15189)))
EXPECTED_TEXT_SHA256 = "fd91fd974aa925ead9d4aaa48509697dc29eaa7a829334b51aa074b7befb0194"
READ_FDS = set()
WRITE_FDS = set()
READ_PATHS = {SOURCE / "report.json", SOURCE / "journal.jsonl", SOURCE / "observations.jsonl"}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def no_execution(event, args):
    if (event in ("exec", "compile", "import", "subprocess.Popen", "os.system",
                  "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp",
                  "pty.spawn") or event.startswith(("os.exec", "os.spawn", "ctypes.", "socket."))):
        raise PermissionError("independent-data-only rejects " + event)
    if event == "open":
        path, mode, flags = args[:3]
        flags = 0 if flags is None else flags
        require(type(flags) is int, "exact integer open flags")
        writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        writing = writing or (type(mode) is str and any(c in mode for c in "wax+"))
        if type(path) is int:
            require(path in (WRITE_FDS if writing else READ_FDS | WRITE_FDS),
                    "unknown opened descriptor")
        else:
            p = Path(os.fsdecode(path))
            require(p.is_absolute() and p.resolve() == p, "canonical exact open")
            if writing:
                require(p == REPORT_PATH and bool(flags & os.O_CREAT) and bool(flags & os.O_EXCL)
                        and not (flags & (os.O_TRUNC | os.O_APPEND | os.O_RDWR)),
                        "only one exclusive output file")
            else:
                require(p in READ_PATHS or p == REPORT_PATH, "read outside three exact originals")
    if event == "os.mkdir":
        require(type(args[0]) is not int and Path(os.fsdecode(args[0])) == OUT,
                "only fresh result directory")
    if event == "os.chmod":
        require(type(args[0]) is int and args[0] in WRITE_FDS and args[1] == 0o600,
                "only owned output descriptor mode")
    if event in ("os.remove", "os.rmdir", "os.rename", "os.link", "os.symlink",
                 "os.truncate", "os.chown", "os.utime"):
        raise PermissionError("independent-data-only rejects mutation " + event)

def info(path):
    st = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1, "single-link canonical regular file")
    return {"bytes": st.st_size, "mode": stat.S_IMODE(st.st_mode),
            "version": ":".join(str(v) for v in
                               (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))}

def descriptor_info(fd):
    st = os.fstat(fd)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "single-link regular descriptor")
    return {"bytes": st.st_size, "mode": stat.S_IMODE(st.st_mode),
            "version": ":".join(str(v) for v in
                               (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))}

def open_original(pin):
    path = SOURCE / pin["name"]
    require(path in READ_PATHS and type(pin["name"]) is str, "fixed input name")
    before = info(path)
    require(all(before[k] == pin[k] for k in ("bytes", "mode", "version")), "fixed input metadata")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require(descriptor_info(fd) == before, "opened original descriptor identity")
        READ_FDS.add(fd)
        stream = os.fdopen(fd, "rb", buffering=1024 * 1024)
        return stream, fd, path, before
    except BaseException:
        READ_FDS.discard(fd)
        os.close(fd)
        raise

def close_original(stream, fd, path, before):
    try:
        require(descriptor_info(fd) == before and info(path) == before,
                "complete original metadata unchanged")
    finally:
        stream.close()
        READ_FDS.discard(fd)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(type(key) is str and key not in result, "duplicate JSON object key")
        result[key] = value
    return result

def reject_noninteger_number(token):
    raise ValueError("floating or nonfinite JSON number is outside the raw-u64 record contract")

def parse_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_int=int, parse_float=reject_noninteger_number,
                      parse_constant=reject_noninteger_number)

def read_original_report(pin):
    stream, fd, path, before = open_original(pin)
    try:
        require(pin["bytes"] <= 65536, "bounded original report")
        raw = stream.read(pin["bytes"] + 1)
        require(len(raw) == pin["bytes"] and stream.read(1) == b"", "complete original report")
        require(hashlib.sha256(raw).hexdigest() == pin["sha256"], "original report whole SHA256")
        report = parse_json(raw)
        require(type(report) is dict, "original report object")
        identity = dict(before, sha256=pin["sha256"],
                        git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest())
        return report, identity
    finally:
        close_original(stream, fd, path, before)

def new_stream_state(pin):
    git = hashlib.sha1()
    git.update(b"blob " + str(pin["bytes"]).encode("ascii") + b"\0")
    return {"pin": pin, "sha": hashlib.sha256(), "git": git, "bytes": 0, "rows": 0}

def read_row(stream, state):
    raw = stream.readline(MAX_LINE_BYTES + 1)
    require(0 < len(raw) <= MAX_LINE_BYTES and raw.endswith(b"\n"), "one bounded complete LF row")
    state["sha"].update(raw)
    state["git"].update(raw)
    state["bytes"] += len(raw)
    state["rows"] += 1
    require(state["bytes"] <= state["pin"]["bytes"], "stream exceeds its pinned byte count")
    row = parse_json(raw)
    require(type(row) is dict, "JSONL row object")
    canonical = (json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
    require(raw == canonical, "exact original producer JSONL serialization")
    return row

def finish_stream(state):
    pin = state["pin"]
    require(state["bytes"] == pin["bytes"] and state["rows"] == pin["rows"],
            "complete stream bytes and LF rows")
    require(state["sha"].hexdigest() == pin["sha256"], "complete original stream SHA256")
    return {"name": pin["name"], "bytes": state["bytes"], "rows": state["rows"],
            "sha256": state["sha"].hexdigest(), "git_blob": state["git"].hexdigest(),
            "mode": pin["mode"], "version": pin["version"],
            "complete_original_body_read": True}

def exact_u64(value, label):
    require(type(value) is int and 0 <= value <= MASK64, label + " exact raw u64")
    return value

def canonical_hex(value, label):
    require(type(value) is str and len(value) % 2 == 0, label + " canonical hex string")
    raw = bytes.fromhex(value)
    require(raw.hex() == value, label + " lowercase hex without whitespace")
    return raw

def guard_bytes(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255
                 for offset in range(length))

def mathematical_result(entry, raw_nbits, initial_destination, captured_source):
    width, operation = PROFILES[entry]
    copy_operation = operation == "copy"
    require((captured_source is not None) == copy_operation,
            "operation-specific readonly source presence")
    if len(initial_destination) > 4096 or (copy_operation and len(captured_source) > 4096):
        return EINVAL, initial_destination, None, "captured-cap"
    count = raw_nbits & ((1 << 32) - 1)
    if count == 0:
        return 0, initial_destination, 0, "zero-count"
    if count > 32768:
        return EINVAL, initial_destination, None, "bounded-count"
    required = ((count + width - 1) // width) * (width // 8)
    if len(initial_destination) < required or (copy_operation and len(captured_source) < required):
        return EINVAL, initial_destination, None, "short-whole-word"
    window_mask = (1 << (required * 8)) - 1
    original = int.from_bytes(initial_destination, "little")
    if operation == "zero":
        prefix_value = 0
    elif operation == "fill":
        prefix_value = window_mask
    else:
        require(copy_operation, "exact bulk operation")
        prefix_value = int.from_bytes(captured_source, "little") & window_mask
    value = (original & ~window_mask) | prefix_value
    require(0 <= value < (1 << (len(initial_destination) * 8)),
            "finite whole-allocation mathematical value")
    final_destination = value.to_bytes(len(initial_destination), "little")
    require(len(final_destination) == len(initial_destination)
            and final_destination[required:] == initial_destination[required:],
            "complete destination length and suffix")
    return 0, final_destination, required, operation + "-complete-word"

def validate_record(row, expected_alignment):
    require(set(row) == {"id", "entry", "alignment", "result", "arguments", "roots"},
            "exact observation keys")
    require(type(row["id"]) is str and type(row["entry"]) is str
            and row["entry"] in PROFILES, "record label and known export")
    require(type(row["alignment"]) is int and row["alignment"] == expected_alignment,
            "record alignment and original outer-loop order")
    copy_operation = PROFILES[row["entry"]][1] == "copy"
    arguments = row["arguments"]
    expected_kinds = ((0, "hex"), (1, "hex"), (2, "word")) if copy_operation else (
        (0, "hex"), (1, "word"))
    require(type(arguments) is list and len(arguments) == len(expected_kinds),
            "exact operation-specific argument containers")
    for index, key in expected_kinds:
        require(type(arguments[index]) is dict and set(arguments[index]) == {key},
                "exact encoded argument kind")
    output_index = 1 if copy_operation else 0
    captured = canonical_hex(arguments[0]["hex"], "complete readonly source argument") if copy_operation else None
    raw_count = exact_u64(arguments[output_index + 1]["word"], "full raw count")
    initial = canonical_hex(arguments[output_index]["hex"], "complete initial mutable output argument")
    result, expected, required, category = mathematical_result(
        row["entry"], raw_count, initial, captured)
    require(exact_u64(row["result"], "native result") == result,
            "native return equals independent mathematical return")
    root_specs = ((0, captured, captured), (1, initial, expected)) if copy_operation else (
        (0, initial, expected),)
    roots = row["roots"]
    require(type(roots) is list and len(roots) == len(root_specs),
            "exact operation-specific complete root containers")
    allocations = []
    compared = 0
    for root, (index, original, final) in zip(roots, root_specs):
        require(type(root) is dict and set(root) ==
                {"index", "allocation_address", "address", "before_hex", "after_hex"},
                "exact complete root keys")
        require(type(root["index"]) is int and root["index"] == index,
                "exact integer readonly/output root index and order")
        prefix = guard_bytes(index, 0, GUARD + expected_alignment)
        suffix = guard_bytes(index, 1, GUARD)
        before = canonical_hex(root["before_hex"], "whole root before")
        after = canonical_hex(root["after_hex"], "whole root after")
        require(before == prefix + original + suffix, "complete original root and both guards")
        require(after == prefix + final + suffix,
                "complete mathematical final root and both guards")
        allocation = exact_u64(root["allocation_address"], "allocation address")
        address = exact_u64(root["address"], "view address")
        require(allocation > 0 and address == allocation + len(prefix),
                "view address is inside the exact allocation")
        require(address % 8 == expected_alignment, "real view address alignment")
        end = allocation + len(before)
        require(end < (1 << 64), "complete allocation end in u64 range")
        allocations.append((allocation, end))
        compared += len(after)
    if copy_operation:
        require(allocations[0][1] <= allocations[1][0]
                or allocations[1][1] <= allocations[0][0],
                "readonly source and mutable output are independent complete allocations")
    else:
        require(len(allocations) == 1, "one complete in-place mutable allocation")
    signature = json.dumps({"id": row["id"], "entry": row["entry"], "arguments": arguments},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return compared, category, required, signature

def validate_journal(row, observation, event):
    require(set(row) == {"id", "entry", "alignment", "event"}, "exact journal event keys")
    require(type(row["id"]) is str and type(row["entry"]) is str
            and type(row["alignment"]) is int and type(row["event"]) is str,
            "exact journal value types")
    require(row == {"id": observation["id"], "entry": observation["entry"],
                    "alignment": observation["alignment"], "event": event},
            "complete paired journal event order and identity")

def validate_host_report(report, expected_streams):
    require(report["schema"] == "heptakernel.linux-time64-native-host.v2"
            and report["status"] == "PASS" and report["component"] == "bitmap_bulk",
            "actual original HOST report")
    for key, expected in (("case_count", CASES), ("completed_calls", CALLS),
                          ("complete_root_and_guard_bytes_compared", EXPECTED_SPAN_BYTES),
                          ("native_library_loads", 1), ("guest_executions", 0)):
        require(type(report[key]) is int and report[key] == expected,
                "exact actual HOST numeric field " + key)
    require(type(report["alignments"]) is list
            and all(type(x) is int for x in report["alignments"])
            and report["alignments"] == list(range(8)), "eight original HOST alignments")
    counts = report["calls_by_export"]
    require(type(counts) is dict and set(counts) == set(PROFILES)
            and all(type(v) is int for v in counts.values())
            and counts == EXPECTED_COUNTS, "actual HOST per-export counts")
    require(report["default_runtime_integrated"] is False and report["syscall_complete"] is False
            and report["full_linux_acceptance"] == "HOLD", "unchanged qualification limits")
    require(report["output"] == str(SOURCE), "original HOST output path")
    build = report["build_report"]
    require(type(build) is dict and set(build) == {"bytes", "mode", "path", "sha256"}
            and type(build["bytes"]) is int and build["bytes"] == 60983
            and type(build["mode"]) is int and build["mode"] == 0o600
            and build["path"] == str(BASE / "build-r1" / "report.json")
            and build["sha256"] == "0ff77373fed1e185ae66b58395298ae949f554f1a0f9dc6298ba2669118dc883",
            "original BUILD identity carried by HOST, no BUILD body reread claimed")
    artifact_files = report["artifact_files"]
    require(type(artifact_files) is dict and set(artifact_files) == set(expected_streams),
            "exact two original HOST artifacts")
    for name, pin in expected_streams.items():
        require(type(artifact_files[name]) is dict and artifact_files[name] ==
                {"bytes": pin["bytes"], "mode": pin["mode"],
                 "path": str(SOURCE / name), "sha256": pin["sha256"]},
                "original HOST artifact identity")
        require(type(artifact_files[name]["bytes"]) is int
                and type(artifact_files[name]["mode"]) is int, "exact artifact metadata integers")
    loaded = report["loaded"]
    require(type(loaded) is dict and set(loaded) ==
            {"function_addresses", "load_base", "sealed_input", "text_address", "text_bytes", "text_sha256"},
            "exact original load record")
    load_base = exact_u64(loaded["load_base"], "original load base")
    require(load_base > 0 and exact_u64(loaded["text_address"], "original text address") == load_base + 4096,
            "original text address matches preserved ELF section offset")
    require(type(loaded["text_bytes"]) is int and loaded["text_bytes"] == 11182
            and loaded["text_sha256"] == EXPECTED_TEXT_SHA256 and loaded["sealed_input"] is True,
            "original text identity and seal")
    addresses = loaded["function_addresses"]
    require(type(addresses) is dict and set(addresses) == set(PROFILES), "six original function addresses")
    for name, offset in EXPECTED_SYMBOL_OFFSETS.items():
        require(exact_u64(addresses[name], "original function address") == load_base + offset,
                "original function address equals preserved ELF symbol offset")
    return {"case_count": CASES, "completed_calls": CALLS, "calls_by_export": dict(counts),
            "alignments": list(report["alignments"]), "native_library_loads": 1,
            "complete_root_and_guard_bytes_compared": EXPECTED_SPAN_BYTES,
            "loaded_identity_checked_against_prior_ELF_values": True,
            "new_ELF_body_read": False}

def write_result(report):
    raw = (json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    fd = os.open(REPORT_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    WRITE_FDS.add(fd)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
    finally:
        WRITE_FDS.discard(fd)
    require(REPORT_PATH.read_bytes() == raw, "whole result write/readback")
    result = info(REPORT_PATH)
    require(result["mode"] == 0o600 and result["bytes"] == len(raw), "owned result identity")
    return dict(result, sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest())

def validate_configuration():
    require(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode,
            "isolated standard-library process with bytecode disabled")
    require(BASE.is_absolute() and BASE.resolve() == BASE and BASE.is_dir()
            and hashlib.sha256(str(BASE).encode("utf-8")).hexdigest() == "12e6b21a5e7aa292284b62c99422f3d605270d9616145b4920d95d456657b828",
            "exact existing private native base")
    require(type(CONFIG) is dict and set(CONFIG) == {"host_report", "streams"},
            "exact private configuration")
    require(type(CONFIG["host_report"]) is dict and CONFIG["host_report"]["name"] == "report.json",
            "one original HOST report")
    require(type(CONFIG["streams"]) is list and len(CONFIG["streams"]) == 2
            and [x["name"] for x in CONFIG["streams"]] == ["journal.jsonl", "observations.jsonl"],
            "two original streams in fixed metadata order")
    for pin in [CONFIG["host_report"]] + CONFIG["streams"]:
        expected_keys = {"name", "bytes", "sha256", "mode", "version"}
        if pin["name"] != "report.json":
            expected_keys.add("rows")
        require(type(pin) is dict and set(pin) == expected_keys, "exact pin fields")
        require(type(pin["bytes"]) is int and pin["bytes"] > 0
                and type(pin["mode"]) is int and pin["mode"] == 0o600,
                "pinned positive bytes and original mode")
        require(type(pin["sha256"]) is str and len(pin["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in pin["sha256"])
                and type(pin["version"]) is str and pin["version"], "whole SHA and exact version")
        if "rows" in pin:
            require(type(pin["rows"]) is int and pin["rows"] ==
                    (CALLS * 2 if pin["name"] == "journal.jsonl" else CALLS),
                    "planned complete event and observation row counts")
    require(not OUT.exists(), "fresh independent verifier output only")
    return {pin["name"]: pin for pin in CONFIG["streams"]}

def main():
    expected_streams = validate_configuration()
    sys.addaudithook(no_execution)
    OUT.mkdir(mode=0o700)
    started_at = time.monotonic()
    counts, categories = Counter(), Counter()
    report = {
        "schema": "heptakernel.bitmap-bulk-host-independent-math.v1",
        "status": "FAIL", "method": "whole-allocation integers; complete rounded-word zero/fill/copy with low32 count; no logical tail mask",
        "new_compilers": 0, "new_decoders": 0, "new_project_imports": 0,
        "new_source_tests": 0, "new_VM_calls": 0, "new_subject_calls": 0,
        "new_library_loads": 0, "new_guest_executions": 0,
        "default_runtime_integrated": False, "syscall_complete": False,
        "full_linux_acceptance": "HOLD", "checked_observations": 0,
        "checked_journal_events": 0, "complete_root_and_guard_bytes_compared": 0,
        "original_process_provenance": "Separate bulk ordinary R2 HOST/SAVED process evidence; this data-only verifier does not reconstruct or assert completeness of any original start response.",
        "input_configuration_sha256": hashlib.sha256(CONFIG_TEXT.encode("utf-8")).hexdigest(),
        "corpus_scope": "All original recorded labels, raw arguments, duplicates and order; no project corpus regenerated.",
        "memory_scope": "One observation and its two journal events; one pass digest; bounded line and input buffers.",
        "original_streams": [],
    }
    error = None
    try:
        host_report, host_identity = read_original_report(CONFIG["host_report"])
        report["original_HOST_report"] = host_identity
        report["original_HOST_fields"] = validate_host_report(host_report, expected_streams)
        observations = open_original(expected_streams["observations.jsonl"])
        try:
            journal = open_original(expected_streams["journal.jsonl"])
            try:
                observation_state = new_stream_state(expected_streams["observations.jsonl"])
                journal_state = new_stream_state(expected_streams["journal.jsonl"])
                pass_digests = []
                pass_counts = []
                current_digest = hashlib.sha256()
                current_counts = Counter()
                for ordinal in range(CALLS):
                    alignment = ordinal // CASES
                    observed = read_row(observations[0], observation_state)
                    first_event = read_row(journal[0], journal_state)
                    second_event = read_row(journal[0], journal_state)
                    validate_journal(first_event, observed, "started")
                    validate_journal(second_event, observed, "returned")
                    compared, category, required, signature = validate_record(observed, alignment)
                    current_digest.update(len(signature).to_bytes(8, "big"))
                    current_digest.update(signature)
                    current_counts[observed["entry"]] += 1
                    counts[observed["entry"]] += 1
                    categories[observed["entry"] + ":" + category] += 1
                    report["checked_observations"] += 1
                    report["checked_journal_events"] += 2
                    report["complete_root_and_guard_bytes_compared"] += compared
                    if (ordinal + 1) % CASES == 0:
                        digest = current_digest.hexdigest()
                        expected_counts = {key: value // 8 for key, value in EXPECTED_COUNTS.items()}
                        require(dict(current_counts) == expected_counts, "whole pass export counts")
                        if pass_digests:
                            require(digest == pass_digests[0],
                                    "complete labels, duplicate rows, raw arguments and order equal across eight passes")
                        pass_digests.append(digest)
                        pass_counts.append(dict(current_counts))
                        current_digest = hashlib.sha256()
                        current_counts = Counter()
                    del observed, first_event, second_event, signature
                require(observations[0].read(1) == b"" and journal[0].read(1) == b"",
                        "both complete original streams end after all expected rows")
                report["original_streams"] = [finish_stream(journal_state), finish_stream(observation_state)]
                require(len(pass_digests) == 8 and len(set(pass_digests)) == 1,
                        "all eight complete campaign passes")
                require(dict(counts) == EXPECTED_COUNTS, "complete per-export observation census")
                require(report["checked_observations"] == CALLS
                        and report["checked_journal_events"] == 2 * CALLS
                        and report["complete_root_and_guard_bytes_compared"] == EXPECTED_SPAN_BYTES,
                        "complete actual record, event and root-span census")
                report["pass_argument_sha256"] = pass_digests
                report["calls_by_export_and_alignment"] = pass_counts
                report["all_recorded_case_passes_equal"] = True
            finally:
                close_original(*journal)
        finally:
            close_original(*observations)
        report["all_original_metadata_unchanged"] = True
        report["complete_before_plus_after_root_bytes_compared"] = 2 * EXPECTED_SPAN_BYTES
        report["status"] = "PASS"
    except BaseException as caught:
        error = caught
        report["error_type"] = type(caught).__name__
        report["error"] = str(caught)
    finally:
        report["calls_by_export"] = dict(counts)
        report["mathematical_categories"] = dict(categories)
        report["elapsed_seconds"] = time.monotonic() - started_at
        result_identity = write_result(report)
    print(json.dumps({"status": report["status"], "checked_observations": report["checked_observations"],
                      "checked_journal_events": report["checked_journal_events"],
                      "report_bytes": result_identity["bytes"], "report_sha256": result_identity["sha256"],
                      "new_subject_calls": 0, "new_library_loads": 0}, sort_keys=True), flush=True)
    if error is not None:
        raise error
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
