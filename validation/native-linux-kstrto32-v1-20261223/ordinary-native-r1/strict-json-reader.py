#!/usr/bin/env python3
"""Strict, streaming readback of fixed original kstrto32 JSON data only."""
import hashlib
import json
import os
import stat
import sys

CONFIG = json.loads("{\"schema\":\"heptakernel.kstrto32-strict-original-json-readback-inputs.v1\",\"output\":\"/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-ordinary-native-desktop-r1/strict-json-readback-r1\",\"source_basis\":\"106bf0239ad18af55ee2d635be4a77fc08ec3881\",\"private_runner_git\":\"4338f4711cdd644ddae0628c386d62eb378af813\",\"source_report_git\":\"b5b8b4d8e3b80e37df5385ad7177c01394631c1e\",\"source_manifest_git\":\"65217dce50cec95c31686bff88abda5e9b4247cb\",\"original_elf_readback_git\":\"04f2517297231384bd7a7b19fec76bec37fc64a2\",\"pins\":{\"source_corpus\":{\"path\":\"/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-v1-source-r2/source-controls-r2/suite/corpus.jsonl\",\"bytes\":65738185,\"sha256\":\"5a443bcf3ac5c289fc6ec2eb6e9922fde1eb3e3b6f5dc6a5f7af3fe8869f24cf\",\"mode\":384,\"version\":\"2050:9989890:65738185:1798080767837751473:1798080767837751473\",\"git_blob\":\"683af0ad2b051e85843be29c29508b3a8e7efa85\"},\"build_report\":{\"path\":\"/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-ordinary-native-desktop-r1/build-r1/report.json\",\"bytes\":54203,\"sha256\":\"91054801893af60db55d4c89e3a7537cb1d5e21ae7e08967e92348caf6bfe082\",\"mode\":384,\"version\":\"2050:10142487:54203:1798085933507934440:1798085933507934440\",\"git_blob\":\"474585d84d4b0ee6f441a820a1c87c545a2c7a26\"},\"host_report\":{\"path\":\"/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-ordinary-native-desktop-r1/host-r1/report.json\",\"bytes\":1875,\"sha256\":\"a2cadcac3c4f4254ae6d1794c297949bf98e77cf72b80e5aef3fb5a8374697e0\",\"mode\":384,\"version\":\"2050:10236320:1875:1798086814382483208:1798086814382483208\",\"git_blob\":\"7f5adf7671619584fe71dce28f004838e4b3bd0f\"},\"saved_report\":{\"path\":\"/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-ordinary-native-desktop-r1/replay-r1/report.json\",\"bytes\":453,\"sha256\":\"e95fbe395f7c1a486332456129f240b4bc2ed9dc8b974b215331a4c33a5c2a78\",\"mode\":384,\"version\":\"2050:10280308:453:1798087214491613525:1798087214491613525\",\"git_blob\":\"e81a6f8d5fb8452578675522702f2d4111e18233\"},\"observations\":{\"path\":\"/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-ordinary-native-desktop-r1/host-r1/observations.jsonl\",\"bytes\":177707520,\"sha256\":\"b01904e472dd4790467810e83d5b18010f734d787a928387c68154f20fd6668d\",\"mode\":384,\"version\":\"2050:10236321:177707520:1798086812965418598:1798086812965418598\",\"git_blob\":null},\"journal\":{\"path\":\"/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-ordinary-native-desktop-r1/host-r1/journal.jsonl\",\"bytes\":29402752,\"sha256\":\"d423cf2a68f51b6b80e8b3356d5c34299d9c80466ebbcd1ff3443f4e8ef9ce5b\",\"mode\":384,\"version\":\"2050:10236322:29402752:1798086812965418598:1798086812965418598\",\"git_blob\":null}},\"expected\":{\"source_rows\":18670,\"host_rows\":149360,\"journal_rows\":298720,\"alignments\":[0,1,2,3,4,5,6,7],\"source_by_export\":{\"native_linux_kstrtouint_v1\":9330,\"native_linux_kstrtoint_v1\":9340},\"host_by_export\":{\"native_linux_kstrtouint_v1\":74640,\"native_linux_kstrtoint_v1\":74720},\"compared_bytes\":26826904,\"text_bytes\":25240,\"text_sha256\":\"98b093518b8b006661eae027707ea15dbcd5b138c76441ab0b81fb3840b888f4\",\"text_address_offset\":4096,\"export_address_offsets\":{\"native_linux_kstrtouint_v1\":29158,\"native_linux_kstrtoint_v1\":29247}}}")

U64 = 1 << 64
READ_SIZE = 1 << 20
MAX_LINE = 1 << 20
PINS = CONFIG["pins"]
EXPECTED = CONFIG["expected"]
OUT = CONFIG["output"]
READ_PATHS = frozenset(pin["path"] for pin in PINS.values())
REPORT_PATH = OUT + "/report.json"
REPORT = {
    "schema": "heptakernel.kstrto32-strict-original-json-readback.v1",
    "status": "FAIL", "phase": "initial", "input_contract": CONFIG,
    "inputs": {}, "counts": {"source_rows": 0, "host_rows": 0, "journal_rows": 0,
                            "compared_bytes": 0, "calls_by_export": {}},
    "audit": {"allowed": [], "refused": []},
    "new_project_imports": 0, "new_interpreter_calls": 0, "new_subject_calls": 0,
    "new_library_loads": 0, "new_compilers": 0, "new_decoders": 0, "new_gates": 0,
    "guest_executions": 0, "default_runtime_integrated": False,
    "full_linux_acceptance": "HOLD",
    "raw_files_rewritten": False,
    "scope": "Read original JSON/JSONL only; source expected values are recorded data.",
}

def need(condition, message):
    if not condition:
        raise ValueError(message)

def exact_int(value, low=0, high=U64):
    need(type(value) is int and low <= value < high, "exact integer range")
    return value

def exact_dict(value, keys):
    need(type(value) is dict and set(value) == set(keys), "exact dictionary keys")
    return value

def exact_list(value, length):
    need(type(value) is list and len(value) == length, "exact list length")
    return value

def text(value):
    need(type(value) is str, "exact string")
    return value

def hex_bytes(value):
    text(value)
    need(len(value) % 2 == 0, "hex length")
    decoded = bytes.fromhex(value)
    need(decoded.hex() == value, "canonical lowercase complete hex")
    return decoded

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(type(key) is str and key not in result, "duplicate JSON key")
        result[key] = value
    return result

def no_constant(value):
    raise ValueError("non-finite JSON constant " + value)

def decode(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=no_constant)

def stat_row(value):
    return {"device": value.st_dev, "inode": value.st_ino, "bytes": value.st_size,
            "mode": stat.S_IMODE(value.st_mode), "link_count": value.st_nlink,
            "mtime_ns": value.st_mtime_ns, "ctime_ns": value.st_ctime_ns,
            "regular": stat.S_ISREG(value.st_mode),
            "version": ":".join(str(x) for x in
                (value.st_dev, value.st_ino, value.st_size,
                 value.st_mtime_ns, value.st_ctime_ns))}

def check_stat(value, pin):
    row = stat_row(value)
    need(row["regular"] is True and row["link_count"] == 1, "regular single-link input")
    for key in ("bytes", "mode", "version"):
        need(row[key] == pin[key], "input stat pin " + key)
    return row

def audit(event, args):
    allowed = REPORT["audit"]["allowed"]
    refused = REPORT["audit"]["refused"]
    if event == "open":
        path, mode, flags = args
        row = {"event": event, "path": path if type(path) is str else repr(path),
               "path_type": type(path).__name__, "mode": mode if type(mode) is str or mode is None else repr(mode),
               "flags": flags if type(flags) is int else repr(flags)}
        if type(path) is not str or type(flags) is not int:
            refused.append(row)
            raise PermissionError("non-path or non-integer open")
        writing = flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        if (not writing and path in READ_PATHS) or (
                path == REPORT_PATH and flags ==
                (os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW)):
            allowed.append(row)
            return
        refused.append(row)
        raise PermissionError("open outside exact original inputs/report")
    if event == "os.mkdir":
        row = {"event": event, "path": args[0], "mode": args[1], "dir_fd": args[2]}
        if (args[0] == OUT and args[1] == 0o700 and
                (args[2] is None or (type(args[2]) is int and args[2] in (-1, -100)))):
            allowed.append(row)
            return
        refused.append(row)
        raise PermissionError("mkdir outside fresh evidence directory")
    if (event == "import" or event.startswith(("subprocess.", "ctypes.", "socket.",
            "os.exec", "os.spawn", "os.posix_spawn")) or event in {
            "os.system", "os.fork", "os.forkpty", "pty.spawn", "os.kill", "os.killpg",
            "os.chdir", "os.remove", "os.rmdir", "os.rename", "os.link", "os.symlink",
            "os.chmod", "os.chown", "os.truncate", "os.utime", "os.setxattr",
            "os.removexattr", "sys.addaudithook"}):
        refused.append({"event": event, "arguments": repr(args)})
        raise PermissionError("forbidden execution/import/mutation event")

class Original:
    def __init__(self, label):
        self.label = label
        self.pin = PINS[label]
        self.path = self.pin["path"]
        self.fd = None
        self.finished = False
        self.seen = 0
        self.lines_seen = 0
        self.maximum_line = 0

    def __enter__(self):
        need(os.path.isabs(self.path) and os.path.realpath(self.path) == self.path,
             "canonical exact input")
        before = check_stat(os.lstat(self.path), self.pin)
        REPORT["inputs"][self.label] = {"expected": self.pin, "before": before,
                                       "complete": False}
        self.fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened = stat_row(os.fstat(self.fd))
            REPORT["inputs"][self.label]["opened"] = opened
            need(opened == before, "input open identity changed")
            self.sha = hashlib.sha256()
            self.git = hashlib.sha1()
            self.git.update(("blob " + str(self.pin["bytes"]) + "\0").encode("ascii"))
        except BaseException:
            os.close(self.fd)
            self.fd = None
            raise
        return self

    def chunks(self):
        while True:
            block = os.read(self.fd, READ_SIZE)
            if not block:
                break
            self.seen += len(block)
            need(self.seen <= self.pin["bytes"], "input grew while reading")
            self.sha.update(block)
            self.git.update(block)
            yield block
        need(self.seen == self.pin["bytes"], "complete input size")
        need(self.sha.hexdigest() == self.pin["sha256"], "complete input SHA256")
        if self.pin["git_blob"] is not None:
            need(self.git.hexdigest() == self.pin["git_blob"], "complete input Git")
        self.finished = True

    def lines(self):
        tail = b""
        for block in self.chunks():
            parts = (tail + block).split(b"\n")
            tail = parts.pop()
            need(len(tail) <= MAX_LINE, "bounded trailing JSONL line")
            for line in parts:
                need(0 < len(line) <= MAX_LINE, "bounded nonempty JSONL line")
                self.lines_seen += 1
                self.maximum_line = max(self.maximum_line, len(line))
                yield decode(line)
        need(tail == b"", "JSONL final newline")

    def json(self):
        need(self.pin["bytes"] <= MAX_LINE, "bounded small report")
        return decode(b"".join(self.chunks()))

    def __exit__(self, error_type, error, traceback):
        try:
            descriptor_after = stat_row(os.fstat(self.fd))
        finally:
            os.close(self.fd)
            self.fd = None
        after = stat_row(os.lstat(self.path))
        row = REPORT["inputs"][self.label]
        row.update(after=after, descriptor_after=descriptor_after, bytes_read=self.seen,
                   sha256=self.sha.hexdigest(), computed_git_blob=self.git.hexdigest(),
                   complete=self.finished, lines=self.lines_seen,
                   maximum_json_line_bytes=self.maximum_line)
        need(os.path.realpath(self.path) == self.path, "input canonical path changed")
        need(row["before"] == descriptor_after == after, "input changed while reading")
        if error_type is None:
            need(self.finished, "original input not completely read")
        return False

def identity_fields(value, pin):
    exact_dict(value, ("path", "bytes", "sha256", "mode"))
    text(value["path"])
    text(value["sha256"])
    exact_int(value["bytes"])
    exact_int(value["mode"], 0, 4096)
    need(value == {key: pin[key] for key in ("path", "bytes", "sha256", "mode")},
         "original report identity")

def source_cases():
    result, names, counts = [], set(), {}
    keys = ("case", "entry", "raw_base", "source_offset", "captured", "output_before",
            "return_u64", "expected_return_u64", "input_root_before", "input_root_after",
            "output_root_before", "output_root_after", "expected_output_root_after",
            "actual_interpreter")
    with Original("source_corpus") as original:
        for row in original.lines():
            exact_dict(row, keys)
            name, entry = text(row["case"]), text(row["entry"])
            need(name and name not in names and entry in EXPECTED["source_by_export"],
                 "unique original source case/export")
            need(exact_int(row["source_offset"], 0, 8) == 0, "original corpus offset zero")
            raw_base = exact_int(row["raw_base"])
            captured, before = hex_bytes(row["captured"]), hex_bytes(row["output_before"])
            status = exact_int(row["expected_return_u64"])
            need(status in (0, U64 - 22, U64 - 34), "original status domain")
            need(exact_int(row["return_u64"]) == status, "recorded source return")
            input_root = b"\xa3" * 32 + captured + b"\x7d" * 32
            before_root = b"\xc7" * 32 + before + b"\x59" * 32
            need(hex_bytes(row["input_root_before"]) == input_root and
                 hex_bytes(row["input_root_after"]) == input_root, "complete source input root")
            need(hex_bytes(row["output_root_before"]) == before_root,
                 "complete source output before")
            expected_root = hex_bytes(row["expected_output_root_after"])
            need(len(expected_root) == len(before_root) and
                 expected_root[:32] == b"\xc7" * 32 and
                 expected_root[-32:] == b"\x59" * 32, "complete source output guards")
            expected = expected_root[32:-32]
            need(hex_bytes(row["output_root_after"]) == expected_root, "recorded source output")
            need((status == 0 and len(before) == 4) or
                 (status != 0 and expected == before), "source success/refusal output shape")
            interpreter = row["actual_interpreter"]
            need(type(interpreter) is dict, "source interpreter record dictionary")
            need(exact_int(interpreter["return"]) == status, "source interpreter raw return")
            exact_list(interpreter["stores"], 4 if status == 0 else 0)
            names.add(name)
            counts[entry] = counts.get(entry, 0) + 1
            result.append((name, entry, raw_base, captured, before, status, expected))
            REPORT["counts"]["source_rows"] += 1
            need(len(result) <= EXPECTED["source_rows"], "source corpus row bound")
    need(len(result) == EXPECTED["source_rows"] and counts == EXPECTED["source_by_export"],
         "complete original source case order/count")
    REPORT["source_calls_by_export"] = counts
    return result

def guard(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255
                 for offset in range(length))

def journal_row(value, case, alignment, event):
    exact_dict(value, ("id", "entry", "alignment", "event"))
    need(text(value["id"]) == case[0] and text(value["entry"]) == case[1],
         "journal exact case/export order")
    need(exact_int(value["alignment"], 0, 8) == alignment, "journal exact alignment")
    need(text(value["event"]) == event, "journal exact started/returned order")

def observation(value, case, alignment):
    exact_dict(value, ("id", "entry", "alignment", "result", "arguments", "roots"))
    name, entry, raw_base, captured, before, status, expected = case
    need(text(value["id"]) == name and text(value["entry"]) == entry,
         "observation exact case/export order")
    need(exact_int(value["alignment"], 0, 8) == alignment, "observation exact alignment")
    need(exact_int(value["result"]) == status, "observation exact raw return")
    args = exact_list(value["arguments"], 3)
    exact_dict(args[0], ("hex",))
    exact_dict(args[1], ("word",))
    exact_dict(args[2], ("hex",))
    need(hex_bytes(args[0]["hex"]) == captured and
         exact_int(args[1]["word"]) == raw_base and
         hex_bytes(args[2]["hex"]) == before, "complete original encoded arguments")
    roots = exact_list(value["roots"], 2)
    spans, compared = [], 0
    for row, index, initial, final in zip(roots, (0, 2), (captured, before), (captured, expected)):
        exact_dict(row, ("index", "allocation_address", "address", "before_hex", "after_hex"))
        need(exact_int(row["index"], 0, 3) == index, "strict original physical root index")
        allocation = exact_int(row["allocation_address"], 1)
        address = exact_int(row["address"], 1)
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        need(address == allocation + len(prefix) and address % 8 == alignment,
             "original view address/alignment")
        need(hex_bytes(row["before_hex"]) == prefix + initial + suffix and
             hex_bytes(row["after_hex"]) == prefix + final + suffix,
             "complete original physical roots and guards")
        end = allocation + len(prefix) + len(initial) + len(suffix)
        need(end < U64, "complete allocation range")
        spans.append((allocation, end))
        compared += len(prefix) + len(final) + len(suffix)
    spans.sort()
    need(spans[0][1] <= spans[1][0], "two disjoint complete allocations")
    return compared

def reports():
    with Original("build_report") as original:
        build = original.json()
    need(type(build) is dict and build["component"] == "kstrto32" and
         build["status"] == "COMPILED", "original compiled report")
    with Original("host_report") as original:
        host = original.json()
    exact_dict(host, ("alignments", "artifact_files", "build_report", "calls_by_export",
        "case_count", "complete_root_and_guard_bytes_compared", "completed_calls", "component",
        "default_runtime_integrated", "full_linux_acceptance", "guest_executions", "loaded",
        "native_library_loads", "output", "schema", "status", "syscall_complete"))
    need(host["schema"] == "heptakernel.linux-time64-native-host.v2" and
         host["component"] == "kstrto32" and host["status"] == "PASS", "original HOST schema")
    need(host["output"] == os.path.dirname(PINS["host_report"]["path"]), "original HOST directory")
    identity_fields(host["build_report"], PINS["build_report"])
    for key, expected in (("case_count", EXPECTED["source_rows"]),
            ("completed_calls", EXPECTED["host_rows"]),
            ("complete_root_and_guard_bytes_compared", EXPECTED["compared_bytes"]),
            ("native_library_loads", 1), ("guest_executions", 0)):
        need(exact_int(host[key]) == expected, "original HOST exact census " + key)
    alignments = exact_list(host["alignments"], 8)
    need([exact_int(x, 0, 8) for x in alignments] == EXPECTED["alignments"],
         "HOST exact eight offsets")
    exact_dict(host["calls_by_export"], EXPECTED["host_by_export"])
    for entry, expected in EXPECTED["host_by_export"].items():
        need(exact_int(host["calls_by_export"][entry]) == expected, "HOST exact export counts")
    need(host["syscall_complete"] is False and host["default_runtime_integrated"] is False and
         host["full_linux_acceptance"] == "HOLD", "ordinary HOST scope")
    exact_dict(host["artifact_files"], ("observations.jsonl", "journal.jsonl"))
    identity_fields(host["artifact_files"]["observations.jsonl"], PINS["observations"])
    identity_fields(host["artifact_files"]["journal.jsonl"], PINS["journal"])
    loaded = exact_dict(host["loaded"], ("function_addresses", "load_base", "sealed_input",
                                        "text_address", "text_bytes", "text_sha256"))
    base = exact_int(loaded["load_base"], 1)
    need(exact_int(loaded["text_address"], 1) == base + EXPECTED["text_address_offset"] and
         exact_int(loaded["text_bytes"]) == EXPECTED["text_bytes"] and
         text(loaded["text_sha256"]) == EXPECTED["text_sha256"] and
         loaded["sealed_input"] is True, "exact original sealed text")
    exact_dict(loaded["function_addresses"], EXPECTED["export_address_offsets"])
    for entry, offset in EXPECTED["export_address_offsets"].items():
        need(exact_int(loaded["function_addresses"][entry], 1) == base + offset,
             "original ELF-bound export address")
    with Original("saved_report") as original:
        saved = original.json()
    exact_dict(saved, ("full_linux_acceptance", "new_compilers", "new_decoders",
        "new_library_loads", "new_subject_calls", "original_report", "rechecked_calls", "status"))
    need(saved["status"] == "SAVED_READBACK" and saved["full_linux_acceptance"] == "HOLD",
         "original SAVED status")
    identity_fields(saved["original_report"], PINS["host_report"])
    need(exact_int(saved["rechecked_calls"]) == EXPECTED["host_rows"], "original SAVED count")
    for key in ("new_compilers", "new_decoders", "new_library_loads", "new_subject_calls"):
        need(exact_int(saved[key]) == 0, "original SAVED zero " + key)
    REPORT["original_loaded"] = loaded

def campaign(cases):
    missing = object()
    counts = REPORT["counts"]
    with Original("observations") as original, Original("journal") as journal:
        events = journal.lines()
        for index, row in enumerate(original.lines()):
            need(index < EXPECTED["host_rows"], "HOST row bound")
            alignment, case = index // len(cases), cases[index % len(cases)]
            need(alignment < 8, "campaign alignment bound")
            first, second = next(events, missing), next(events, missing)
            need(first is not missing and second is not missing, "complete two journal events")
            journal_row(first, case, alignment, "started")
            journal_row(second, case, alignment, "returned")
            counts["journal_rows"] += 2
            counts["compared_bytes"] += observation(row, case, alignment)
            counts["host_rows"] += 1
            entry = case[1]
            counts["calls_by_export"][entry] = counts["calls_by_export"].get(entry, 0) + 1
        need(next(events, missing) is missing, "no extra journal rows")
    need(counts["host_rows"] == EXPECTED["host_rows"] and
         counts["journal_rows"] == EXPECTED["journal_rows"] and
         counts["compared_bytes"] == EXPECTED["compared_bytes"] and
         counts["calls_by_export"] == EXPECTED["host_by_export"], "complete strict campaign census")

def save_report():
    fd = os.open(REPORT_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        data = (json.dumps(REPORT, sort_keys=True, indent=2) + "\n").encode("utf-8")
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            need(written > 0, "complete report write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)

def main():
    created = False
    hashlib.sha256()
    hashlib.sha1()
    REPORT["stdlib_import_phase"] = "Completed before audit; no project modules imported."
    REPORT["python_version"] = sys.version
    sys.addaudithook(audit)
    try:
        need(os.path.isabs(OUT) and os.path.realpath(os.path.dirname(OUT)) ==
             os.path.dirname(OUT) and not os.path.lexists(OUT), "fresh canonical evidence output")
        need(all(path != OUT and not path.startswith(OUT + "/") for path in READ_PATHS),
             "evidence output separate from originals")
        os.mkdir(OUT, 0o700)
        created = True
        REPORT["phase"] = "reports"
        reports()
        REPORT["phase"] = "original_source_corpus"
        cases = source_cases()
        REPORT["phase"] = "original_host_and_journal"
        campaign(cases)
        need(set(REPORT["inputs"]) == set(PINS) and
             all(row["complete"] is True for row in REPORT["inputs"].values()),
             "all six complete original inputs")
        need(not REPORT["audit"]["refused"], "no refused events")
        REPORT.update(status="PASS", phase="complete")
    except BaseException as error:
        REPORT["error_type"] = type(error).__name__
        REPORT["error"] = str(error)
    finally:
        if created:
            save_report()
    print(json.dumps({"status": REPORT["status"], "host_rows": REPORT["counts"]["host_rows"],
                      "journal_rows": REPORT["counts"]["journal_rows"],
                      "new_subject_calls": 0, "report": REPORT_PATH}, sort_keys=True))
    return 0 if REPORT["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
