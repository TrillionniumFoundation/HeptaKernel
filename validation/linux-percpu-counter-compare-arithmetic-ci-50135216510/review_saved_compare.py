#!/usr/bin/env python3
"""Read one saved COMPARE artifact; never execute any archived subject."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import stat
import sys
import tarfile
import zipfile

resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
resource.setrlimit(resource.RLIMIT_FSIZE, (134217728, 134217728))
resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
os.umask(0o077)
ROOT = Path(__file__).resolve().parent
PREFIX = "__w/_temp/heptakernel-percpu-counter-compare-arithmetic/"
RUN = "/__w/_temp/heptakernel-percpu-counter-compare-arithmetic/run/"
OUTPUT = ROOT / sys.argv[1]
assert re.fullmatch(r"data-validation-[0-9]+", OUTPUT.name)
OUTPUT.mkdir(mode=0o700)
phase = "original_ZIP"

def need(value, message):
    if not value:
        raise ValueError(message)

def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def pure_id(value):
    return {key: value[key] for key in ("bytes", "sha256", "git_blob")}

def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def safe(name):
    value = PurePosixPath(name)
    need(bool(name) and name != "." and value.as_posix() == name and
         not value.is_absolute() and ".." not in value.parts and
         "\\" not in name and "\0" not in name, "unsafe archive path")
    return value

def save(name, raw):
    path = OUTPUT / safe(name)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("xb") as out:
        out.write(raw)
    path.chmod(0o600)
    need(path.read_bytes() == raw, "complete inert saved-data readback")
    return ident(raw)

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def main():
    global phase
    zip_raw = (ROOT / "original-artifact.zip").read_bytes()
    zip_id = ident(zip_raw)
    need(zip_id["bytes"] == 5463048 and
         zip_id["sha256"] == "4d614cd756726634a8868ba73c4c4ac1a35e292167910dceeea8c918be5737c9",
         "exact official original ZIP")
    raw_zip, zip_modes, zip_crc = {}, {}, {}
    with zipfile.ZipFile(io.BytesIO(zip_raw)) as archive:
        infos = archive.infolist()
        need(len(infos) <= 256, "bounded ZIP entry count")
        for item in infos:
            safe(item.filename)
            need(item.filename not in raw_zip and not item.is_dir(), "unique regular original ZIP")
            mode = item.external_attr >> 16
            need(not item.flag_bits & 1 and not stat.S_ISLNK(mode) and
                 stat.S_IFMT(mode) in (0, stat.S_IFREG), "ordinary unencrypted ZIP file")
            need(item.file_size <= 67108864, "per-member cap")
            raw = archive.read(item)
            need(len(raw) == item.file_size, "whole ZIP CRC checked")
            raw_zip[item.filename] = raw
            zip_modes[item.filename] = stat.S_IMODE(mode)
            zip_crc[item.filename] = format(item.CRC, "08x")
    need(len(raw_zip) == 96 and sum(map(len, raw_zip.values())) == 18113173,
         "all96 original ZIP members and exact payload")
    manifest_raw = raw_zip[PREFIX + "archive-manifest.json"]
    packed = raw_zip[PREFIX + "evidence.tar.gz"]
    need(ident(manifest_raw)["git_blob"] == "c37af0590e7db4891948d6d93c9de313e6151634" and
         ident(packed)["git_blob"] == "73ed1f52e32d63c05f8cff7c69d91a054551d2d0",
         "exact originally exported manifest and gzip")
    manifest = parse(manifest_raw)
    need(manifest["schema"] == "heptakernel.linux-percpu-counter-compare-arithmetic-ci-archive.v1"
         and manifest["archive"] == ident(packed) and
         manifest["all_regular_members_whole_byte_readback"] is True,
         "original archive manifest schema and complete gzip identity")
    phase = "full_original_gzip_and94_members"
    with gzip.GzipFile(fileobj=io.BytesIO(packed), mode="rb") as source:
        plain = source.read(134217729)
        need(len(plain) <= 134217728 and source.read(1) == b"", "bounded complete gzip CRC/ISIZE")
    expected = manifest["members"]
    need(len(expected) == 94, "exact original94 members")
    members, measured, last_end = {}, {}, 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as archive:
        for item in archive:
            safe(item.name)
            need(item.isreg() and not item.issym() and not item.islnk() and
                 not item.pax_headers and item.name in expected and item.name not in members,
                 "exact original regular USTAR")
            need(plain[item.offset + 257:item.offset + 263] == b"ustar\0", "USTAR header")
            need(item.size <= 67108864 and item.mode == expected[item.name]["mode"], "original mode/size")
            with archive.extractfile(item) as source:
                raw = source.read(67108865)
                need(len(raw) == item.size and source.read(1) == b"", "complete original TAR payload")
            need(ident(raw) == pure_id(expected[item.name]), "whole original member identity")
            zipped = PREFIX + "run/" + item.name
            need(raw_zip[zipped] == raw, "whole raw ZIP copy equals TAR member")
            need(zip_modes[zipped] == item.mode, "original ZIP/TAR mode equality")
            members[item.name] = raw
            measured[item.name] = {**ident(raw), "mode": item.mode}
            last_end = max(last_end, item.offset_data + ((item.size + 511) // 512) * 512)
    need(measured == expected and len(plain) % 512 == 0 and
         len(plain) - last_end >= 1024 and not any(plain[last_end:]), "complete USTAR trailer")
    need(set(raw_zip) == {PREFIX + "archive-manifest.json", PREFIX + "evidence.tar.gz"} |
         {PREFIX + "run/" + name for name in members}, "no missing or extra original ZIP member")
    need(sum(map(len, members.values())) == 15347442, "complete original94 payload")
    phase = "original_sources_and_method"
    report = parse(members["report.json"])
    need(report["schema"] == "heptakernel.linux-percpu-counter-compare-arithmetic-ci.v1" and
         report["status"] == "MEASURED_ARITHMETIC_RESULTS_PREPARED" and
         report["source_commit"] == "deec955cf9e8569224224fd3d11a86230815827f" and
         report["CI_run_id"] == "50135216510" and report["source_count"] == 27, "original result context")
    catalog_raw = (ROOT / "reviewed_source_catalog.json").read_bytes()
    need(ident(catalog_raw)["git_blob"] == "3d8c4c43bdd57d0957f58164669a9034ea1bcfeb", "reviewed source catalog")
    catalog = parse(catalog_raw)
    source_rows = catalog["runtime_inputs"]
    if isinstance(source_rows, dict):
        source_rows = [{"path": name, **value} for name, value in source_rows.items()]
    need(len(source_rows) == 27, "reviewed27 source closure")
    source_ids = {}
    for row in source_rows:
        name = row["path"]
        actual = ident(members["inputs/" + name])
        need(actual == pure_id(row) and actual == report["source_inputs"][name],
             "fixed complete source bytes: " + name)
        source_ids[name] = actual
    need(len(source_ids) == len(report["source_inputs"]) == 27 and
         sum(value["bytes"] for value in source_ids.values()) == 583109,
         "exact all27 source identities and bytes")
    own = members["inputs/tools/check_linux_percpu_counter_compare_arithmetic_ci.py"]
    need(own == (ROOT / "reviewed_collector.py.txt").read_bytes() and
         ident(own)["git_blob"] == "972ee9cf6c163c4b28e425ace916c38d12373b94", "exact reviewed runner")
    contract = parse((ROOT / "reviewed_contract.json").read_bytes())
    need(report["method_contract"] == ident((ROOT / "reviewed_contract.json").read_bytes()),
         "same reviewed method")
    phase = "all18_original_command_receipts_and_streams"
    ledger = [parse(line) for line in members["invocations.jsonl"].splitlines()]
    labels = ["z3-version", "cvc5-version", "gcc-version", "clang-version", "gcc-target", "clang-target",
              "z3-equivalence", "z3-negative-controls", "cvc5-equivalence", "cvc5-negative-controls",
              "gcc-O0-compile", "gcc-O0-probe", "gcc-O2-compile", "gcc-O2-probe",
              "clang-O0-compile", "clang-O0-probe", "clang-O2-compile", "clang-O2-probe"]
    need(len(ledger) == 36 and len(report["invocations"]) == 18, "18 start/result pairs")
    records = {}
    for index, label in enumerate(labels):
        start, result = ledger[2 * index:2 * index + 2]
        need(start["event"] == "start" and result["event"] == "result", "record pair order")
        command = {key: value for key, value in start.items()
                   if key not in ("event", "process_start_not_yet_observed")}
        original_result = {key: value for key, value in result.items() if key != "event"}
        need(command == result["command"] and original_result == report["invocations"][index],
             "original ledger and report commands/results equal")
        need(command["ordinal"] == index and command["label"] == label and
             result["spawn_attempts"] == result["process_starts"] == 1 and
             result["exit_code"] == 0 and result["cleanup_errors"] == [], "one actual successful process")
        need(0 <= result["elapsed_seconds"] <= command["timeout_seconds"] and
             command["effective_timeout_seconds"] <= command["timeout_seconds"],
             "unchanged command deadlines")
        for stream in ("stdout", "stderr"):
            need(result[stream] == ident(members["streams/" + label + "." + stream]), "exact whole stream")
        records[label] = original_result
    need(report["invocation_ledger"] == ident(members["invocations.jsonl"]) and
         report["invocation_ledger_rows"] == 36, "original complete invocation ledger")
    phase = "two_solver_protocols"
    suites = [
        ("equivalence", "validation/linux-percpu-counter-compare-arithmetic-8180/queries/equivalence.smt2", "unsat", 13),
        ("negative-controls", "validation/linux-percpu-counter-compare-arithmetic-8180/queries/negative-controls.smt2", "sat", 4)]
    solver_checks = {}
    for suffix, source_name, answer, count in suites:
        smt = members["inputs/" + source_name]
        names = [parse(value) for value in re.findall(rb'^\(echo ("[^"\n]+")\)$', smt, re.M)]
        need(len(names) == count and len(set(names)) == count, "exact original query name sequence")
        for implementation in ("z3", "cvc5"):
            label = implementation + "-" + suffix
            raw, err = members["streams/" + label + ".stdout"], members["streams/" + label + ".stderr"]
            lines = raw.decode("ascii").splitlines()
            need(not err and len(lines) == 2 * count, "strict complete solver streams")
            for offset, name in enumerate(names):
                echo = parse(lines[2 * offset]) if lines[2 * offset].startswith('"') else lines[2 * offset]
                need(echo == name and lines[2 * offset + 1] == answer, "strict named solver answer")
            record = records[label]
            prefix = ["/usr/bin/z3", "-smt2"] if implementation == "z3" else [
                "/usr/bin/cvc5", "--lang=smt2", "--incremental", "--no-print-success"]
            need(record["command"]["argv"] == prefix + [RUN + "inputs/" + source_name] and
                 record["command"]["timeout_seconds"] == 120 and
                 record["command"]["address_space_bytes"] == 1073741824, "exact solver method")
            saved = report["solver_result"]["observations"][label]
            need(saved["source"] == ident(smt) and saved["stdout"] == ident(raw) and
                 saved["stderr"] == ident(err) and saved["command"] == record["command"] and
                 saved["answers"] == [{"id": name, "answer": answer} for name in names],
                 "solver original report matches observed protocol")
            solver_checks[label] = {"answers": saved["answers"], "stdout": ident(raw),
                                    "stderr": ident(err), "elapsed_seconds": record["elapsed_seconds"]}
    phase = "four_C_variants_independent_integer_fields"
    mask = (1 << 64) - 1
    sign = 1 << 63
    cases = [
        ("zero", (0, 0, 0, 0, 0)),
        ("MIN-minus-zero", (sign, 0, 0, 0, sign)),
        ("MIN-minus-MAX-wrap", (sign, sign - 1, 0, 1, sign)),
        ("MAX-minus-MIN-wrap", (sign - 1, sign, 0, 1, sign - 1)),
        ("MAX-minus-negative-one-is-MIN", (sign - 1, mask, 0, 1, sign - 1)),
        ("MIN-minus-one-is-MAX", (sign, 1, 0, 1, sign)),
        ("threshold-equal", (5, 0, 5, 1, 7)),
        ("threshold-above", (6, 0, 5, 1, 6)),
        ("threshold-below", (4, 0, 5, 1, 4)),
        ("negative-batch-u32-product", (1 << 32, 0, 0xffffffff, 2, 1 << 32)),
        ("product-wraps-to-zero", (1, 0, 0x80000000, 2, 1)),
        ("maximum-u32-product-equality", (0xffffffff, 0, 0xffffffff, 1, 0xffffffff)),
        ("unsigned-CPU-bit31", (0x80000000, 0, 1, 0x80000000, 0x80000000)),
        ("high32-ignored", (6, 0, 0xaaaa000000000005, 0x5555000000000001, 6)),
        ("negative-fast", (mask - 5, 0, 5, 1, mask - 5)),
        ("equal-negative-needs-raw-precise", (mask - 4, mask - 4, 0, 0, mask - 6)),
        ("precise-must-not-positive-clamp", (0, 0, 1, 1, mask)),
        ("precise-equal", (100, 100, 1, 1, 100))]
    def signed(bits):
        return int.from_bytes(bits.to_bytes(8, "little"), "little", signed=True)
    def compare(left, right):
        return (left > right) - (left < right)
    expected_cases = []
    for name, (count, rhs, batch, cpus, precise) in cases:
        difference = (signed(count) - signed(rhs)) & mask
        magnitude = abs(signed(difference)) & mask
        threshold = ((batch & 0xffffffff) * (cpus & 0xffffffff)) & 0xffffffff
        fast = signed(magnitude) > threshold
        rough = 1 if signed(count) > signed(rhs) else -1
        fields = (difference, magnitude, threshold, 0 if fast else 1,
                  (rough & mask) if fast else 0, compare(signed(count), signed(rhs)) & mask,
                  (rough if fast else compare(signed(precise), signed(rhs))) & mask)
        expected_cases.append((name, [format(value, "016x") for value in fields]))
    fixture = "validation/linux-percpu-counter-compare-arithmetic-8180/fixtures/compare-wrap-conformance.c"
    need(ident(members["inputs/" + fixture])["git_blob"] == "03273a9e3634a69425f58034524c7fcdf6b0de21",
         "unchanged original C fixture")
    finite = {}
    for compiler in ("gcc", "clang"):
        for opt in ("O0", "O2"):
            variant = compiler + "-" + opt
            raw = members["streams/" + variant + "-probe.stdout"]
            lines = raw.splitlines()
            need(len(lines) == 19 and members["streams/" + variant + "-probe.stderr"] == b"",
                 "complete18 finite rows and summary")
            for line, (name, expected_hex) in zip(lines[:-1], expected_cases):
                value = parse(line)
                need(set(value) == {"case", "c", "unsigned_HIA_expression", "equal"} and
                     value["case"] == name and value["equal"] is True and
                     value["c"] == value["unsigned_HIA_expression"] == expected_hex,
                     "all seven original finite fields equal independent integer arithmetic")
            expected_summary = {"status": "FINITE_COMPILER_CONFORMANCE_ONLY", "diagnostic_cases": 18,
                                "failures": 0, "HIA_entries": 0, "live_authority": False}
            need(parse(lines[-1]) == expected_summary, "exact original finite summary")
            executable = "/usr/bin/x86_64-linux-gnu-gcc-14" if compiler == "gcc" else "/usr/bin/clang-19"
            argv = [executable] + (["--no-default-config"] if compiler == "clang" else [])
            argv += ["-std=gnu11", "-m64", "-" + opt, "-fno-sanitize=all"]
            argv += ["-fno-trapv"] if compiler == "gcc" else []
            argv += ["-fno-strict-overflow", "-fwrapv", "-save-temps=obj", "-v",
                     RUN + "inputs/" + fixture, "-o", RUN + "products/" + variant + "/compare-wrap-conformance"]
            need(records[variant + "-compile"]["command"]["argv"] == argv and
                 records[variant + "-compile"]["command"]["timeout_seconds"] == 120,
                 "exact compiler-specific corrected argv")
            need(records[variant + "-probe"]["command"]["argv"] == [argv[-1]] and
                 records[variant + "-probe"]["command"]["timeout_seconds"] == 10, "exact finite probe")
            saved = report["finite_C_result"]["observations"][variant]
            need(saved["compile_command"] == records[variant + "-compile"]["command"] and
                 saved["probe_command"] == records[variant + "-probe"]["command"] and
                 saved["probe_stdout"] == ident(raw), "actual finite report/command/stream match")
            for name, product in saved["products"].items():
                need(product == measured["products/" + variant + "/" + name], "all original compiler products")
            need(set(saved["products"]) == {"compare-wrap-conformance", "compare-wrap-conformance.i",
                 "compare-wrap-conformance.s", "compare-wrap-conformance.o"} |
                 ({"compare-wrap-conformance.bc"} if compiler == "clang" else set()),
                 "exact GCC/Clang complete intermediate set")
            finite[variant] = {"cases": 18, "fields_per_case_per_expression": 7,
                               "stdout": ident(raw), "products": saved["products"], "summary": expected_summary}
    phase = "complete_environment_and_scope"
    before, after = members["environment/before.json"], members["environment/after.json"]
    need(before == after and report["whole_environment_before"] == report["whole_environment_after"] ==
         ident(before) and report["all_before_after_environment_bytes_equal"] is True,
         "all before/after original environment bytes equal")
    need(report["measured_toolchain"] == ident(members["environment/measured-toolchain.json"]),
         "complete original measured toolchain record")
    for key in ("HIA_compiler_processes", "HIA_native_entry_calls", "HIA_parser_entries",
                "HIA_source_model_entries", "kernel_provider_guest_or_active_boot_calls"):
        need(report[key] == 0, "original declared arithmetic-only scope")
    need(report["dynamic_loader_selection_proven"] is False and
         report["live_CPU_capture_lock_atomicity_or_caller_authority"] is False and
         report["finite_C_result"]["universal_compiler_correctness_proven"] is False,
         "qualification boundaries remain explicit")
    original_payload = sum(map(len, raw_zip.values()))
    additional_setup = report["pre_report_payload_budget"]["additional_external_setup_bytes"]
    need(additional_setup == sum(len(raw) for name, raw in members.items() if name.startswith("setup/")) and
         original_payload + additional_setup <= 134217728, "unchanged full physical original budget")
    phase = "save_inert_originals_and_review"
    for name, raw in raw_zip.items():
        save("original/" + name[len(PREFIX):], raw)
    observations = {
        "schema": "heptakernel.COMPARE50135216510-independent-saved-data-observation.v1",
        "status": "SAVED_DATA_QUALIFICATION_PASS", "original_run_id": 50135216510,
        "original_artifact_id": 17155891139, "original_ZIP": zip_id,
        "original_gzip": ident(packed), "expanded_tar": ident(plain),
        "complete_ZIP_regular_files": 96, "complete_original_archive_members": 94,
        "all96_ZIP_CRCs_checked": True, "full_gzip_CRC_ISIZE_checked": True,
        "complete_USTAR_trailer_checked": True, "all94_raw_ZIP_copies_equal_tar_bytes_and_modes": True,
        "original_parent_report": ident(members["report.json"]), "source_inputs": source_ids,
        "original_manifest": ident(manifest_raw), "original_invocation_ledger": ident(members["invocations.jsonl"]),
        "actual_original_direct_processes": 18, "original_start_result_pairs": 18,
        "all_original_exit_codes": 0, "all_original_process_starts_once": True,
        "actual_solver_results": solver_checks, "actual_finite_C_results": finite,
        "complete_before_after_environment": ident(before), "complete_environment_bytes_equal": True,
        "original_measured_toolchain": report["measured_toolchain"],
        "original_physical_payload_bytes": original_payload, "original_external_setup_bytes": additional_setup,
        "original_global_charged_bytes": original_payload + additional_setup,
        "all_original_members": measured, "original_ZIP_member_crc32": zip_crc,
        "local_reader_source": ident(Path(__file__).read_bytes()),
        "new_subject_processes": {"solver": 0, "compiler": 0, "C_probe": 0, "HIA": 0, "kernel": 0},
        "official_CI_status": "TO_BE_BOUND_TO_SEPARATE_OFFICIAL_API_EVIDENCE",
        "full_domain_claim": "conditional fixed bitvector arithmetic",
        "native_compiler_claim": "four variants, eighteen finite diagnostics each",
        "HIA_native_or_live_kernel_qualification": False,
        "original_parent_status_and_FALSE_fields_preserved": True}
    ident_out = save("data-observation.json", json_bytes(observations))
    need((ROOT / "original-artifact.zip").read_bytes() == zip_raw, "original ZIP unchanged after read")
    print(json.dumps({"status": observations["status"], "output": str(OUTPUT),
                      "report": ident_out, "ZIP_files": 96, "tar_files": 94,
                      "solver_UNSAT": 26, "solver_negative_SAT": 8, "finite_C_rows": 72,
                      "new_subject_processes": 0}, sort_keys=True))

try:
    main()
except Exception as error:
    failure = {"schema": "heptakernel.COMPARE50135216510-independent-data-read-failure.v1",
               "status": "FAILED", "phase": phase, "error_type": type(error).__name__,
               "message": str(error), "new_subject_processes": 0}
    save("failure.json", json_bytes(failure))
    print(json.dumps(failure, sort_keys=True))
    raise

