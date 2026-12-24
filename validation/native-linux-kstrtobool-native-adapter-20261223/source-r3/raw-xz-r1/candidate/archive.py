import lzma
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-kstrtobool-native-adapter-source-r3")
OUT = BASE / "raw-xz-archive-r1"
PINS = [
    {
        "name": "observations.jsonl",
        "list": "OBSERVATIONS",
        "rows": 528416,
        "bytes": 476885432,
        "sha256": "ee6a1e2fc7794de304704ea47b97e254bd4a68e6e7ad0447eea2320a0bd640f5",
        "git_blob": "5fa0ed8bef621b1dbd5886480bfed7432e05d3f3",
        "mode": 420,
        "version": "2050:10666840:476885432:1798092686364338572:1798092686365338538"
    },
    {
        "name": "golden_observations.jsonl",
        "list": "GOLDEN_OBSERVATIONS",
        "rows": 440,
        "bytes": 391600,
        "sha256": "d55c7af346af0889d0609c6247dce220d71d4821cc543be35e481e15bbc3f1ec",
        "git_blob": "25276c3d9be0e6c933081d42e79d53b6f7bc718f",
        "mode": 420,
        "version": "2050:10666876:391600:1798092689574229834:1798092689575229800"
    },
    {
        "name": "refusal_observations.jsonl",
        "list": "REFUSAL_OBSERVATIONS",
        "rows": 32,
        "bytes": 63455,
        "sha256": "6db432d9ace307a6e4601dc0c83828f22882c2693aa2a7467f92a49115cd8839",
        "git_blob": "fb5ee493d905dc79833751d52681a64b5969a2b6",
        "mode": 420,
        "version": "2050:10666877:63455:1798092689610228615:1798092689611369030"
    },
    {
        "name": "private_json_observations.jsonl",
        "list": "PRIVATE_JSON_OBSERVATIONS",
        "rows": 1603,
        "bytes": 3200222,
        "sha256": "130ae3174d5232d8b100c55103b5c8e948e8fc42bd1f10fbf6d47a6678068585",
        "git_blob": "57ac7a68bc05578108566718542f5b83067c72b3",
        "mode": 420,
        "version": "2050:10666878:3200222:1798092689703225466:1798092689704225432"
    }
]

EVIDENCE_PINS = [
    {
        "key": "report",
        "path": "/home/qian-qi/.heptakernel-active-6caa/linux-kstrtobool-native-adapter-source-r3/source-controls-r1/report.json",
        "bytes": 300341,
        "sha256": "f29e03090e6c5ac753e3cd4e3efb3aeeaf191ab8377e0e1b78b66f65bcc3cd22",
        "git_blob": "a0e4638c0f9653b465fbbc747cfa154cbc907998",
        "mode": 420,
        "version": "2050:10666887:300341:1798092691071054524:1798092691071658182"
    },
    {
        "key": "manifest",
        "path": "/home/qian-qi/.heptakernel-active-6caa/linux-kstrtobool-native-adapter-source-r3/preparation-r1/inputs.json",
        "bytes": 8781,
        "sha256": "9aa8d0394093a252d01213396be8025fc94c2674d0593a55b26c5ba0b24cc004",
        "git_blob": "f9b810c249a05f0046abfdbd179d2ee7933c3016",
        "mode": 420,
        "version": "2050:10400183:8781:1798091741991596976:1798091741991596976"
    },
    {
        "key": "selection",
        "path": "/home/qian-qi/.heptakernel-active-6caa/linux-kstrtobool-native-adapter-source-r3/review/selection.json",
        "bytes": 15523,
        "sha256": "af6f1523737328792f62d6f311ca3bc255e8d7249a9841280745489f1ff2d4b5",
        "git_blob": "4aa0cd3a8af9d4f259951a6c485f26471d28b742",
        "mode": 420,
        "version": "2050:10400182:15523:1798091741990716458:1798091741990716458"
    }
]

def require(ok, message):
    if not ok:
        raise ValueError(message)

def no_execution(event, args):
    if (event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                  "os.posix_spawn", "os.posix_spawnp", "pty.spawn") or
            event.startswith(("os.exec", "os.spawn", "ctypes.", "socket."))):
        raise PermissionError("archive-only rejects " + event)
    if event in ("os.remove", "os.rmdir", "os.rename", "os.mkdir", "os.chmod",
                 "os.link", "os.symlink", "os.truncate"):
        values = args[:2] if event in ("os.rename", "os.link", "os.symlink") else args[:1]
        for value in values:
            if isinstance(value, (str, bytes, os.PathLike)):
                path = Path(os.fsdecode(value)).resolve()
                require(path == OUT or OUT in path.parents, "mutation outside fresh archive")

def info(path):
    st = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1, "single-link canonical regular file")
    return {"bytes": st.st_size, "mode": stat.S_IMODE(st.st_mode),
            "version": ":".join(str(v) for v in
                               (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))}

def digest_stream(stream, sink=None):
    digest = hashlib.sha256()
    size = rows = 0
    last = b""
    while True:
        part = stream.read(1024 * 1024)
        if not part:
            break
        digest.update(part)
        size += len(part)
        rows += part.count(b"\n")
        last = part[-1:]
        if sink is not None:
            sink.write(part)
    return {"bytes": size, "sha256": digest.hexdigest(),
            "newline_count": rows, "ends_with_newline": last == b"\n"}

def verify_original_inputs():
    """Bind the completed SOURCE17 report, manifest, selection and four raw streams."""
    require(len(PINS) == 4 and sum(pin["bytes"] for pin in PINS) == 480540709
            and sum(pin["rows"] for pin in PINS) == 530491,
            "exact four-file original byte and row inventory")
    require(len({pin["name"] for pin in PINS}) == len(PINS)
            and all(Path(pin["name"]).name == pin["name"] for pin in PINS),
            "unique direct original file names")
    require([pin["list"] for pin in PINS] ==
            ["OBSERVATIONS", "GOLDEN_OBSERVATIONS", "REFUSAL_OBSERVATIONS",
             "PRIVATE_JSON_OBSERVATIONS"]
            and [pin["rows"] for pin in PINS] == [528416, 440, 32, 1603],
            "all four complete original observation lists")
    documents = {}
    evidence = []
    for pin in EVIDENCE_PINS:
        path = Path(pin["path"])
        before = info(path)
        require(all(before[key] == pin[key] for key in ("bytes", "mode", "version")),
                "original evidence metadata mismatch")
        raw = path.read_bytes()
        require(len(raw) == pin["bytes"]
                and hashlib.sha256(raw).hexdigest() == pin["sha256"]
                and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                == pin["git_blob"], "complete original evidence bytes mismatch")
        require(info(path) == before, "original evidence changed during read")
        documents[pin["key"]] = json.loads(raw)
        evidence.append({"original_identity": pin, "before": before, "after": info(path)})
    source_report, manifest, selection = (documents[key]
                                          for key in ("report", "manifest", "selection"))
    require(source_report["status"] == "PASS" and source_report["tests"] == 17
            and source_report["errors"] == source_report["failures"] == []
            and source_report["forbidden_attempts"] == [] and source_report["fatal"] is None,
            "original completed SOURCE17 result")
    require(source_report["root"] == manifest["root"] == selection["root"]
            == str(BASE / "HeptaKernel") and selection["base"] == str(BASE)
            and source_report["output"] == str(BASE / "source-controls-r1"),
            "exact original source and output roots")
    selected_files = {row["path"]: {key: row[key] for key in
                                   ("bytes", "sha256", "git_blob", "mode")}
                      for row in selection["files"]}
    require(len(manifest["files"]) == len(selection["files"]) == len(selected_files) == 33
            and manifest["files"] == source_report["source_inputs_before"]
            == source_report["source_inputs_after"] == selected_files
            and source_report["source_input_count"] == 33
            and source_report["source_bytes_modes_unchanged"] is True,
            "complete original33 source manifest equality")
    require(sorted(source_report["actual_read_paths"]) == sorted(manifest["files"])
            and len(selection["functional_source_paths"]) == 32
            and len(set(selection["functional_source_paths"])) == 32
            and set(selection["functional_source_paths"]) <= set(manifest["files"])
            and sorted(source_report["functional_read_paths"])
            == sorted(selection["functional_source_paths"]),
            "original33 snapshot reads and32 functional reads")
    expected_modules = {name: {"path": path, **manifest["files"][path]}
                        for name, path in selection["expected_project_modules"].items()}
    require(len(expected_modules) == source_report["loaded_project_module_count"] == 4
            and source_report["loaded_project_modules"] == expected_modules,
            "original four loaded project module identities")
    evidence_identities = {pin["key"]: {key: pin[key] for key in
                                      ("bytes", "sha256", "git_blob", "mode")}
                           for pin in EVIDENCE_PINS}
    require(source_report["inputs_manifest"] == evidence_identities["manifest"]
            and source_report["selection"] == evidence_identities["selection"],
            "complete report-to-manifest and selection identity bindings")
    require(source_report["original_source16_reruns"] == selection["source16_reruns"] == 0
            and all(source_report["execution"][key] == 0 for key in
                    ("compiler", "decoder", "gate", "guest", "subject_calls", "subject_loads"))
            and source_report["pure_json_observer"]["complete_native_runner_module_imported"]
            is False,
            "original data-only SOURCE17 execution scope")
    expected = {pin["list"]: {"path": str(BASE / "source-controls-r1" / pin["name"]),
                              "rows": pin["rows"],
                              **{key: pin[key] for key in
                                 ("bytes", "sha256", "git_blob", "mode")}}
                for pin in PINS}
    require(source_report["raw_observations"] == expected
            and source_report["pure_json_observer"]["raw_observations"]
            == expected["PRIVATE_JSON_OBSERVATIONS"],
            "all four original JSONL identities and full row counts equal report")
    return evidence


require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
        "required -I -S -B")
require(BASE.is_absolute() and BASE.resolve() == BASE and BASE.is_dir(), "fixed canonical base")
require(not OUT.exists(), "fresh archive output required")
sys.addaudithook(no_execution)
evidence_before = verify_original_inputs()
input_before = {pin["name"]: info(BASE / "source-controls-r1" / pin["name"])
                for pin in PINS}
require(all(all(input_before[pin["name"]][key] == pin[key]
                for key in ("bytes", "mode", "version")) for pin in PINS),
        "all4 original metadata admitted before archive creation")
OUT.mkdir(mode=0o700)
started = time.monotonic()
results = []
for pin in PINS:
    source = BASE / "source-controls-r1" / pin["name"]
    before = info(source)
    require(before == input_before[pin["name"]], "original changed after full preflight")
    require(all(before[key] == pin[key] for key in ("bytes", "mode", "version")),
            "original input metadata mismatch")
    target = OUT / (pin["name"] + ".xz")
    with source.open("rb") as inp, target.open("xb") as raw:
        os.fchmod(raw.fileno(), 0o600)
        with lzma.LZMAFile(raw, mode="w", format=lzma.FORMAT_XZ,
                           check=lzma.CHECK_CRC64, preset=6) as sink:
            observed = digest_stream(inp, sink)
    require(observed["bytes"] == pin["bytes"] and observed["sha256"] == pin["sha256"]
            and observed["newline_count"] == pin["rows"]
            and observed["ends_with_newline"], "original full bytes and row count mismatch")
    require(info(source) == before, "original changed while archiving")
    with lzma.open(target, "rb") as replay:
        recovered = digest_stream(replay)
    require(recovered == observed, "complete lossless decompression mismatch")
    archive_before = info(target)
    with target.open("rb") as inp:
        archived = digest_stream(inp)
    require(info(target) == archive_before, "archive changed during complete readback")
    require(info(source) == before, "original changed during saved archive verification")
    results.append({"source": str(source), "original_identity": pin, "source_before": before,
                    "source_after": info(source), "observed_complete_original": observed,
                    "decompressed_complete_original": recovered, "archive": str(target),
                    "archive_identity": {**archive_before, "sha256": archived["sha256"]},
                    "xz": {"format": "FORMAT_XZ", "check": "CHECK_CRC64", "preset": 6}})
evidence_after = verify_original_inputs()
require(evidence_after == evidence_before, "original reports or manifest changed")
input_after = {pin["name"]: info(BASE / "source-controls-r1" / pin["name"])
               for pin in PINS}
require(input_after == input_before, "one of4 originals changed before final archive report")
report = {"schema": "heptakernel.kstrtobool-adapter-source17-original-jsonl-lossless-xz-archive.v1",
          "status": "LOSSLESS_ARCHIVE_PASS", "scope": "Archive existing raw bytes only",
          "original_source_report_sha256": "f29e03090e6c5ac753e3cd4e3efb3aeeaf191ab8377e0e1b78b66f65bcc3cd22",
          "original_source_job": "1a2a6ac0f3a-d253-18d2e",
          "original_evidence_before": evidence_before, "original_evidence_after": evidence_after,
          "all4_input_metadata_before": input_before, "all4_input_metadata_after": input_after,
          "original_file_count": 4, "all_original33_source_bindings_equal": True,
          "source_binding_scope": "Original report snapshots equal original manifest and selection; project source files are not reread or imported.",
          "files": results, "original_total_bytes": sum(p["bytes"] for p in PINS),
          "original_total_rows": sum(p["rows"] for p in PINS),
          "archive_total_bytes": sum(r["archive_identity"]["bytes"] for r in results),
          "elapsed_seconds": time.monotonic() - started,
          "project_imports": 0, "project_tests": 0, "compiler": 0, "decoder": 0,
          "library_loads": 0, "subject_calls": 0, "guest": 0}
raw_report = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
path = OUT / "report.json"
with path.open("xb") as stream:
    os.fchmod(stream.fileno(), 0o600)
    stream.write(raw_report)
require(path.read_bytes() == raw_report, "report complete byte readback")
print(json.dumps({"status": report["status"], "original_total_bytes": report["original_total_bytes"],
                  "archive_total_bytes": report["archive_total_bytes"],
                  "report": str(path), "report_sha256": hashlib.sha256(raw_report).hexdigest()},
                 sort_keys=True))
