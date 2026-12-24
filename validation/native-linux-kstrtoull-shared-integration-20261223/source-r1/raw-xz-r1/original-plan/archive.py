import lzma
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-kstrtoull-shared23-source-r1")
OUT = BASE / "raw-xz-archive-r1"
PINS = [
    {
        "name": "clockevent-synthetic-observations.jsonl",
        "bytes": 39808496,
        "sha256": "c0aa2472c1d76b0f5e67bbd8d2d984cfee02f74f3c1f5162606a8f758a278910",
        "git_blob": "8698ba92442ae3fc31df191aa990945089062650",
        "mode": 384,
        "version": "2050:10131826:39808496:1798084991769690646:1798084991769690646"
    },
    {
        "name": "clocksource_delta-model-observer.jsonl",
        "bytes": 10770848,
        "sha256": "2e1525bce55a453524d6fc9000e6ff0dfb260034c08649b1dacd4eec44a7e28e",
        "git_blob": "3a4ee1728249850b8fefaa0f056d5b49a915ed96",
        "mode": 384,
        "version": "2050:10131816:10770848:1798084958878861348:1798084958878861348"
    },
    {
        "name": "cyc2ns-synthetic-observations.jsonl",
        "bytes": 24883344,
        "sha256": "7c79de08203bc2aca9506368db4575fb286f0341ef16bcd5062166758bf47f06",
        "git_blob": "e74104a2aa56a4c85bc099de1632b9428e739d4d",
        "mode": 384,
        "version": "2050:10131818:24883344:1798084966012607038:1798084966012607038"
    },
    {
        "name": "jiffies-clock-synthetic-observations.jsonl",
        "bytes": 288888056,
        "sha256": "1fa863601bbdc4bf9aca0f5720d4e4ea50896b432d25d09f8c15eefc00f32ac9",
        "git_blob": "21587ac359131601962f83733e35d4713f280d91",
        "mode": 384,
        "version": "2050:10131103:288888056:1798085149356138946:1798085149356138946"
    },
    {
        "name": "jiffies-word-units-synthetic-observations.jsonl",
        "bytes": 208751736,
        "sha256": "275b29cc70c788b567bf46d8b12a5530569ed8ab7281344f6aa6af8034e2d15c",
        "git_blob": "8aa48f480635ae55c08c5480d48d1b7cbe61e7a2",
        "mode": 384,
        "version": "2050:10131829:208751736:1798085060498258460:1798085060498258460"
    },
    {
        "name": "jiffies64-units-synthetic-observations.jsonl",
        "bytes": 140608808,
        "sha256": "37164e3babf975adea4d8dbe2d2ac8a8b56822bab5566b3d0600036e954f62a3",
        "git_blob": "a3e6ca510a9efac67a65e54db05556a819d8c174",
        "mode": 384,
        "version": "2050:10131828:140608808:1798085027811412917:1798085027811412917"
    },
    {
        "name": "kstrtoull-synthetic-observations.jsonl",
        "bytes": 63075176,
        "sha256": "34788a6cb377a21d777f52ba49d28d90f2c3610acd465e5a4920c7cc9819ab68",
        "git_blob": "d96b71bc272d414d7a86f60b864f3febe0a59e33",
        "mode": 384,
        "version": "2050:10131879:63075176:1798085166903525886:1798085166903525886"
    },
    {
        "name": "ktime_add_safe-model-observer.jsonl",
        "bytes": 6404228,
        "sha256": "5d211ef5415bcd0adf4dcec275c89c6ad81fb4c7d807487c092f8c44b7d05355",
        "git_blob": "f8a61b1577ed96bbaf810fdf582b52ca05c4f820",
        "mode": 384,
        "version": "2050:10131809:6404228:1798084937968608078:1798084937968608078"
    },
    {
        "name": "ktime_delta-model-observer.jsonl",
        "bytes": 1740670,
        "sha256": "ab294cb9ce7521dcc4d423766992ab31ec24eb7b1fc553d67ea6bc7e955f1799",
        "git_blob": "2c1f6668495276bd1ebc0b87a70f5ff89b1632c5",
        "mode": 384,
        "version": "2050:10131812:1740670:1798084938714581405:1798084938714581405"
    },
    {
        "name": "ktime_set-model-observer.jsonl",
        "bytes": 4028456,
        "sha256": "be519a3f1e8e60afa7c84161cd2323a4191a34133757c6021df76c11696c0dda",
        "git_blob": "06f8d7d42a1373f481c6c985fe78d5b92901b3af",
        "mode": 384,
        "version": "2050:10131814:4028456:1798084953635048427:1798084953635048427"
    },
    {
        "name": "limits-synthetic-observations.jsonl",
        "bytes": 26125688,
        "sha256": "ab226225a9725f673cc954ab88cc7ff3a87ddb598d272faa4c2f51245263080e",
        "git_blob": "9be6ae605610b1d98297c9a9402239f3978af947",
        "mode": 384,
        "version": "2050:10131820:26125688:1798084981192066640:1798084981192066640"
    },
    {
        "name": "mult-shift-synthetic-observations.jsonl",
        "bytes": 10804144,
        "sha256": "066479eae319f3f6dbde5f5b5c1907142a74b1ae33bd5f18de1009fc51bc437d",
        "git_blob": "04529be6ae10caebcc9cfe37ee02a5ed91ba833d",
        "mode": 384,
        "version": "2050:10131819:10804144:1798084972937360390:1798084972937360390"
    },
    {
        "name": "nsecs-jiffies-synthetic-observations.jsonl",
        "bytes": 71896632,
        "sha256": "5981c42574edc896322f21fc1121feb38c73a671297f82cfa3bbeb9f5a927a26",
        "git_blob": "c831b2a81b26db512209dafb1bebe41b6535ae22",
        "mode": 384,
        "version": "2050:10131827:71896632:1798085004547237070:1798085004547237070"
    },
    {
        "name": "units-to-jiffies-synthetic-observations.jsonl",
        "bytes": 267113152,
        "sha256": "41aba94f2718f04da48c8b4fe931e939ee90652aec7281c24a6b8916992e5e01",
        "git_blob": "d1fe736c71da9762fd4b31c5b7a07cf018658850",
        "mode": 384,
        "version": "2050:10131102:267113152:1798085102965764293:1798085102965764293"
    }
]

EVIDENCE_PINS = [
    {
        "key": "outer",
        "path": "/home/qian-qi/.heptakernel-active-6caa/linux-kstrtoull-shared23-source-r1/source-controls-r1/report.json",
        "bytes": 401723,
        "sha256": "1cb43ab66ce589d3c914cab0aa2c5c3d354948457dadffa7ac303a0e4f605582",
        "git_blob": "dd9db07b6c87faf3ff56415b49c8403670448a9a",
        "mode": 420,
        "version": "2050:10131219:401723:1798085197925079092:1798085197925079092"
    },
    {
        "key": "inner",
        "path": "/home/qian-qi/.heptakernel-active-6caa/linux-kstrtoull-shared23-source-r1/source-controls-r1/controls/report.json",
        "bytes": 246150,
        "sha256": "bd6365cfbd5e353a364cc25a6628d83f40b1b417fe3f5ef447d781a529377961",
        "git_blob": "5820483b0dbd20bf6f03558eb775f536ae4e1e17",
        "mode": 384,
        "version": "2050:10131882:246150:1798085175451287459:1798085175451287459"
    },
    {
        "key": "manifest",
        "path": "/home/qian-qi/.heptakernel-active-6caa/linux-kstrtoull-shared23-source-r1/source-controls-r1/exact-input-manifest.json",
        "bytes": 101810,
        "sha256": "fc98d0ff241611557f9a798a214005888061bb30a55a00875c16f30c09c2532f",
        "git_blob": "9b9fd2f5af9fe1d116afc9027ff8b0d10e5518cd",
        "mode": 384,
        "version": "2050:10131217:101810:1798084928076518717:1798084928076518717"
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
    """Bind only existing reports, manifest and fourteen raw-file identities."""
    require(len(PINS) == 14 and sum(pin["bytes"] for pin in PINS) == 1164899434,
            "exact fourteen-file original byte inventory")
    require(len({pin["name"] for pin in PINS}) == len(PINS)
            and all(Path(pin["name"]).name == pin["name"] for pin in PINS),
            "unique direct original file names")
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
    outer, inner, manifest = (documents[key] for key in ("outer", "inner", "manifest"))
    require(outer["status"] == inner["status"] == "PASS"
            and outer["tests"]["ran"] == inner["tests"] == 232
            and outer["tests"]["errors"] == outer["tests"]["failures"] == 0
            and inner["errors"] == inner["failures"] == 0,
            "original completed SOURCE232 reports")
    require(len(manifest["source_inputs"]) == 387
            and manifest["source_inputs"] == outer["source_inputs_before"]
            == outer["source_inputs_after"] == inner["source_inputs"]
            and outer["source_inputs_unchanged"] is True,
            "complete original387 source manifest equality")
    require(all(value == 0 for value in outer["new_execution"].values()),
            "original source-only execution scope")
    expected = {"controls/" + pin["name"]:
                {key: pin[key] for key in ("bytes", "sha256", "git_blob", "mode")}
                for pin in PINS}
    actual = {path: row for path, row in outer["output_files"].items()
              if path.endswith(".jsonl")}
    require(actual == expected, "all original JSONL identities equal report inventory")
    return evidence


require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
        "required -I -S -B")
require(BASE.is_absolute() and BASE.resolve() == BASE and BASE.is_dir(), "fixed canonical base")
require(not OUT.exists(), "fresh archive output required")
sys.addaudithook(no_execution)
evidence_before = verify_original_inputs()
input_before = {pin["name"]: info(BASE / "source-controls-r1" / "controls" / pin["name"])
                for pin in PINS}
require(all(all(input_before[pin["name"]][key] == pin[key]
                for key in ("bytes", "mode", "version")) for pin in PINS),
        "all14 original metadata admitted before archive creation")
OUT.mkdir(mode=0o700)
started = time.monotonic()
results = []
for pin in PINS:
    source = BASE / "source-controls-r1" / "controls" / pin["name"]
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
            and observed["ends_with_newline"], "original full bytes mismatch")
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
input_after = {pin["name"]: info(BASE / "source-controls-r1" / "controls" / pin["name"])
               for pin in PINS}
require(input_after == input_before, "one of14 originals changed before final archive report")
report = {"schema": "heptakernel.kstrtoull-shared23-source232-original-jsonl-lossless-xz-archive.v1",
          "status": "LOSSLESS_ARCHIVE_PASS", "scope": "Archive existing raw bytes only",
          "original_source_report_sha256": "1cb43ab66ce589d3c914cab0aa2c5c3d354948457dadffa7ac303a0e4f605582",
          "original_source_job": "1a2a6369ee0-d253-17f50",
          "original_evidence_before": evidence_before, "original_evidence_after": evidence_after,
          "all14_input_metadata_before": input_before, "all14_input_metadata_after": input_after,
          "original_file_count": 14, "all_original387_source_bindings_equal": True,
          "files": results, "original_total_bytes": sum(p["bytes"] for p in PINS),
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
