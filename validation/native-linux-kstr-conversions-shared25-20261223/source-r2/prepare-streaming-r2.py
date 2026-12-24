import ast
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-kstr-conversions-shared25-source-r1")
STAGE = BASE / "review-streaming-r2"
ROOT = BASE / "HeptaKernel"
NEXT_OUTPUT = BASE / "source-controls-r2"
PAYLOAD_SHA256 = "2652dce324bb594baa73ddf628d00b28a13a205322523596d4436f3ef638b1a0"
FILE_PINS = json.loads("{\"source-audit.py\":{\"bytes\":51316,\"sha256\":\"34a383df32ecb09f2029b78d0501108ecc67792ea59fc7052ffc55445655a85b\",\"git_blob\":\"61f89ced33d3793cf8be63ea4a2cd3e6d12f40f0\",\"mode\":420},\"source-audit-whole-inverse.json\":{\"bytes\":24247,\"sha256\":\"e7cc1795812448f372f285bdf2b5a574e134811c50b93b9ad6a89d62ca89932d\",\"git_blob\":\"4d609a3f0e14b88fae55839f177d281caf4a896e\",\"mode\":420},\"exact-source-request.json\":{\"bytes\":3378,\"sha256\":\"433ab78d7cb4937b74fbe4424be2b8b65ec3cc31818de7f7cca8f056f78bf05f\",\"git_blob\":\"efb3556cbb9d52892bf459ead359e17b7bb87dfe\",\"mode\":420},\"original-r1-exact-source-request.json\":{\"bytes\":1504,\"sha256\":\"09eeda0f5923a22b8e4be6a880e76433b3c836c4c654bb767f5cf0edb10ba4d2\",\"git_blob\":\"427308470fb96bcc4d1f7c012b16468fda499132\",\"mode\":420}}")
ORIGINAL_PINS = json.loads("{\"review/source-audit.py\":{\"bytes\":49817,\"sha256\":\"9c716c4371f137ae2009a25c07c40a0208a7c1888ba7736099d04b8adb292c43\",\"git_blob\":\"352e454f07a51622227e42be09f660d7df151b4e\"},\"preparation-r1/inputs.json\":{\"bytes\":121104,\"sha256\":\"f1fb0591bc94d8661ada6689556f3306d158429b1aecce05da641c43da897129\",\"git_blob\":\"8d55dd08db8fe382a09788ffe8b7be462efb3fd8\"},\"source-controls-r1/report.json\":{\"bytes\":3705,\"sha256\":\"47263befa95cf5a617b858d37c6aeb9414030eef501fd371a32b4b774ac291e3\",\"git_blob\":\"3cbb76951da5dd1e49c2d5938830fc2b0ee538b9\"},\"source-controls-r1/controls/report.json\":{\"bytes\":284585,\"sha256\":\"4b6312715bacc5a40e867c828ac72f4c5c28f0686bc56dcdb7639f4ab212e645\",\"git_blob\":\"9e340046892296b8b3d67d6e9fd256c20a9cf1a4\"},\"source-controls-r1/controls.stdout\":{\"bytes\":61,\"sha256\":\"201ec466ad2f7df295793a12b69c3cb752ebf34a0dc895e34f7dea9172cd9e5c\",\"git_blob\":\"345ae0d5b1aafac2b33410f88ef45398cfed21e1\"},\"source-controls-r1/controls.stderr\":{\"bytes\":45995,\"sha256\":\"0ead95a6447d08742b965d2f5b1e01b3449c86f7fdb9b4f6c2581d0297e41a21\",\"git_blob\":\"99827f8b51df9250ce743c1707aaf3d6084dd865\"}}")

def identity(raw):
    digest = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0")
    digest.update(raw)
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": digest.hexdigest()}

def read_original(path, expected):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    assert path.resolve() == path
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in fields)
    actual = identity(raw)
    assert actual == expected, (str(path), actual, expected)
    return raw, {**actual, "mode": stat.S_IMODE(after.st_mode)}

def inventory(expected):
    found = []
    for directory, dirs, names in os.walk(ROOT, followlinks=False):
        assert all(not (Path(directory) / name).is_symlink() for name in dirs)
        for name in names:
            path = Path(directory) / name
            assert path.is_file() and not path.is_symlink()
            found.append(path.relative_to(ROOT).as_posix())
    assert sorted(found) == sorted(expected)
    result = {}
    for name, pin in sorted(expected.items()):
        assert Path(name).as_posix() == name and not Path(name).is_absolute()
        assert ".." not in Path(name).parts
        _, row = read_original(ROOT / name, {key: pin[key] for key in ("bytes", "sha256", "git_blob")})
        assert row == pin
        result[name] = row
    return result

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not sys.flags.optimize and __debug__
    assert BASE.resolve() == BASE and BASE.is_dir()
    assert ROOT.resolve() == ROOT and ROOT.is_dir()
    assert not STAGE.exists() and not STAGE.is_symlink()
    assert not NEXT_OUTPUT.exists() and not NEXT_OUTPUT.is_symlink()
    raw_payload = sys.stdin.buffer.read()
    assert hashlib.sha256(raw_payload).hexdigest() == PAYLOAD_SHA256
    payload = json.loads(raw_payload)
    assert payload["schema"] == "heptakernel.shared25-streaming-r2-install-input.v1"
    assert set(payload["files"]) == set(FILE_PINS)
    for name, text in payload["files"].items():
        assert type(text) is str and Path(name).name == name
        assert identity(text.encode("utf-8")) == {key: FILE_PINS[name][key]
                                                 for key in ("bytes", "sha256", "git_blob")}
    originals = {}
    original_raw = {}
    for name, pin in ORIGINAL_PINS.items():
        raw, row = read_original(BASE / name, pin)
        originals[name] = row
        original_raw[name] = raw
    document = json.loads(original_raw["preparation-r1/inputs.json"])
    assert document["root"] == str(ROOT)
    expected = document["source_inputs"]
    assert len(expected) == 461
    before = inventory(expected)
    candidate = payload["files"]["source-audit.py"]
    proof = json.loads(payload["files"]["source-audit-whole-inverse.json"])
    parent = original_raw["review/source-audit.py"].decode("utf-8")
    current = parent
    for edit in proof["edits"]:
        position = edit["position"]
        assert current[position:position + len(edit["old"])] == edit["old"]
        assert current.count(edit["old"]) == edit["count"] == 1
        current = current[:position] + edit["new"] + current[position + len(edit["old"]):]
    assert current == candidate
    for edit in reversed(proof["edits"]):
        position = edit["position"]
        assert current[position:position + len(edit["new"])] == edit["new"]
        current = current[:position] + edit["old"] + current[position + len(edit["new"]):]
    assert current == parent
    previous = json.loads(payload["files"]["original-r1-exact-source-request.json"])["request"]
    current_request = json.loads(payload["files"]["exact-source-request.json"])["request"]
    restored = json.loads(json.dumps(current_request))
    assert current_request["args"][3] == str(STAGE / "source-audit.py")
    assert current_request["args"][7] == str(NEXT_OUTPUT)
    assert current_request["args"][13] == FILE_PINS["source-audit.py"]["sha256"]
    assert current_request["idempotency_key"] == "hepta-kstr-conversions-shared25-256-source-controls-r2-6caa"
    for index in (3, 7, 13):
        restored["args"][index] = previous["args"][index]
    restored["idempotency_key"] = previous["idempotency_key"]
    assert restored == previous
    assert current_request["memory_max_bytes"] == 1073741824
    assert current_request["timeout_seconds"] == 1200
    STAGE.mkdir(mode=0o700)
    written = {}
    for name, text in payload["files"].items():
        raw = text.encode("utf-8")
        path = STAGE / name
        with path.open("xb") as stream:
            assert stream.write(raw) == len(raw)
        path.chmod(0o644)
        checked, row = read_original(path, {key: FILE_PINS[name][key]
                                            for key in ("bytes", "sha256", "git_blob")})
        assert checked == raw and row == FILE_PINS[name]
        written[name] = row
    helper_nodes = [node for node in ast.parse(candidate).body
                    if type(node) is ast.FunctionDef and node.name == "streamed_regular_identity"]
    assert len(helper_nodes) == 1 and not helper_nodes[0].decorator_list
    helper_source = ast.get_source_segment(candidate, helper_nodes[0])
    assert hashlib.sha256(helper_source.encode("utf-8")).hexdigest() == "a5cfa69e06b5cd316db95990db568e0073ef4df7ba215f852d31f28b2f650a85"
    helper_namespace = {"hashlib": hashlib, "stat": stat, "__builtins__": __builtins__}
    helper_module = ast.Module(body=[helper_nodes[0]], type_ignores=[])
    exec(compile(helper_module, str(STAGE / "source-audit.py"), "exec"), helper_namespace)
    assert set(helper_namespace) == {"hashlib", "stat", "__builtins__", "streamed_regular_identity"}
    helper = helper_namespace["streamed_regular_identity"]
    chunk_size = 1024 * 1024
    fixture_rows = [
        ("empty", b""),
        ("lf", b"\n"),
        ("cr", b"\r"),
        ("crlf", b"\r\n"),
        ("unterminated", b"abc"),
        ("trailing-lf", b"abc\n"),
        ("trailing-cr", b"abc\r"),
        ("trailing-crlf", b"abc\r\n"),
        ("mixed-empty-lines", b"\r\r\n\nlast"),
        ("vt-ff-not-linebreaks", b"a\x0bb\x0cc"),
        ("ascii-control-bytes", bytes(range(32)) + b"last"),
        ("exact-chunk-unterminated", b"x" * chunk_size),
        ("cross-chunk-crlf", b"x" * (chunk_size - 1) + b"\r\n"),
        ("cross-chunk-crlf-tail", b"x" * (chunk_size - 1) + b"\r\nlast"),
        ("boundary-final-cr", b"x" * (chunk_size - 1) + b"\r"),
        ("boundary-final-lf", b"x" * (chunk_size - 1) + b"\n"),
        ("inside-boundary-crlf-and-tail", b"x" * (chunk_size - 2) + b"\r\nlast"),
        ("cr-crlf-cross-boundary", b"x" * (chunk_size - 2) + b"\r\r\nlast"),
    ]
    assert len(fixture_rows) == len({name for name, _ in fixture_rows}) == 18
    fixture_root = STAGE / "helper-fixtures"
    fixture_root.mkdir(mode=0o700)
    helper_checks = []
    for name, raw in fixture_rows:
        path = fixture_root / (name + ".bin")
        with path.open("xb") as stream:
            assert stream.write(raw) == len(raw)
        path.chmod(0o644)
        expected_identity = identity(raw)
        expected_lines = len(raw.splitlines())
        actual_identity, actual_lines = helper(path, count_splitlines=True)
        assert type(actual_lines) is int and actual_lines == expected_lines
        assert actual_identity == expected_identity
        assert helper(path) == expected_identity
        assert path.read_bytes() == raw and stat.S_IMODE(path.stat().st_mode) == 0o644
        helper_checks.append({"name": name, "identity": actual_identity,
                              "splitlines": expected_lines, "actual_lines": actual_lines,
                              "complete_bytes_equal": True, "mode": 0o644})
    del fixture_rows, raw
    after = inventory(expected)
    assert before == after
    original_after = {}
    for name, pin in ORIGINAL_PINS.items():
        _, original_after[name] = read_original(BASE / name, pin)
    assert originals == original_after
    assert not NEXT_OUTPUT.exists() and not NEXT_OUTPUT.is_symlink()
    report = {"schema": "heptakernel.shared25-streaming-r2-install-report.v1",
              "status": "PREPARED_NOT_EXECUTED", "stage": str(STAGE),
              "source_root": str(ROOT), "future_output": str(NEXT_OUTPUT),
              "payload": identity(raw_payload), "written": written,
              "source_inputs_before": before, "source_inputs_after": after,
              "original_files_before": originals, "original_files_after": original_after,
              "whole_forward_and_reverse": True, "request_only_four_fields_changed": True,
              "original_R1_outcome": "cancelled/-9; cause unknown; not repaired",
              "source_controls_executed": 0, "project_imports": 0,
              "auditor_helper_only_checks": helper_checks,
              "auditor_helper_source_sha256": hashlib.sha256(helper_source.encode("utf-8")).hexdigest(),
              "compiler_decoder_gate_native_guest_privileged_execution": 0}
    raw_report = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
    path = STAGE / "installation-report.json"
    with path.open("xb") as stream:
        assert stream.write(raw_report) == len(raw_report)
    path.chmod(0o644)
    assert path.read_bytes() == raw_report and stat.S_IMODE(path.stat().st_mode) == 0o644
    print(json.dumps({"status": report["status"], "report": str(path),
                      "source_inputs": len(expected), "source_controls_executed": 0},
                     sort_keys=True))

if __name__ == "__main__":
    main()
