#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""One new, bounded data materialization. No project module is imported."""
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import traceback

STAGE = Path("/tmp/heptakernel-8180-f10-full-caller-materialization-r-01")
ROOT = Path("/tmp/heptakernel-8180-f10-full-caller-proof-r-01")
METHOD = STAGE / "materialize-once.py"
MANIFEST = STAGE / "captured-inputs.json"
RECIPE = STAGE / "first-data-recipe.json"
OUT = STAGE / "data-01"
MANIFEST_ID = {"bytes":15943,"sha256":"121ae76fe3597db57aead034044b61a7b1b4acf1e3272bcf7fc16c2cd6589382","git_blob":"5cf47a21e1619724e473a68a3ba7271f4524a44a"}
RECIPE_ID = {"bytes":17864,"sha256":"0b69bdd00ea954f1fe6e9b93795dd02e201e5b8ce5d5519d98db451dc53592a8","git_blob":"fd057e289fa60d88500c16256dc0e60054acabd0"}
MAX_FILE = 4194304
PROGRESS = {"phase":"ENTRY","copied_files":[]}
OUT_CREATED = False

def require(condition, message):
    if not condition:
        raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def sig(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)

def stat_record(value):
    return {"dev_decimal":str(value.st_dev), "ino_decimal":str(value.st_ino),
            "mode_octal":format(stat.S_IMODE(value.st_mode), "04o"),
            "size_decimal":str(value.st_size), "mtime_ns_decimal":str(value.st_mtime_ns),
            "ctime_ns_decimal":str(value.st_ctime_ns)}

def no_symlink(path):
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "absolute non-parent path required")
    current = Path("/")
    parts = path.parts[1:]
    for index, part in enumerate(parts):
        current = current / part
        value = os.lstat(current)
        require(not stat.S_ISLNK(value.st_mode), "symlink path component: " + str(current))
        if index + 1 < len(parts):
            require(stat.S_ISDIR(value.st_mode), "nondirectory component: " + str(current))
    return path

def absent(path):
    require(not os.path.lexists(path), "fresh path already exists: " + str(path))

def chmod_owned(path):
    path = no_symlink(path)
    require(path == METHOD or path == MANIFEST or path == RECIPE or
            path.parent == STAGE / "captured", "not an owned captured input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        value = os.fstat(fd)
        require(stat.S_ISREG(value.st_mode), "owned input not regular")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)

def read_whole(path, expected=None, maximum=MAX_FILE):
    path = no_symlink(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), "not a regular data file: " + str(path))
        require(stat.S_IMODE(before.st_mode) == 0o600, "input mode is not 0600: " + str(path))
        require(0 <= before.st_size <= maximum, "complete input byte bound")
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    named = os.lstat(path)
    require(sig(before) == sig(after) == sig(named), "file identity changed while reading: " + str(path))
    require(len(raw) == before.st_size and len(raw) <= maximum, "incomplete or oversized read")
    found = identity(raw)
    if expected is not None:
        require(all(found.get(key) == value for key, value in expected.items()),
                "complete byte identity mismatch: " + str(path))
    return raw, {"path":str(path), **found, "stat_before":stat_record(before),
                 "stat_after":stat_record(after), "named_stat_after":stat_record(named),
                 "complete_read":True, "no_symlink_components":True, "mode":"0600"}

def strict_json(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw.decode("ascii"), object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def get_payload(row):
    raw, receipt = read_whole(row["source_path"], row["transport_identity"])
    if row["encoding"] == "raw":
        payload = raw
    elif row["encoding"] == "json-string":
        text = strict_json(raw)
        require(type(text) is str, "text capture wrapper must be a JSON string")
        payload = text.encode("ascii")
    else:
        raise ValueError("unknown capture encoding")
    require(identity(payload) == row["payload_identity"], "decoded complete original payload mismatch")
    return payload, {"role":row["role"], "source_path":row["source_path"],
                     "source_kind":row["source_kind"], "encoding":row["encoding"],
                     "transport":receipt, "payload_identity":identity(payload)}

def write_exact(path, raw):
    no_symlink(Path(path).parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "new file not regular")
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    actual, receipt = read_whole(path, identity(raw))
    require(actual == raw, "complete copy readback changed")
    return receipt

def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    require(len(raw) <= MAX_FILE, "data report bound")
    return write_exact(path, raw)

def check_absent_outputs(recipe):
    required = [recipe["fresh_paths"]["output_directory"],
                recipe["fresh_paths"]["complete_stdout"],
                recipe["fresh_paths"]["complete_stderr"]]
    for path in required:
        require(Path(path).parent == ROOT, "unexpected proof output parent")
        absent(path)
    return [{"path":path, "absent":True} for path in required]

def main():
    global OUT_CREATED
    os.umask(0o077)
    require(sys.argv == [str(METHOD)], "fixed materializer argv")
    require(sys.implementation.name == "cpython" and sys.platform == "linux", "fixed Python/Linux data reader")
    require(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
            not sys.flags.optimize and __debug__, "isolated no-site no-bytecode Python")
    no_symlink(STAGE)
    require(stat.S_IMODE(os.lstat(STAGE).st_mode) == 0o700, "private stage mode")
    absent(OUT)
    os.mkdir(OUT, 0o700)
    OUT_CREATED = True
    for path in (METHOD, MANIFEST, RECIPE):
        chmod_owned(path)
    method_raw, method_before = read_whole(METHOD)
    manifest_raw, manifest_before = read_whole(MANIFEST, MANIFEST_ID)
    recipe_raw, recipe_before = read_whole(RECIPE, RECIPE_ID)
    manifest = strict_json(manifest_raw)
    recipe = strict_json(recipe_raw)
    require(manifest["schema"] == "heptakernel.f10-full-caller-materialization-inputs.v1", "capture schema")
    require(recipe["schema"] == "heptakernel.ready-f10-full-caller-first-data-recipe.v1", "recipe schema")
    require(manifest["stage"] == str(STAGE) and manifest["proof_root"] == str(ROOT), "fixed roots")
    require(recipe["fresh_paths"]["root"] == str(ROOT), "recipe root")
    absent(ROOT)
    expected = dict(recipe["fixed_inputs"])
    expected["observer"] = {"path":str(ROOT / "observe-f10-full-caller.mjs"),
                            **{key:recipe["observer"][key] for key in ("bytes","sha256","git_blob")}}
    require(len(expected) == 21 and len(manifest["rows"]) == 21, "exact input count")
    require(set(expected) == {row["role"] for row in manifest["rows"]}, "exact roles")
    require(len({row["destination"] for row in manifest["rows"]}) == 21, "unique destinations")
    require(manifest["payload_bytes"] == 3494181 and
            sum(value["bytes"] for value in expected.values()) == 3494181, "exact payload bytes")
    prepared = []
    PROGRESS["phase"] = "VERIFY_ALL_ORIGINAL_INPUTS"
    for row in manifest["rows"]:
        pin = expected[row["role"]]
        require(row["destination"] == pin["path"] and
                row["payload_identity"] == {key:pin[key] for key in ("bytes","sha256","git_blob")},
                "capture/recipe exact identity binding")
        destination = Path(row["destination"])
        require(destination.parent in (ROOT, ROOT / "inputs"), "destination parent")
        source = Path(row["source_path"])
        if row["role"] == "object":
            require(str(source) == "/tmp/heptakernel-8180-f11-cold-data-01/restored/inputs/stack-object.data"
                    and row["encoding"] == "raw", "fixed original object data source")
        else:
            require(source.parent == STAGE / "captured", "owned complete text capture")
            chmod_owned(source)
        payload, receipt = get_payload(row)
        prepared.append((row, payload, receipt))
    PROGRESS["all_original_inputs_verified_before_first_scene_write"] = True
    absent(ROOT)
    os.mkdir(ROOT, 0o700)
    os.mkdir(ROOT / "inputs", 0o700)
    PROGRESS["phase"] = "COPY_EXACT_INPUTS"
    copies = []
    for row, payload, source_before in prepared:
        receipt = write_exact(row["destination"], payload)
        copies.append({"role":row["role"], **receipt})
        PROGRESS["copied_files"].append({"role":row["role"], **identity(payload)})
    PROGRESS["phase"] = "COMPLETE_SOURCE_AND_COPY_POSTREADS"
    sources_after = []
    copies_after = []
    for (row, payload, before), copied in zip(prepared, copies):
        again, after = get_payload(row)
        require(again == payload and after == before, "complete original source or stat changed")
        sources_after.append(after)
        got, after_copy = read_whole(row["destination"], row["payload_identity"])
        require(got == payload and after_copy == {key:value for key,value in copied.items() if key != "role"},
                "complete copied source or stat changed")
        copies_after.append({"role":row["role"], **after_copy})
    for path, original, receipt, expected_id in (
            (METHOD, method_raw, method_before, identity(method_raw)),
            (MANIFEST, manifest_raw, manifest_before, MANIFEST_ID),
            (RECIPE, recipe_raw, recipe_before, RECIPE_ID)):
        raw, after = read_whole(path, expected_id)
        require(raw == original and after == receipt, "preparation method/control changed")
    actual_files = []
    for directory, subdirs, files in os.walk(ROOT, followlinks=False):
        no_symlink(directory)
        require(stat.S_IMODE(os.lstat(directory).st_mode) == 0o700, "proof directory mode")
        for name in subdirs:
            require(Path(directory) / name == ROOT / "inputs", "unexpected subdirectory")
        for name in files:
            path = Path(directory) / name
            no_symlink(path)
            require(stat.S_ISREG(os.lstat(path).st_mode), "scene file kind")
            actual_files.append(str(path))
    require(sorted(actual_files) == sorted(value["path"] for value in expected.values()), "exact 21-file scene inventory")
    absent_outputs = check_absent_outputs(recipe)
    report = {
        "schema":"heptakernel.f10-full-caller-data-materialization-result.v1",
        "status":"ALL_21_COMPLETE_INPUTS_MATERIALIZED_NOT_INVOKED",
        "method":method_before, "capture_manifest":manifest_before, "frozen_recipe":recipe_before,
        "original_inputs_before":[receipt for row,payload,receipt in prepared],
        "original_inputs_after":sources_after, "copied_inputs_initial_readback":copies,
        "copied_inputs_complete_postread":copies_after, "exact_scene_files":sorted(actual_files),
        "file_count":21, "complete_payload_bytes":3494181,
        "source_before_after_whole_and_stat_equal":True,
        "all_original_inputs_verified_before_first_scene_write":True,
        "all_copies_complete_read_back":True, "all_21_sources_and_copies_read_after":True,
        "all_data_file_modes":"0600", "all_scene_directory_modes":"0700",
        "no_symlink_in_any_input_or_destination_path":True,
        "fresh_proof_output_and_stream_paths":absent_outputs,
        "method_manifest_recipe_complete_postreads_equal":True,
        "proof_calls":0, "observer_calls":0, "old_author_or_decoder_calls":0,
        "target_compiler_guest_calls":0, "refs_written":0,
        "stat_encoding":"nanosecond and inode/device/size fields use explicit decimal strings",
        "requires_successful_external_terminal_complete_streams_and_no_failure_marker":True
    }
    PROGRESS["phase"] = "SAVE_COMPLETE_REPORT"
    report_receipt = write_json(OUT / "materialization-report.json", report)
    absent(OUT / "failure.json")
    print(json.dumps({"status":report["status"], "file_count":21, "bytes":3494181,
                      "report":{key:report_receipt[key] for key in ("path","bytes","sha256","git_blob")},
                      "proof_calls":0, "observer_calls":0}, sort_keys=True))
    PROGRESS["phase"] = "COMPLETE"

if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        if OUT_CREATED:
            try:
                write_json(OUT / "failure.json", {
                    "schema":"heptakernel.f10-full-caller-data-materialization-failure.v1",
                    "status":"MATERIALIZATION_FAILED_DO_NOT_INVOKE_PROOF",
                    "error_type":type(error).__name__, "error":str(error),
                    "traceback":traceback.format_exc(), "progress":PROGRESS,
                    "partial_files_retained":True, "proof_calls":0, "observer_calls":0})
            except BaseException as retention_error:
                print("failure retention error: " + type(retention_error).__name__ + ": " + str(retention_error),
                      file=sys.stderr)
        traceback.print_exc()
        raise SystemExit(1)
