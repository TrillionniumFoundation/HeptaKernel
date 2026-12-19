#!/usr/bin/env python3
"""Prepare the public-wrapper checker scene using complete frozen files as data.
This new method copies 38 ordinary files and binds four host files before/after.
It never imports or evaluates a subject, parses its AST, or launches any process.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import sys
import traceback

CONTROL = Path("/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01")
SOURCE = CONTROL / "source-data"
DEST = Path("/tmp/heptakernel-8180-f10-public-wrapper-l-01")
OUTPUT = CONTROL / "data-01"
METHOD = CONTROL / "prepare-wrapper-inputs.py"
PLAN = CONTROL / "frozen-preparation-plan.json"
DATA_LIMIT = 2097152
HOST_LIMIT = 268435456
REPORT_LIMIT = 2097152
ROWS = json.loads("[{\"role\":\"source_dispatch_compose\",\"relative_path\":\"inputs/source_dispatch_compose.data\",\"identity\":{\"bytes\":76578,\"sha256\":\"a80b8148b3333bc2e927b08acc596311a6ca0a2347116744280a8d3737eb1605\",\"git_blob\":\"7dfb73ff5862e8bb52743274820b8af36625cbf5\"}},{\"role\":\"object_dispatch_compose\",\"relative_path\":\"inputs/object_dispatch_compose.data\",\"identity\":{\"bytes\":66248,\"sha256\":\"9444c830e48e076a622bdcbd810b785971d7a57b2ed89ebf6f38d47cfbd13f98\",\"git_blob\":\"dbb8d075d7c962a9d92c776471139664b527429e\"}},{\"role\":\"source_dispatch_failstop\",\"relative_path\":\"inputs/source_dispatch_failstop.data\",\"identity\":{\"bytes\":80612,\"sha256\":\"e5718cdfdb6df0fd2c9b73d6bf516552f09d34e8085e24f1d9e6c50dee8723a9\",\"git_blob\":\"ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6\"}},{\"role\":\"object_dispatch_failstop\",\"relative_path\":\"inputs/object_dispatch_failstop.data\",\"identity\":{\"bytes\":69192,\"sha256\":\"954db350a8311ec76817345e75001649ba39be9c6b6ab7b8c4483c8982dbd1ff\",\"git_blob\":\"beeeb17d391aac24371acab15c516d00fd8d48aa\"}},{\"role\":\"source_frame_content\",\"relative_path\":\"inputs/source_frame_content.data\",\"identity\":{\"bytes\":86275,\"sha256\":\"0548ed394f6ba8f11cb9d56da783ac62ffd4fb9019768c791b85bbd573e7c7d6\",\"git_blob\":\"a8d56c45715cb26af2b03441f41029177bcaabbe\"}},{\"role\":\"object_frame_content\",\"relative_path\":\"inputs/object_frame_content.data\",\"identity\":{\"bytes\":73656,\"sha256\":\"034b3bcb80f2033629b913987b9433f1a9bdb1d6b691b38bdd8485c58959f803\",\"git_blob\":\"341db744f5176e2455e7fc8ceb3647c8b29b0cc3\"}},{\"role\":\"source_idle_compensation\",\"relative_path\":\"inputs/source_idle_compensation.data\",\"identity\":{\"bytes\":8458,\"sha256\":\"8f289e0ce1631ccdff67a72a9ac2143d050bf95a2d27bbcc6bfe5eed7ddd976f\",\"git_blob\":\"8ddaf43736f244d94782661d044a41f78b887597\"}},{\"role\":\"object_idle_compensation\",\"relative_path\":\"inputs/object_idle_compensation.data\",\"identity\":{\"bytes\":7808,\"sha256\":\"9e5bae313df24b7b297d37ce744582ce88cc57b5d44c4af5985200116a1fb627\",\"git_blob\":\"1a70f5f63ad45c9970f529eaf97f74bdb68cf0b6\"}},{\"role\":\"source_reserved_compensation\",\"relative_path\":\"inputs/source_reserved_compensation.data\",\"identity\":{\"bytes\":13279,\"sha256\":\"9f51708512ce86bfd181b732d005572f21a77426f929399e809c6dbd0f5c5d42\",\"git_blob\":\"574d30f973e47ae6a3259e565b92ab99b2b45c82\"}},{\"role\":\"object_reserved_compensation\",\"relative_path\":\"inputs/object_reserved_compensation.data\",\"identity\":{\"bytes\":12280,\"sha256\":\"2424b94b99c3b8d852e2c0793ba7dbcd92e6b2c53de0c64390094159d9942ce5\",\"git_blob\":\"05c67498e3e06cdad1e5ef929b7442f60e614c0b\"}},{\"role\":\"source_restore_select\",\"relative_path\":\"inputs/source_restore_select.data\",\"identity\":{\"bytes\":84120,\"sha256\":\"2893a04b4368b7c45a1c5bd3b40f95924137d0b73f02d1c8816ea0536cf7418e\",\"git_blob\":\"c9e3482dabcacd92167bebcd34f6fc90fe4f256f\"}},{\"role\":\"object_restore_select\",\"relative_path\":\"inputs/object_restore_select.data\",\"identity\":{\"bytes\":72256,\"sha256\":\"4c91ae4ebe35c2ee13db707411412c22de08460823e2caf24cd7dcb2a663d64b\",\"git_blob\":\"c782c962869f30f7ac215d8603dff5128c61bd2d\"}},{\"role\":\"source_rollback_compose\",\"relative_path\":\"inputs/source_rollback_compose.data\",\"identity\":{\"bytes\":39522,\"sha256\":\"5ee2529be5d3daad431f88ed281aa29a7c7c56dbb563eb80133365f0d47b95e5\",\"git_blob\":\"e014856779b4f36a557de5aa940eb79acdb76fba\"}},{\"role\":\"object_rollback_compose\",\"relative_path\":\"inputs/object_rollback_compose.data\",\"identity\":{\"bytes\":33224,\"sha256\":\"8f96ace33518c072a76c9c5bb95f2b4a31fdc8198d8626ea156f7ec3538d299a\",\"git_blob\":\"d7c7e7c75b70e36e57d93a25c3463620d51559b7\"}},{\"role\":\"source_stack_bounded_dispatch\",\"relative_path\":\"inputs/source_stack_bounded_dispatch.data\",\"identity\":{\"bytes\":85613,\"sha256\":\"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5\",\"git_blob\":\"d4de068775008199b30699cd89f756220d5b8f6a\"}},{\"role\":\"object_stack_bounded_dispatch\",\"relative_path\":\"inputs/object_stack_bounded_dispatch.data\",\"identity\":{\"bytes\":73120,\"sha256\":\"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469\",\"git_blob\":\"ee8035b0ebab314f02a2bfa7f262f80721dd24bd\"}},{\"role\":\"source_terminal_dispatch\",\"relative_path\":\"inputs/source_terminal_dispatch.data\",\"identity\":{\"bytes\":79715,\"sha256\":\"c702fb9a7eefae604b333758ebaf354b396bfb2b7894c254edec19ee239f574a\",\"git_blob\":\"6b681b7140dccdf55313889c8a217e722f76010d\"}},{\"role\":\"object_terminal_dispatch\",\"relative_path\":\"inputs/object_terminal_dispatch.data\",\"identity\":{\"bytes\":68512,\"sha256\":\"87a82c6a05d293be30f5d97e506042da8336a28cf2e9c614cdb75c523756e385\",\"git_blob\":\"ac91ad196c94de40d7d221d5d9171cfc056a1ff6\"}},{\"role\":\"raw_inventory\",\"relative_path\":\"inputs/raw_inventory.data\",\"identity\":{\"bytes\":23800,\"sha256\":\"7036caa95ce511076a3fb31814c4f702d7f9aa0f11351caff10e0f89ff468c29\",\"git_blob\":\"b0a22a54a6321c16f8a6643a72cf238949fa8987\"}},{\"role\":\"raw_original\",\"relative_path\":\"inputs/raw_original.data\",\"identity\":{\"bytes\":80118,\"sha256\":\"c18cc528843f4e9e9a1766dc1695929c0e72f026db93c0abc1b9c53c08fd920f\",\"git_blob\":\"9d021f6bfe11a480bc721244ef589b9318e40e02\"}},{\"role\":\"raw_capture_source\",\"relative_path\":\"inputs/raw_capture_source.data\",\"identity\":{\"bytes\":6985,\"sha256\":\"f1332a94f896cf2710d5590d9d31a0ec9fcd08acfa3897d0ec056e0c6af35b81\",\"git_blob\":\"6ad21e6af86d37e6aaee38e122c26af3f3fc02aa\"}},{\"role\":\"raw_capture_plan\",\"relative_path\":\"inputs/raw_capture_plan.data\",\"identity\":{\"bytes\":6560,\"sha256\":\"22f6f484877c7a34f16f2848602ae57cc9bb7bd634d22afa7b11738f05e9bb86\",\"git_blob\":\"846b59e1b44a4dd4dd103fbcf8db476b26726fe0\"}},{\"role\":\"family_projection\",\"relative_path\":\"inputs/family_projection.data\",\"identity\":{\"bytes\":119640,\"sha256\":\"e3414a872819ed3fe776555b13c84b1b0f5fba8e253fedba5724740715339ea7\",\"git_blob\":\"faacb240cce40ffb7aee4d7d727dc958098e69a5\"}},{\"role\":\"family_original\",\"relative_path\":\"inputs/family_original.data\",\"identity\":{\"bytes\":8624,\"sha256\":\"a424c348c6160e0ff24d33accab7b271a5995a86b1153b984371ef771647c5a0\",\"git_blob\":\"bdb01e0926e46b4d40fc256829130b453377fd3f\"}},{\"role\":\"object_table\",\"relative_path\":\"inputs/object_table.data\",\"identity\":{\"bytes\":21708,\"sha256\":\"c00ca016fc1f6b075527bb4e79559b6ba5f0894c10e1076b4f8ca45f8503b6d9\",\"git_blob\":\"3048d8cf6c03fa19575f60bb1dedd97a39c1383e\"}},{\"role\":\"family_inventory\",\"relative_path\":\"inputs/family_inventory.data\",\"identity\":{\"bytes\":71822,\"sha256\":\"770e50b59dd5fe308fc37e524f7a87f2dc1930f05e15da7157cac4bfaaa8b00f\",\"git_blob\":\"2d42c34b71ddc533a0977841dd1bdee266e5dad2\"}},{\"role\":\"compiler_template\",\"relative_path\":\"inputs/compiler_template.data\",\"identity\":{\"bytes\":115113,\"sha256\":\"2d9f296dacb0bcfbfcb99506b2e1bfaa65a83fe28028cc7341c3a03143281a45\",\"git_blob\":\"2d0d0f8cb1bedef924f623536ec57daafed2c399\"}},{\"role\":\"compiler_numeric\",\"relative_path\":\"inputs/compiler_numeric.data\",\"identity\":{\"bytes\":126005,\"sha256\":\"78ab5a68a62a21fb2a8a7f17af3aab13b461280591c7343ff910acd6d95d0ad0\",\"git_blob\":\"ac9ed0467044f9dd9e762fb4f263f1d51d7a9aac\"}},{\"role\":\"compiler_candidate\",\"relative_path\":\"inputs/compiler_candidate.data\",\"identity\":{\"bytes\":570742,\"sha256\":\"42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715\",\"git_blob\":\"6fc7d083902a2a5aafd9a3cd8c68bb4fff9d593b\"}},{\"role\":\"compiler_link_input\",\"relative_path\":\"inputs/compiler_link_input.data\",\"identity\":{\"bytes\":570753,\"sha256\":\"b6dff397065cd77b8bcf7c517e4a10355ccc4fa63931cca1c4d13b8bbcb5201f\",\"git_blob\":\"0c525556710436dc2dfe460872f3979defa50867\"}},{\"role\":\"construction_receipt\",\"relative_path\":\"inputs/construction_receipt.data\",\"identity\":{\"bytes\":13564,\"sha256\":\"d421786abc14e97c054c2cce3f8e2fc3bda001762dd90f286c7c73d1cb9b4ca9\",\"git_blob\":\"f2ad09eef5195f566cc898394b669348a2cfc5a8\"}},{\"role\":\"compiler_build_report\",\"relative_path\":\"inputs/compiler_build_report.data\",\"identity\":{\"bytes\":4363,\"sha256\":\"85c88ac72d38d33cfdd7f52d3ac8d214994ad3a113a555a2e0ed3848c4094917\",\"git_blob\":\"3f9f2baba431bafe33462daa944a4ab7399954fa\"}},{\"role\":\"compiler_build_original\",\"relative_path\":\"inputs/compiler_build_original.data\",\"identity\":{\"bytes\":9897,\"sha256\":\"36ad0c8fae541698af0e149b75045aa73858dfd4d2713841a45ecd341a33e777\",\"git_blob\":\"99bbcd0a74d4435cb5aeeea6f143a5099862cb2b\"}},{\"role\":\"compiler_build_spec\",\"relative_path\":\"inputs/compiler_build_spec.data\",\"identity\":{\"bytes\":711,\"sha256\":\"1d8435f5ac9c130d154738f129e73362234f2419d72b6bbd75eaa499077d48b2\",\"git_blob\":\"729611f94fe9e015210f99949eed0ff493baa7f2\"}},{\"role\":\"lowering_evidence\",\"relative_path\":\"inputs/lowering_evidence.data\",\"identity\":{\"bytes\":80043,\"sha256\":\"65efe4d66e782b57d3c04baa24ad1a83dfe246e20b689eac24cef0945a63e2bd\",\"git_blob\":\"2486ad224dbd18bd89c19eb5ebfcae5ed879bd3e\"}},{\"role\":\"wrapper_checker\",\"relative_path\":\"check-public-wrapper-data.py\",\"identity\":{\"bytes\":76938,\"sha256\":\"b5833b0c86c593658ac5b1b600b22cdf6fd6cf2debd94f8e5c9d52268e2ba0be\",\"git_blob\":\"dfa4412b1e30f847a93d912b14782d20d5359a98\"}},{\"role\":\"wrapper_manifest\",\"relative_path\":\"manifest.json\",\"identity\":{\"bytes\":31885,\"sha256\":\"cca80d40265a1b2a319d6403f4954cfca6e5e7c2b8aabe4b9981d657d271ef9c\",\"git_blob\":\"4b322a3728c30526d63675f6f231b30e83e99ad0\"}},{\"role\":\"wrapper_recipe\",\"relative_path\":\"frozen-wrapper-recipe.json\",\"identity\":{\"bytes\":22114,\"sha256\":\"9310196efdc3deec2552c8ea570cec525c8b18a55d3c4d508cc80ba87d65f866\",\"git_blob\":\"6b70c22a8581c3b32a9d1537037f7060f4d8c9d3\"}}]")
HOSTS = json.loads("[{\"role\":\"host_python\",\"path\":\"/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12\",\"identity\":{\"bytes\":13363368,\"sha256\":\"ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796\",\"git_blob\":\"fc1b02c448b9d7b4e425bb1b33437054a674e437\"}},{\"role\":\"host_bash\",\"path\":\"/bin/bash\",\"identity\":{\"bytes\":1298416,\"sha256\":\"223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f\",\"git_blob\":\"f486ce392509734fbb14849290d2e397c380ff54\"}},{\"role\":\"host_env\",\"path\":\"/usr/bin/env\",\"identity\":{\"bytes\":56144,\"sha256\":\"eb1c64bbc9908afcdf8cb48524f17112d8dd76a249f80dee2f01da14747b3b6e\",\"git_blob\":\"d97167b4c29f88b4597b7963b341b71323c0c9df\"}},{\"role\":\"host_timeout\",\"path\":\"/usr/bin/timeout\",\"identity\":{\"bytes\":47984,\"sha256\":\"6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1\",\"git_blob\":\"f64c5721a60b5061d44f90afadba5b554e6f5b56\"}}]")
COPY_COUNT = 38
COPY_BYTES = 2991853
SCOPE = {"source_AST_calls": 0, "wrapper_checker_calls": 0, "old_preparer_calls": 0,
         "old_decoder_or_author_calls": 0, "subprocess_calls": 0, "compiler_calls": 0,
         "HIA_calls": 0, "target_CPU_or_emulator_calls": 0, "target_calls": 0,
         "native_owner_or_loader_calls": 0, "guest_calls": 0, "ref_writes": 0}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def pairs(items):
    out = {}
    for key, value in items:
        need(key not in out, "duplicate JSON key")
        out[key] = value
    return out

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def stable(st):
    return {name: str(getattr(st, attr)) for name, attr in [
        ("dev", "st_dev"), ("ino", "st_ino"), ("nlink", "st_nlink"),
        ("mode", "st_mode"), ("size", "st_size"),
        ("mtime_ns", "st_mtime_ns"), ("ctime_ns", "st_ctime_ns")]}

def no_symlinks(path):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "ordinary absolute path")
    for part in [path, *path.parents]:
        st = os.lstat(part)
        need(not stat.S_ISLNK(st.st_mode), "symlink in private/canonical path: " + str(part))

def absent(path):
    need(not os.path.lexists(path), "fresh path already exists: " + str(path))

def read_data(path, pin=None):
    path = Path(path)
    no_symlinks(path)
    initial = os.lstat(path)
    need(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and
         stat.S_IMODE(initial.st_mode) == 0o600 and 0 <= initial.st_size <= DATA_LIMIT,
         "ordinary bounded data before open")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stable(initial) == stable(before), "data descriptor matches pre-open inode")
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             stat.S_IMODE(before.st_mode) == 0o600 and 0 <= before.st_size <= DATA_LIMIT,
             "bounded private single-link 0600 input: " + str(path))
        chunks = []
        count = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            count += len(block)
            need(count <= DATA_LIMIT, "data read bound")
            chunks.append(block)
        raw = b"".join(chunks)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    final = os.lstat(path)
    need(stable(before) == stable(after) == stable(final) and len(raw) == before.st_size,
         "stable complete data read: " + str(path))
    got = identity(raw)
    if pin is not None:
        need(got == pin, "whole data identity: " + str(path))
    return raw, {"path": str(path), "identity": got, "stat": stable(final), "mode": "0600"}

def read_host(role, invocation_path):
    # Invocation aliases may exist in a runtime installation. Record and pin the
    # resolved ordinary file; private inputs themselves never allow aliases.
    declared = Path(invocation_path)
    canonical = declared.resolve(strict=True)
    no_symlinks(canonical)
    initial = os.lstat(canonical)
    need(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and
         0 < initial.st_size <= HOST_LIMIT, "ordinary bounded host file before open")
    fd = os.open(canonical, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stable(initial) == stable(before), "host descriptor matches pre-open inode")
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             0 < before.st_size <= HOST_LIMIT and stat.S_IMODE(before.st_mode) & 0o111,
             "bounded ordinary host executable metadata")
        sha = hashlib.sha256()
        git = hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        count = 0
        while True:
            block = os.read(fd, 1048576)
            if not block:
                break
            count += len(block)
            need(count <= HOST_LIMIT, "host stream bound")
            sha.update(block)
            git.update(block)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    final = os.lstat(canonical)
    need(declared.resolve(strict=True) == canonical and
         stable(before) == stable(after) == stable(final) and count == before.st_size,
         "stable full host-file metadata: " + role)
    return {"role": role, "invocation_path": invocation_path, "resolved_path": str(canonical),
            "identity": {"bytes": count, "sha256": sha.hexdigest(), "git_blob": git.hexdigest()},
            "stat": stable(final), "invoked": False,
            "invocation_alias_observed": str(canonical) != invocation_path}

def write_data(path, raw):
    need(type(raw) is bytes and len(raw) <= DATA_LIMIT, "bounded output bytes")
    no_symlinks(Path(path).parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    copied, receipt = read_data(path, identity(raw))
    need(copied == raw, "complete copied data readback")
    return receipt

def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    need(len(raw) <= REPORT_LIMIT, "preparation report bound")
    return write_data(path, raw)

def inventory(root):
    no_symlinks(root)
    out = []
    for parent, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            child = Path(parent) / name
            st = os.lstat(child)
            need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode), "ordinary input directory")
        for name in files:
            child = Path(parent) / name
            out.append(str(child.relative_to(root)))
    return sorted(out)

def reread_data(rows):
    out = []
    for path, original in rows:
        try:
            _, after = read_data(path, original["identity"])
            out.append({"path": str(path), "before": original, "after": after,
                        "equal": original == after})
        except BaseException as exc:
            out.append({"path": str(path), "before": original, "equal": False,
                        "error": str(exc)})
    return out


def strict_json(raw, label):
    need(type(raw) is bytes, "JSON bytes: " + label)
    return json.loads(raw.decode("ascii"), object_pairs_hook=pairs,
                      parse_float=lambda value: need(False, "fractional metadata: " + label),
                      parse_constant=lambda value: need(False, "nonfinite metadata: " + label))

def identity_fields(value):
    need(type(value) is dict, "identity envelope")
    result = {key: value[key] for key in ("bytes", "sha256", "git_blob")}
    need(type(result["bytes"]) is int and result["bytes"] >= 0, "integer byte count")
    for key, size in (("sha256", 64), ("git_blob", 40)):
        v = result[key]
        need(type(v) is str and len(v) == size and
             all(c in "0123456789abcdef" for c in v), "complete lowercase digest")
    return result

def copied_pin(role):
    matches = [row["identity"] for row in ROWS if row["role"] == role]
    need(len(matches) == 1, "one fixed copied role: " + role)
    return matches[0]

def validate_future_bundle(snapshots):
    contents = {row["role"]: raw for row, raw, _ in snapshots}
    need(len(contents) == COPY_COUNT, "distinct full copy roles")
    manifest = strict_json(contents["wrapper_manifest"], "wrapper manifest")
    recipe = strict_json(contents["wrapper_recipe"], "wrapper frozen recipe")
    need(manifest["schema"] == "heptakernel.fixed-public-wrapper-data-manifest.v1" and
         manifest["root"] == str(DEST), "fixed future wrapper manifest")
    need(manifest["method"] == copied_pin("wrapper_checker"), "future method complete identity")
    projected = [{"role": r["role"], "relative_path": r["relative_path"], "identity": r["identity"]}
                 for r in manifest["inputs"]]
    need(projected == ROWS[:35] and manifest["hosts"] == HOSTS,
         "all thirty-five future inputs and four complete host pins")
    need(recipe["schema"] == "heptakernel.fixed-public-wrapper-data-recipe.v1" and
         recipe["root"] == str(DEST), "fixed future wrapper recipe")
    need(identity_fields(recipe["method"]) == copied_pin("wrapper_checker") and
         identity_fields(recipe["manifest"]) == copied_pin("wrapper_manifest"),
         "future recipe binds complete checker and manifest")
    projected_recipe = [{"role": r["role"], "relative_path": r["relative_path"], "identity": r["identity"]}
                        for r in recipe["fixed_inputs"]]
    need(projected_recipe == ROWS[:35] and recipe["input_files"] == 35 and
         recipe["input_bytes"] == 2860916 and recipe["whole_before_and_after_reads"] == 41 and
         recipe["host_pins"] == HOSTS, "future complete read budget and pins")
    need(recipe["call_budget"] == {
         "new_method_process": 1, "analyze": 1, "finite_predicate_controls": 3,
         "old_decoder_or_author": 0, "compiler_or_constructor": 0,
         "target_or_CPU_emulator": 0, "guest_or_owner_or_loader": 0, "ref_writes": 0},
         "future single static observation budget is unchanged")
    need(manifest["outputs"] == {
         "directory": "data-01", "result": "wrapper-data-result.json", "failure": "failure.json"},
         "future output names")
    return {"method": copied_pin("wrapper_checker"), "manifest": copied_pin("wrapper_manifest"),
            "recipe": copied_pin("wrapper_recipe"), "fixed_role_inputs": 35,
            "fixed_role_bytes": 2860916, "future_current_before_and_after_reads": 41,
            "future_full_analysis_calls_if_separately_gated": 1,
            "future_local_predicate_controls_if_separately_gated": 3,
            "wrapper_source_was_only_read_as_bytes": True,
            "subject_AST_or_import_or_checker_calls": 0}

def fresh_checker_paths():
    paths = [DEST / "data-01", DEST / "admission-failure.json",
             DEST / "wrapper-01.stdout", DEST / "wrapper-01.stderr"]
    for path in paths:
        absent(path)
    return [{"path": str(path), "absent": True} for path in paths]

def bound_host(row):
    observed = read_host(row["role"], row["path"])
    need(observed["identity"] == row["identity"], "fixed whole host pin: " + row["role"])
    observed["invoked_field_scope"] = (
        "No subprocess or exec of this host file is issued by this preparation program. "
        "The frozen outer command starts the current Python interpreter and its shell/env/timeout; "
        "those startup operations are not represented as subject or target executions.")
    return observed

def reread_hosts(before):
    out = []
    for original in before:
        try:
            rows = [row for row in HOSTS if row["role"] == original["role"]]
            need(len(rows) == 1, "unique host afterread role")
            after = bound_host(rows[0])
            out.append({"role": original["role"], "before": original, "after": after,
                        "equal": original == after})
        except BaseException as exc:
            out.append({"role": original["role"], "before": original,
                        "equal": False, "error": str(exc)})
    return out

READS = []
COPIES = []
HOST_BEFORE = []
OUTPUT_CREATED = False

def main():
    global OUTPUT_CREATED
    need(sys.implementation.name == "cpython" and sys.platform == "linux",
         "fixed CPython/Linux data-only preparation")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
         not sys.flags.optimize and __debug__, "isolated no-site no-bytecode interpreter")
    need(os.environ.get("PATH") == "" and os.environ.get("LC_ALL") == "C" and
         os.environ.get("TZ") == "UTC", "clear-environment preparation recipe")
    need(Path(sys.executable).resolve(strict=True) == Path(HOSTS[0]["path"]).resolve(strict=True),
         "fixed Python interpreter path")
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4194304, 4194304))
    resource.setrlimit(resource.RLIMIT_CPU, (50, 55))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-sha256", required=True)
    args = parser.parse_args()
    need(len(args.self_sha256) == 64 and
         all(c in "0123456789abcdef" for c in args.self_sha256), "complete source digest")
    need(Path(__file__) == METHOD, "fixed new preparation source path")
    raw_method, source_receipt = read_data(METHOD)
    READS.append((METHOD, source_receipt))
    need(source_receipt["identity"]["sha256"] == args.self_sha256,
         "preparation source SHA from frozen outer recipe")
    raw_plan, plan_receipt = read_data(PLAN)
    READS.append((PLAN, plan_receipt))
    plan = strict_json(raw_plan, "new preparation plan")
    need(plan["schema"] == "heptakernel.public-wrapper-static-preparation-plan.v1",
         "new preparation plan schema")
    need(plan["method"]["identity"] == identity(raw_method), "full new preparation identity")
    need(plan["copy_files"] == ROWS and plan["host_pins"] == HOSTS,
         "all thirty-eight fixed copy pins and four host pins")
    need(plan["source_root"] == str(SOURCE) and plan["destination_root"] == str(DEST) and
         plan["report_root"] == str(OUTPUT) and plan["fixed_local_method"] == str(METHOD) and
         plan["fixed_local_plan"] == str(PLAN), "all fixed new scene paths")
    need(plan["scope"] == SCOPE and plan["checker_or_AST_call_authorized"] is False,
         "strict copy-only scope")
    need(len(ROWS) == COPY_COUNT == 38 and len({r["role"] for r in ROWS}) == COPY_COUNT and
         sum(r["identity"]["bytes"] for r in ROWS) == COPY_BYTES == 2991853,
         "thirty-eight full fixed data files")
    need(len(HOSTS) == 4 and len({r["role"] for r in HOSTS}) == 4, "four distinct fixed hosts")
    expected_paths = sorted(row["relative_path"] for row in ROWS)
    need(len(set(expected_paths)) == COPY_COUNT and inventory(SOURCE) == expected_paths,
         "complete ordinary source staging inventory")
    for row in ROWS:
        rel = Path(row["relative_path"])
        need(not rel.is_absolute() and ".." not in rel.parts and
             str(rel) == row["relative_path"], "ordinary fixed relative path")
    for directory in (CONTROL, SOURCE, SOURCE / "inputs"):
        no_symlinks(directory)
        st = os.lstat(directory)
        need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700,
             "private source/control directory")
    absent(DEST)
    no_symlinks(DEST.parent)
    absent(OUTPUT)
    before_fresh = fresh_checker_paths()
    os.mkdir(OUTPUT, 0o700)
    OUTPUT_CREATED = True

    snapshots = []
    for row in ROWS:
        path = SOURCE / row["relative_path"]
        raw, receipt = read_data(path, row["identity"])
        READS.append((path, receipt))
        snapshots.append((row, raw, receipt))
    future_binding = validate_future_bundle(snapshots)
    for row in HOSTS:
        HOST_BEFORE.append(bound_host(row))
    need(len(snapshots) == 38 and len(READS) == 40 and len(HOST_BEFORE) == 4,
         "all originals/control/hosts before first target write")

    os.mkdir(DEST, 0o700)
    os.mkdir(DEST / "inputs", 0o700)
    for row, raw, original in snapshots:
        target = DEST / row["relative_path"]
        copied = write_data(target, raw)
        need(copied["identity"] == original["identity"], "copy equals complete source")
        COPIES.append((target, copied))
    need(inventory(DEST) == expected_paths, "complete thirty-eight destination files")
    for directory in (DEST, DEST / "inputs"):
        st = os.lstat(directory)
        need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700,
             "new destination directories remain 0700")
    after_copy_fresh = fresh_checker_paths()
    source_after = reread_data(READS)
    destination_after = reread_data(COPIES)
    host_after = reread_hosts(HOST_BEFORE)
    need(len(source_after) == 40 and all(r["equal"] for r in source_after),
         "all forty source/control whole stable afterreads")
    need(len(destination_after) == 38 and all(r["equal"] for r in destination_after),
         "all thirty-eight copied whole stable afterreads")
    need(len(host_after) == 4 and all(r["equal"] for r in host_after),
         "four complete pinned host afterreads")
    need(inventory(DEST) == expected_paths, "final exact destination inventory")
    final_fresh = fresh_checker_paths()
    report = {
        "schema": "heptakernel.public-wrapper-static-preparation-result.v1",
        "status": "THIRTY_EIGHT_FIXED_FILES_PREPARED_NO_AST_OR_CHECKER_CALL",
        "method": source_receipt, "plan": plan_receipt,
        "source_root": str(SOURCE), "destination_root": str(DEST),
        "copy_files": ROWS, "copied_file_count": 38, "copied_file_bytes": 2991853,
        "all_originals_and_hosts_verified_before_first_destination_write": True,
        "private_file_mode": "0600", "private_directory_mode": "0700",
        "private_paths_nonsymlink": True, "private_files_single_link": True,
        "stable_stat_excludes_atime": True,
        "source_initial": [r for _, _, r in snapshots],
        "destination_initial": [r for _, r in COPIES],
        "source_and_control_complete_afterreads": source_after,
        "destination_complete_afterreads": destination_after,
        "four_hosts_before": HOST_BEFORE, "four_host_complete_afterreads": host_after,
        "future_wrapper_binding": future_binding,
        "future_checker_paths_before_copy": before_fresh,
        "future_checker_paths_after_copy": after_copy_fresh,
        "future_checker_paths_final": final_fresh,
        "all_82_whole_afterreads_equal": True,
        "new_preparation_process_calls": 1, "scope": SCOPE,
        "first_wrapper_checker_requires_separate_ROOT_gate": True,
        "nine_wrapper_and_seven_private_body_qualification_changed": False,
        "requires_successful_external_terminal_and_complete_streams": True,
    }
    receipt = write_json(OUTPUT / "preparation.json", report)
    print(json.dumps({
        "schema": report["schema"], "status": report["status"],
        "copy_files": 38, "copy_bytes": 2991853, "source_control_afterreads": 40,
        "destination_afterreads": 38, "host_afterreads": 4,
        "all_82_whole_afterreads_equal": True, "source_AST_calls": 0,
        "wrapper_checker_calls": 0, "report": receipt["identity"]
    }, sort_keys=True))

if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:
        failure = {
            "schema": "heptakernel.public-wrapper-static-preparation-failure.v1",
            "status": "FAILED_NO_RETRY",
            "first_error": "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)),
            "available_source_control_afterreads": reread_data(READS),
            "available_copied_afterreads": reread_data(COPIES),
            "host_before": HOST_BEFORE, "available_host_afterreads": reread_hosts(HOST_BEFORE),
            "partial_destination_preserved": os.path.lexists(DEST),
            "scope": SCOPE, "automatic_retries": 0,
        }
        if OUTPUT_CREATED:
            try:
                write_json(OUTPUT / "failure.json", failure)
            except BaseException as retention:
                sys.stderr.write("Failure retention also failed: " + str(retention) + "\n")
        sys.stderr.write(json.dumps(failure, sort_keys=True) + "\n")
        sys.exit(1)
