#!/usr/bin/python3
"""Archive only the existing jhash2 native delta; no executable subject calls."""
import base64, gzip, hashlib, io, json, os, stat, struct, tarfile, zlib
from pathlib import Path
TASK = Path("/tmp/heptakernel-jhash2-native-8180-01")
SEAL = Path("/tmp/heptakernel-jhash2-native-seal-8180-01")
CAP, MEMBER_CAP, RESERVE = 128 << 20, 64 << 20, 4 << 20
OUTPUTS = {"original-native.tar.gz", "original-native.tar.gz.b64", "archive-manifest.json", "custody.json"}
SEAL_INPUTS = {"seal_native.py", "root-original-native-execution.json", "linked-byte-review.json", "linked-data-execution.json", "data-controller-history.json", "jhash2-checked-native.b64"}

def need(ok, why):
    if not ok:
        raise RuntimeError(why)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def stable(path):
    path = Path(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "not unique ordinary file: " + str(path))
    need(path.resolve(strict=True) == path and before.st_size <= MEMBER_CAP, "path/size: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    attrs = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    need(all(getattr(before, k) == getattr(after, k) for k in attrs) and len(raw) == before.st_size, "unstable read: " + str(path))
    row = dict(identity(raw), path=str(path), canonical_path=str(path), mode=stat.S_IMODE(before.st_mode), device=before.st_dev, inode=before.st_ino)
    return row, raw

def inventory(root):
    need(root.resolve(strict=True) == root and root.is_dir() and not root.is_symlink(), "noncanonical root")
    result = {}
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        if stat.S_ISDIR(st.st_mode):
            need(not path.is_symlink() and path.resolve(strict=True) == path, "directory alias")
        else:
            row, _ = stable(path)
            result[path.relative_to(root).as_posix()] = row
    return result

def triple(row):
    return {k: row[k] for k in ("bytes", "sha256", "git_blob")}

def same(actual, expected, why):
    need(actual == expected, why)

def total(*inventories):
    return sum(row["bytes"] for inv in inventories for row in inv.values())

def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def write_new(path, raw):
    need(not path.exists() and not path.is_symlink(), "output already exists: " + str(path))
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    row, readback = stable(path)
    same(readback, raw, "output full readback")
    return row

def main():
    os.umask(0o077)
    need(all(not (SEAL / name).exists() for name in OUTPUTS), "custody outputs not fresh")
    request_row, request_raw = stable(TASK / "native-request.json")
    need(request_row["git_blob"] == "821eaa9e2046b09b621d31e46aadef0c49f3452c", "frozen native request")
    req = json.loads(request_raw)
    roots = {name: Path(path) for name, path in req["charged_roots"].items()}
    need(roots["task"] == TASK and set(roots) == {"task","original_compile","compile_seal","qualification_recovery"}, "exact prior roots")
    roots["native_seal"] = SEAL
    need(all(a == b or (a not in b.parents and b not in a.parents) for a in roots.values() for b in roots.values()), "disjoint roots")
    inventories = {label: inventory(root) for label, root in roots.items()}
    task_before, seal_before = inventories["task"], inventories["native_seal"]
    same(set(seal_before), SEAL_INPUTS, "exact six sealing inputs")
    preflight_row, preflight_raw = stable(TASK / "native-preflight.json")
    need(preflight_row["git_blob"] == "be7c43b3fe1eaa986330e6d46eb01b3c28ad47a0", "original native preflight")
    pre = json.loads(preflight_raw)
    tools = {}
    for expected in req["host_executables_and_helpers"]:
        path = Path(expected["requested"]).resolve(strict=True)
        need(str(path) == expected["path"], "tool requested resolution")
        row, _ = stable(path)
        same(triple(row), triple(expected), "full host/helper byte identity")
        need(row["mode"] == expected["mode"], "tool/helper original mode")
        tools[str(path)] = row
    need(len(tools) == 8, "six executables and two helpers")
    whole_before = {}
    for inv in inventories.values():
        for row in inv.values():
            if row["path"] in whole_before:
                same(row, whole_before[row["path"]], "same path identity")
            whole_before[row["path"]] = row
    for path, row in tools.items():
        if path in whole_before:
            same(row, whole_before[path], "same physical helper")
        whole_before[path] = row
    for path, wanted in pre["inventory_before_this_receipt"].items():
        actual = whole_before.get(path)
        need(actual is not None, "original native input missing")
        same(triple(actual), triple(wanted), "complete original input bytes: " + path)
        need(actual["mode"] == wanted["mode"], "original input mode: " + path)
    need(len(pre["inventory_before_this_receipt"]) == 130, "all 130 original physical inputs")
    for label, key, count in (("original_compile","original_compile_inventory",42),("compile_seal","sealed_compile_inventory",13),("qualification_recovery","qualification_recovery_inventory",59)):
        expected = {row["path"]: row for row in req[key]}
        same(set(inventories[label]), set(expected), "whole original root members: " + label)
        need(len(expected) == count, "original root count")
        for name, wanted in expected.items():
            same(triple(inventories[label][name]), triple(wanted), "whole original root bytes")
            need(inventories[label][name]["mode"] == wanted["mode"], "whole original root modes")
    qualification = inventory(roots["qualification_recovery"] / "original49")
    _, qraw = stable(roots["original_compile"] / "inputs/original49-reference.json")
    same(identity(qraw), req["original49_reference"], "original49 reference bytes")
    qref = json.loads(qraw)
    need(len(qualification) == 49 and sum(x["bytes"] for x in qualification.values()) == 9995714, "49 recovered qualifications")
    for wanted in qref["files"]:
        actual = qualification[wanted["path"]]
        same(triple(actual), triple(wanted), "49 qualification complete byte identity")
        need(actual["mode"] == wanted["mode"], "49 qualification mode")
    expected_task = {row["path"] for row in req["native_plan_files"]} | {"native-request.json", "native-preflight.py", "native-preflight.json"}
    output_names = {"gcc-build.stdout","gcc-build.stderr","native.stdout","native.stderr","jhash2-checked-native","report.json"}
    same(set(task_before), expected_task | {"native-01/" + n for n in output_names}, "exact 17-file native scene")
    need(len(task_before) == 17, "17 original native files")
    report_row, report_raw = stable(TASK / "native-01/report.json")
    need(report_row["git_blob"] == "f2431fab13843d04b8454d4bba6ea2f663c42ee4", "original ROOT native report")
    report = json.loads(report_raw)
    need(report["status"] == "NATIVE_JHASH2_CHECKED_SEMANTICS_PASS", "original native result")
    need([r["label"] for r in report["commands"]] == ["gcc-build","native"], "exact two original commands")
    for row in report["commands"]:
        need(row["exit_code"] == 0 and row["cleanup"]["closed"] is True and not row["cleanup"]["signals"] and not row["cleanup"]["reaped"], "original command terminal/closure")
        for stream in ("stdout","stderr"):
            _, raw = stable(TASK / ("native-01/" + row["label"] + "." + stream))
            same(identity(raw), row[stream], "whole original command stream")
            if stream == "stderr" or row["label"] == "gcc-build":
                need(raw == b"", "original empty stream")
    need(report["final_cleanup"]["closed"] is True and not report["final_cleanup"]["signals"] and not report["final_cleanup"]["reaped"], "final original closure")
    _, expected_stdout = stable(TASK / "source/validation/linux-jhash2-checked-source-8180/fixture/expected-native.stdout")
    _, observed_stdout = stable(TASK / "native-01/native.stdout")
    same(observed_stdout, expected_stdout, "whole 126680-byte original native stdout")
    need(len(observed_stdout) == 126680, "expected output length")
    same(json.loads(observed_stdout.rsplit(b"\n",2)[-2]), req["expected"], "final original result summary")
    same(report["result"], req["expected"], "report summary")
    native_row, native_raw = stable(TASK / "native-01/jhash2-checked-native")
    need(native_row["git_blob"] == "089e5b677e40c611e9ac0eeeddb11946d1228ee2" and native_row["bytes"] == 29888, "original native executable")
    same(triple(native_row), report["native"], "report native identity")
    _, native_b64 = stable(SEAL / "jhash2-checked-native.b64")
    same(native_b64, base64.b64encode(native_raw) + b"\n", "complete canonical native B64 inverse")
    linked_row, linked_raw = stable(SEAL / "linked-byte-review.json")
    need(linked_row["git_blob"] == "dcfcf22d0993e23ecd3d2398d7495c8e601ef82e", "complete linked report")
    linked = json.loads(linked_raw)
    same(linked["native"], report["native"], "saved linked actual native")
    same(linked["object"], report["object"], "saved linked original object")
    same(linked["whole_HIA_text"], report["canonical_object"]["text"], "all 7073 HIA text bytes")
    same(linked["complete_metadata"], report["canonical_object"]["metadata"], "all 352 metadata bytes")
    need(linked["status"] == "COMPLETE_LINKED_TEXT_AND_METADATA_PASS" and linked["nonexecutable_stack"] is True, "linked gates")
    need(seal_before["root-original-native-execution.json"]["git_blob"] == "f6733ba4fde5564dde5adc2358e957e0c84cb3d4", "original ROOT terminal receipt")
    members, source_raws = [], {}
    for label, root, inv in (("native", TASK, task_before), ("sealing", SEAL, seal_before)):
        for relative, expected in sorted(inv.items()):
            row, raw = stable(root / relative)
            same(row, expected, "archive input reread")
            name = label + "/" + relative
            members.append(dict(path=name, original_path=row["path"], mode=row["mode"], **triple(row)))
            source_raws[name] = raw
    need(len(members) == 23 and len(members) <= 96, "23 native-delta archive members")
    physical_before = sum(row["bytes"] for row in whole_before.values())
    predicted_tar = sum(512 + ((r["bytes"] + 511) // 512) * 512 for r in members) + 10240
    need(predicted_tar <= MEMBER_CAP and physical_before + 4 * predicted_tar + RESERVE <= CAP, "pre-archive whole inventory reserve")
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for row in members:
            info = tarfile.TarInfo(row["path"])
            info.size, info.mode = row["bytes"], row["mode"]
            info.mtime = info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(source_raws[row["path"]]))
    tar_raw = tar_buffer.getvalue()
    need(len(tar_raw) <= predicted_tar, "TAR predicted maximum")
    gzip_buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=gzip_buffer, mode="wb", filename="", mtime=0, compresslevel=9) as archive:
        archive.write(tar_raw)
    gzip_raw = gzip_buffer.getvalue()
    b64_raw = base64.b64encode(gzip_raw) + b"\n"
    manifest = {"schema": "heptakernel.jhash2-original-native-delta-archive.v1", "status": "COMPLETE_ORIGINAL_NATIVE_DELTA_BYTES", "members": members, "member_count": len(members), "member_payload_bytes": sum(r["bytes"] for r in members), "tar": identity(tar_raw), "gzip": identity(gzip_raw), "base64": identity(b64_raw), "format": "files-only USTAR, original modes, zero uid/gid/mtime, gzip mtime zero", "prior_complete_compile_custody": req["complete_compile_custody_ready"], "original_qualification49": {"reference": req["original49_reference"], "recovery_receipt": triple(req["qualification_recovery_report"]), "full_current_bytes_and_modes_checked": True, "archived_again": False}, "original_native_report": triple(report_row), "complete_linked_byte_review": triple(linked_row), "original_subject_calls": {"GCC": 1, "native": 1}, "new_subject_calls": 0}
    manifest_raw = encode(manifest)
    pending = len(gzip_raw) + len(b64_raw) + len(manifest_raw)
    need(physical_before + pending + len(tar_raw) + RESERVE <= CAP, "archive/transport/TAR whole budget")
    out_rows = {}
    for name, raw in (("original-native.tar.gz", gzip_raw), ("original-native.tar.gz.b64", b64_raw), ("archive-manifest.json", manifest_raw)):
        out_rows[name] = write_new(SEAL / name, raw)
    _, disk_gzip = stable(SEAL / "original-native.tar.gz")
    _, disk_b64 = stable(SEAL / "original-native.tar.gz.b64")
    same(base64.b64decode(disk_b64[:-1], validate=True), disk_gzip, "B64 inverse")
    same(disk_b64, base64.b64encode(disk_gzip) + b"\n", "canonical B64")
    decoded_tar = gzip.decompress(disk_gzip)
    same(decoded_tar, tar_raw, "complete Gzip inverse")
    crc, size = struct.unpack("<II", disk_gzip[-8:])
    need(crc == (zlib.crc32(tar_raw) & 0xffffffff) and size == (len(tar_raw) & 0xffffffff), "Gzip CRC and ISIZE")
    with tarfile.open(fileobj=io.BytesIO(decoded_tar), mode="r:") as archive:
        actual_members = archive.getmembers()
        same([m.name for m in actual_members], [r["path"] for r in members], "complete TAR order/set")
        for member, expected in zip(actual_members, members):
            need(member.isfile() and not member.pax_headers and member.uid == member.gid == member.mtime == 0, "ordinary USTAR header")
            need(member.mode == expected["mode"] and member.size == expected["bytes"], "member mode/size")
            raw = archive.extractfile(member).read()
            same(raw, source_raws[member.name], "whole original archive member")
            same(identity(raw), triple(expected), "archive member three identities")
            header = decoded_tar[member.offset:member.offset+512]
            need(header[257:265] == b"ustar\0" + b"00", "USTAR magic")
            stored_sum = int(header[148:156].rstrip(b"\0 ") or b"0", 8)
            need(sum(header[:148]) + 8 * 32 + sum(header[156:]) == stored_sum, "TAR header checksum")
        end = actual_members[-1].offset_data + ((actual_members[-1].size + 511) // 512) * 512
        need(len(decoded_tar) - end >= 1024 and set(decoded_tar[end:]) <= {0}, "complete zero TAR end")
    for label, before in inventories.items():
        if label != "native_seal":
            same(inventory(roots[label]), before, "whole original root stable postcheck: " + label)
    for path, before in tools.items():
        same(stable(Path(path))[0], before, "full host/helper stable postcheck")
    seal_after = inventory(SEAL)
    same(set(seal_after), SEAL_INPUTS | (OUTPUTS - {"custody.json"}), "exact new seal outputs")
    for name, before in seal_before.items():
        same(seal_after[name], before, "seal input stable postcheck")
    whole_after = {path: row for path, row in whole_before.items() if not Path(path).is_relative_to(SEAL)}
    for row in seal_after.values():
        whole_after[row["path"]] = row
    physical_after = sum(row["bytes"] for row in whole_after.values())
    custody = {"schema": "heptakernel.jhash2-native-delta-custody.v1", "status": "COMPLETE_ORIGINAL_NATIVE_DELTA_AND_INPUT_POSTCHECK_PASS", "original_native_root": str(TASK), "seal_root": str(SEAL), "charged_roots": {k: str(v) for k,v in roots.items()}, "complete_current_inventory_before_this_receipt": whole_after, "native_original_files": task_before, "archive_members": len(members), "prior_complete_compile_custody": req["complete_compile_custody_ready"], "all130_preflight_physical_inputs_preserved": True, "all42_original_compile_files_preserved": True, "all13_original_compile_seal_files_preserved": True, "all59_qualification_parent_files_preserved": True, "all49_recovered_qualification_bytes_modes_preserved": True, "six_host_executables_and_two_helpers": tools, "original_native_report": triple(report_row), "complete_linked_byte_report": triple(linked_row), "archive": triple(out_rows["original-native.tar.gz"]), "canonical_base64": triple(out_rows["original-native.tar.gz.b64"]), "archive_manifest": triple(out_rows["archive-manifest.json"]), "all_member_bytes_modes_three_identities_checked": True, "gzip_crc_TAR_headers_and_complete_inverse_checked": True, "full_native_stdout_exact": True, "native_result": report["result"], "original_subjects": {"GCC": 1, "native": 1, "new_HIA": 0, "guest": 0}, "new_subject_calls_in_this_data_phase": 0, "qualification_scope": "Recovered qualification data copies remain distinct from the missing historical workspace; no qualification rerun. Finite native and saved linked bytes do not establish kernel integration or a hermetic host SDK.", "budget": {"maximum_total_bytes": CAP, "maximum_member_bytes": MEMBER_CAP, "physical_before_custody": physical_after, "logical_tar_bytes": len(tar_raw), "receipt_and_future_data_reserve": RESERVE, "charged_total_with_reserve": physical_after + len(tar_raw) + RESERVE, "inventory_is_not_runtime_quota": True}}
    custody_raw = encode(custody)
    need(len(custody_raw) <= RESERVE and physical_after + len(custody_raw) + len(tar_raw) + RESERVE <= CAP, "complete receipt budget")
    custody_row = write_new(SEAL / "custody.json", custody_raw)
    print(json.dumps({"status": custody["status"], "archive_members": len(members), "native_files": len(task_before), "archive": manifest["gzip"], "base64": manifest["base64"], "manifest": triple(out_rows["archive-manifest.json"]), "custody": triple(custody_row), "physical_bytes": physical_after + len(custody_raw), "logical_tar_bytes": len(tar_raw), "physical_plus_logical_and_reserve": physical_after + len(custody_raw) + len(tar_raw) + RESERVE, "maximum": CAP, "new_subject_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
