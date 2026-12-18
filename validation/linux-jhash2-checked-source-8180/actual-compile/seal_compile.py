#!/usr/bin/python3
"""One-shot data custody of the existing jhash2 compile, without subject calls."""
import base64, gzip, hashlib, io, json, os, stat, struct, tarfile, zlib
from pathlib import Path
TASK = Path("/tmp/heptakernel-jhash2-checked-8180-01")
SEAL = Path("/tmp/heptakernel-jhash2-compile-seal-8180-01")
QROOT = Path("/tmp/heptakernel-qualification-recovered-8180-01")
PYTHON = Path("/usr/bin/python3.13")
CAP, MEMBER_CAP, RESERVE = 128 << 20, 64 << 20, 4 << 20
PRE = "de7cafbdae0103cc8fa4610eef409cf01841b72e"
OBJECT = "fbd0aee0838c49837158940ef78b9dc39e60d362"
COMPILER = "56a78bd57f33313b8ecbec3a87cf10794940956f"
OUTPUTS = {"original-compile.tar.gz", "original-compile.tar.gz.b64", "archive-manifest.json", "custody.json"}
SEAL_INPUTS = {"canonical-object-reader.py", "canonical-method-relation.json", "canonical-data-execution.json", "root-original-execution.json", "seal_compile.py", "canonical/jhash2-checked.o.b64", "canonical/text.b64", "canonical/metadata.b64", "canonical/report.json"}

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
    roots = (TASK, SEAL, QROOT)
    need(all(a != b and a not in b.parents and b not in a.parents for i, a in enumerate(roots) for b in roots[i+1:]), "overlapping roots")
    need(all(not (SEAL / name).exists() for name in OUTPUTS), "custody outputs not fresh")
    task_before, seal_before, q_before = (inventory(root) for root in roots)
    python_before, _ = stable(PYTHON)
    same(triple(python_before), {"bytes": 6832784, "sha256": "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9", "git_blob": "ee8afb83ea219b70c13b3ac69c4df11498b05fea"}, "Python identity")
    pre_row, pre_raw = stable(TASK / "jhash2-checked-compile-preflight.json")
    need(pre_row["git_blob"] == PRE, "original preflight")
    pre = json.loads(pre_raw)
    expected_task = dict(pre["task_inventory_before_receipt"])
    need(len(expected_task) == 34, "original 34 task inputs")
    for name, row in expected_task.items():
        same(task_before.get(name), row, "original input changed: " + name)
    same(q_before, pre["recovery_parent_inventory"], "complete 59-file recovered qualification parent changed")
    q49 = inventory(QROOT / "original49")
    same(q49, pre["qualification_inventory"], "complete 49 qualification data changed")
    need(len(q49) == 49 and len(q_before) == 59 and len(pre["original_43_checks"]) == 43, "qualification counts")
    same(python_before, pre["python"], "Python changed since preflight")
    expected_task["jhash2-checked-compile-preflight.json"] = pre_row
    names = {"compiler", "compile-1.stdout", "compile-1.stderr", "compile-2.stdout", "compile-2.stderr", "jhash2-checked.o", "report.json"}
    same(set(task_before), set(expected_task) | {"compile-01/" + n for n in names}, "exact 42-file original scene")
    need(len(task_before) == 42, "42 original task files")
    report_row, report_raw = stable(TASK / "compile-01/report.json")
    need(report_row["git_blob"] == "90c20b605547f799c8b4ce4c4f2b1e71fc822009", "original compile report")
    report = json.loads(report_raw)
    need(report["status"] == "DOUBLE_COMPILE_IDENTICAL" and len(report["commands"]) == 2, "double compile original status")
    object_row, object_raw = stable(TASK / "compile-01/jhash2-checked.o")
    need(object_row["git_blob"] == OBJECT and object_row["bytes"] == 8184, "original object")
    same(triple(object_row), report["object"], "report object")
    for i, command in enumerate(report["commands"], 1):
        stdout_row, stdout = stable(TASK / ("compile-01/compile-%d.stdout" % i))
        stderr_row, stderr = stable(TASK / ("compile-01/compile-%d.stderr" % i))
        same(stdout, object_raw, "whole original stdout object")
        need(stderr == b"" and command["exit_code"] == 0, "original compiler success streams")
        same(triple(stdout_row), command["stdout"], "stdout report identity")
        same(triple(stderr_row), command["stderr"], "stderr report identity")
    compiler_row, compiler_raw = stable(TASK / "compile-01/compiler")
    need(compiler_row["git_blob"] == COMPILER and compiler_row["mode"] == 0o500, "executed compiler snapshot")
    _, original_compiler = stable(QROOT / "original49/ordinary/compiler")
    same(compiler_raw, original_compiler, "compiler complete bytes")
    source_row, _ = stable(TASK / "source/src/linux_jhash2_checked.hepta.in")
    same(triple(source_row), report["source"], "original source")
    need(source_row["git_blob"] == "918bfba6cf275f1f9785bc67973f7da17f8afb33", "frozen source")
    same(set(seal_before), SEAL_INPUTS, "exact nine data-only seal inputs")
    need(seal_before["root-original-execution.json"]["git_blob"] == "73860607b46852d6b0109114a392f26218435078", "ROOT original execution receipt")
    need(seal_before["canonical/report.json"]["git_blob"] == "67f20c73f066d2a8b6a03c49a4cb222299c8b843", "original canonical data report")
    _, object_b64 = stable(SEAL / "canonical/jhash2-checked.o.b64")
    same(base64.b64encode(object_raw) + b"\n", object_b64, "canonical object B64 complete inverse")
    members, source_raws = [], {}
    for label, root, inv in (("task", TASK, task_before), ("sealing", SEAL, seal_before)):
        for relative, expected in sorted(inv.items()):
            row, raw = stable(root / relative)
            same(row, expected, "archive input reread")
            name = label + "/" + relative
            members.append(dict(path=name, original_path=row["path"], mode=row["mode"], **triple(row)))
            source_raws[name] = raw
    need(len(members) == 51 and len(members) <= 96, "51 archive members")
    physical_before = total(task_before, seal_before, q_before) + python_before["bytes"]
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
    manifest = {"schema": "heptakernel.jhash2-original-compile-archive.v1", "status": "COMPLETE_ORIGINAL_BYTES", "members": members, "member_count": len(members), "member_payload_bytes": sum(r["bytes"] for r in members), "tar": identity(tar_raw), "gzip": identity(gzip_raw), "base64": identity(b64_raw), "format": "files-only USTAR, original modes, zero uid/gid/mtime, gzip mtime zero", "original_qualification49": {"reference": triple(task_before["inputs/original49-reference.json"]), "recovery_receipt": triple(task_before["inputs/original49-recovery.json"]), "current_full_bytes_and_modes_checked": True, "archived_again": False}, "new_subject_calls": 0}
    manifest_raw = encode(manifest)
    pending = len(gzip_raw) + len(b64_raw) + len(manifest_raw)
    need(physical_before + pending + len(tar_raw) + RESERVE <= CAP, "archive/transport/TAR whole budget")
    out_rows = {}
    for name, raw in (("original-compile.tar.gz", gzip_raw), ("original-compile.tar.gz.b64", b64_raw), ("archive-manifest.json", manifest_raw)):
        out_rows[name] = write_new(SEAL / name, raw)
    _, disk_gzip = stable(SEAL / "original-compile.tar.gz")
    _, disk_b64 = stable(SEAL / "original-compile.tar.gz.b64")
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
    same(inventory(TASK), task_before, "original task full postcheck")
    same(inventory(QROOT), q_before, "original recovered qualification parent full postcheck")
    same(stable(PYTHON)[0], python_before, "Python full postcheck")
    seal_after = inventory(SEAL)
    same(set(seal_after), SEAL_INPUTS | (OUTPUTS - {"custody.json"}), "seal output exact set")
    for name, row in seal_before.items():
        same(seal_after[name], row, "seal input full postcheck")
    physical_after = total(task_before, seal_after, q_before) + python_before["bytes"]
    custody = {"schema": "heptakernel.jhash2-original-compile-custody.v1", "status": "COMPLETE_ORIGINAL_COMPILE_AND_CANONICAL_BYTES_PRESERVED", "original_task_root": str(TASK), "seal_root": str(SEAL), "qualification_parent": str(QROOT), "task_inventory": task_before, "seal_inventory_before_this_receipt": seal_after, "qualification_parent_inventory": q_before, "qualification49_full_postcheck": True, "python": python_before, "original_compile_report": triple(report_row), "original_object": triple(object_row), "original_compiler_calls": 2, "new_compiler_GCC_native_guest_calls": 0, "archive_manifest": triple(out_rows["archive-manifest.json"]), "archive": triple(out_rows["original-compile.tar.gz"]), "base64": triple(out_rows["original-compile.tar.gz.b64"]), "complete_member_count": len(members), "all_member_bytes_modes_and_three_identities_verified": True, "gzip_crc_and_full_inverse_verified": True, "canonical_base64_full_inverse_verified": True, "original42_task_full_stable_postcheck": True, "qualification_scene": "Existing recovered data copies; no claim of continuous old workspace custody or rerun qualification", "budget": {"maximum_total_bytes": CAP, "maximum_member_bytes": MEMBER_CAP, "physical_before_custody": physical_after, "logical_tar_bytes": len(tar_raw), "receipt_and_future_data_reserve": RESERVE, "charged_total_with_reserve": physical_after + len(tar_raw) + RESERVE, "inventory_is_not_a_runtime_quota": True}}
    custody_raw = encode(custody)
    need(len(custody_raw) <= RESERVE and physical_after + len(custody_raw) + len(tar_raw) <= CAP, "final full receipt budget")
    custody_row = write_new(SEAL / "custody.json", custody_raw)
    final_physical = physical_after + len(custody_raw)
    print(json.dumps({"status": custody["status"], "member_count": len(members), "archive": manifest["gzip"], "base64": manifest["base64"], "manifest": triple(out_rows["archive-manifest.json"]), "custody": triple(custody_row), "physical_bytes": final_physical, "logical_tar_bytes": len(tar_raw), "total_with_logical_tar_and_reserve": final_physical + len(tar_raw) + RESERVE, "new_subject_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
