# SPDX-License-Identifier: GPL-2.0-only
"""New preparation-only reader. Does not import or call any project module."""
import hashlib
import json
import os
from pathlib import Path
import stat

ROOT = Path("/tmp/heptakernel-8180-resident-statx-static-r-01")
OUT = Path("/tmp/heptakernel-8180-resident-statx-static-prep-r-01")
FILES = json.loads("[{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/source.data\",\"role\":\"source\",\"bytes\":51942,\"sha256\":\"968ffbd3aae6ccb38bb61249e8da96d8de898e779300c5fec6f0414c8e613fab\",\"git_blob\":\"6c5c3ca053e695c52c5da336b233e41d9d5bf547\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/parent.data\",\"role\":\"parent\",\"bytes\":50522,\"sha256\":\"29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e\",\"git_blob\":\"a7bb2be7e0524904d3ed5e7ee170704a5edf7278\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/fstat.data\",\"role\":\"fstat\",\"bytes\":26158,\"sha256\":\"35928d4a517706f792e01509f968140a75e22c083f2e431838475e35b7aaaff8\",\"git_blob\":\"608057c2696d91da6d1dff899998b642ae43a07d\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/parent_abi.data\",\"role\":\"parent_abi\",\"bytes\":23436,\"sha256\":\"e2834840a7e845bfd0e0d07808ac8df914a6891debb123923e8e64042d8aad94\",\"git_blob\":\"3e58cb1e8d9f2eb262fa951a5620100e4729f1ca\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/fstat_doc.data\",\"role\":\"fstat_doc\",\"bytes\":6359,\"sha256\":\"9f5d4561ca23e03673d208d3cd4d0a1cab9c1f04a38b155024acd5899eaa7bbb\",\"git_blob\":\"36a7a0745890d0e014643c91ee031668cf2812ba\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/ram_metadata.data\",\"role\":\"ram_metadata\",\"bytes\":31870,\"sha256\":\"ad3c53f0f800af585541bf206d0f8bfe9ea04d8915c5ceea6d12ce92026d599e\",\"git_blob\":\"4f6aa25d83770abab3062337b121d379dc951622\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/ram_doc.data\",\"role\":\"ram_doc\",\"bytes\":1546,\"sha256\":\"c3ed49970f095644b9c06def3a14c29237df333b6be5da74edd9926f86a6594b\",\"git_blob\":\"206416743bce3d56a11745b9c1094a2c98ad1311\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/frame.data\",\"role\":\"frame\",\"bytes\":154519,\"sha256\":\"3e0c611cdab56650e32be10057f87fa53d790e419a4952299675e36f8f6b5778\",\"git_blob\":\"708348358e4854bbc9d9db8bd04e4dc107337e72\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/frame_adapter.data\",\"role\":\"frame_adapter\",\"bytes\":16242,\"sha256\":\"4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326\",\"git_blob\":\"030c61c7833f28cad523b5553d194ebebcb4d127\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/frame_test.data\",\"role\":\"frame_test\",\"bytes\":9232,\"sha256\":\"77105e116b5c4cf6ab3f64c12a13783309f0ff6a2ee8b61fd0acb0ee13e2e572\",\"git_blob\":\"32cc22acb2447089022d539cd9d55036e8cda2f4\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/packet.data\",\"role\":\"packet\",\"bytes\":2605,\"sha256\":\"a0bb1ddfcb41151281741bbc55fcc5f28f86aca632b7cfe5f650034d5d31448b\",\"git_blob\":\"287fc10ea4d9d5ab04a837ef9caecc67838f68a9\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/packet_doc.data\",\"role\":\"packet_doc\",\"bytes\":5031,\"sha256\":\"336df3d99ada7e6e43d767548efdf4702f1ed038c418e73c9bf6847d7db464cd\",\"git_blob\":\"1a9154f4d52eb845a797e07d05c52f942b9c79c2\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/parent_author.data\",\"role\":\"parent_author\",\"bytes\":24248,\"sha256\":\"0d9e8403d9136027861c58adfe99ad1e5c39275267dc958c79e92ba8f0552c51\",\"git_blob\":\"780b0ac3f98185d691853fb30425332277914197\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/frame_author.data\",\"role\":\"frame_author\",\"bytes\":12589,\"sha256\":\"4aef91d939bc3b114cb6c403de4c87e968fa8916ac42a7352424dcc1401b4488\",\"git_blob\":\"0da578c6ca235426887ccaedc5ff74980343eb78\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/parent_support.data\",\"role\":\"parent_support\",\"bytes\":14721,\"sha256\":\"8dfb7091e8589b564b201b2d29da84aa0f171efe18b091b618cd7a27b0aa30fb\",\"git_blob\":\"c93b2fed0b25e6a4afc768a38b7d8bb4ae558dc0\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/fstat_support.data\",\"role\":\"fstat_support\",\"bytes\":3417,\"sha256\":\"02b23209db3797648e7fdd1cb77acd07b10f7cef6779ea0faceb363ed8f2012e\",\"git_blob\":\"6cbfaa38238e54900d3bbc6a0633494a316dcac8\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/oracle.mjs\",\"role\":\"oracle\",\"bytes\":2771,\"sha256\":\"8f33bb431a91681786757072daebe005949c3c3dee69d7a46dd0444687fb3e23\",\"git_blob\":\"b5d76de3dc6b44dc7672f9bd0a6ec8a99363e940\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/linux_stat_h.data\",\"role\":\"linux_stat_h\",\"bytes\":7879,\"sha256\":\"c900a05e031d999074db5ac3567f651ce2cf2f9f9e0a686810d6453c9f8b9526\",\"git_blob\":\"1686861aae20a6e4f3aec35a301016deaecae870\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/linux_fs_stat.data\",\"role\":\"linux_fs_stat\",\"bytes\":27327,\"sha256\":\"3d1d85fded04de28f729f72658723f946b5389698643e2a697e80a5b8dcc0208\",\"git_blob\":\"e03954c36b33e1b8c73087b383f4fbc76ae011a1\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/linux_fcntl_h.data\",\"role\":\"linux_fcntl_h\",\"bytes\":7365,\"sha256\":\"8ff5c050017b51118a2a947b3e702a48f7e60b2da5ed3b081eb58d51c5c86f50\",\"git_blob\":\"e43e3de3e9ee44a209448ebe1f907394a7c07ad6\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/linux_syscalls.data\",\"role\":\"linux_syscalls\",\"bytes\":15906,\"sha256\":\"37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2\",\"git_blob\":\"d5b6045b0090cce8f4fe91d113b53d6b814fde45\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/linux_fs_h.data\",\"role\":\"linux_fs_h\",\"bytes\":122869,\"sha256\":\"69cb386e57c240e2e6d04cc2aa97c6738453691a36a9ca0c847157e1eb9a0960\",\"git_blob\":\"f155984f5bd04fb822033fd5003ab0d306e0cf1f\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/linux_namei_c.data\",\"role\":\"linux_namei_c\",\"bytes\":182863,\"sha256\":\"f578a73e653e159b69e38714b350dd48754ca5f53224a8e89b67bf70dc831fb0\",\"git_blob\":\"e45e30603215d3c65cc8c7509d56c02bdc5c27b0\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/linux_kdev_t.data\",\"role\":\"linux_kdev_t\",\"bytes\":1843,\"sha256\":\"88c47d8d1979f2c0e11aca3ad52f07d8da574db821a5a2b17bf64c5495991015\",\"git_blob\":\"4856706fbfeb4537a67e40cb54887584045a474f\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/parser_ancestor.data\",\"role\":\"parser_ancestor\",\"bytes\":35458,\"sha256\":\"798c6770997812b65e1d0c58d4145d3c2241cb01c168cdaa8224d4a41f0b7fc1\",\"git_blob\":\"71c32aec0b78d165d902b2734ff8a90fccd0b4dd\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/inputs/abi.data\",\"role\":\"abi\",\"bytes\":16526,\"sha256\":\"3abcc0444ada70d54b6f3a8070e14431d68b918d096a5ec3fe501e150b9da3c9\",\"git_blob\":\"3fd646c814e97c488bd874369d7b8df2f0d3119a\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/check_x86_vfs_statx_source.mjs\",\"role\":\"method\",\"bytes\":61703,\"sha256\":\"22af795eb8ea70df1a5582d6ae16a299af114aaf4eb4e9c149daa9d1650b9055\",\"git_blob\":\"ef166a73dfaf0328583033b9ee238bdb4d7ee7b4\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/static-inputs.json\",\"role\":\"manifest\",\"bytes\":12870,\"sha256\":\"bae85a55a5f790ac3cbd861d01005b57450185d51dab8b08ac14e9488ec2dd13\",\"git_blob\":\"12d023b75b3a1b02ca4813a7c073715d1571c18d\"},{\"path\":\"/tmp/heptakernel-8180-resident-statx-static-r-01/frozen-static-recipe.json\",\"role\":\"recipe\",\"bytes\":4991,\"sha256\":\"539b0f23aadb84b95c31f3cc210ce23aa7884649801487872c3de9873a04ef75\",\"git_blob\":\"8d766aa17ac451a4c571234926df2ae14d0c2bbd\"}]")

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def stable(s):
    return {k: str(getattr(s, k)) for k in ("st_dev", "st_ino", "st_nlink", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns")}

def read_whole(path):
    p = Path(path)
    for parent in p.parents:
        s = parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or stat.S_ISLNK(s.st_mode):
            raise ValueError("non-directory ancestor")
    before = p.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 2097152:
        raise ValueError("ordinary bounded input")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if stable(os.fstat(fd)) != stable(before):
            raise ValueError("descriptor identity")
        pieces = []
        while True:
            piece = os.read(fd, 65536)
            if not piece:
                break
            pieces.append(piece)
        raw = b"".join(pieces)
        if len(raw) != before.st_size or stable(os.fstat(fd)) != stable(before) or stable(p.lstat()) != stable(before):
            raise ValueError("stable complete input")
        return raw, {"path": str(p), **identity(raw), "stat": stable(before)}
    finally:
        os.close(fd)

def write_once(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    again, receipt = read_whole(path)
    if raw != again:
        raise ValueError("whole preparation output")
    return receipt

def main():
    OUT.mkdir(mode=0o700, exist_ok=False)
    report = {"schema": "heptakernel.resident-statx-static-materialization.v1",
              "status": "FAIL", "new_checker_calls": 0, "oracle_calls": 0,
              "old_project_calls": 0, "HIA_or_native_or_guest_calls": 0}
    try:
        if ROOT.is_symlink() or not ROOT.is_dir():
            raise ValueError("scene directory")
        ROOT.chmod(0o700)
        (ROOT / "inputs").chmod(0o700)
        observed = sorted(str(p) for p in ROOT.rglob("*") if p.is_file() or p.is_symlink())
        if observed != sorted(row["path"] for row in FILES):
            raise ValueError("exact materialized file inventory")
        first = []
        for row in FILES:
            p = Path(row["path"])
            s = p.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or p.is_symlink():
                raise ValueError("ordinary newly materialized file")
            os.chmod(p, 0o600, follow_symlinks=False)
            raw, receipt = read_whole(p)
            if identity(raw) != {k: row[k] for k in ("bytes", "sha256", "git_blob")}:
                raise ValueError("whole source identity " + row["role"])
            if int(receipt["stat"]["st_mode"]) & 0o777 != 0o600:
                raise ValueError("mode 0600")
            first.append((row, raw, receipt))
        final = []
        for row, raw, before in first:
            new, after = read_whole(row["path"])
            if raw != new or before["stat"] != after["stat"]:
                raise ValueError("whole materialization postread " + row["role"])
            final.append({"role": row["role"], "before": before, "after": after, "whole_bytes_equal": True})
        fresh = [ROOT / "data-01", ROOT / "static.stdout", ROOT / "static.stderr"]
        if any(p.exists() or p.is_symlink() for p in fresh):
            raise ValueError("three fresh paths")
        report.update(status="COMPLETE_STATIC_INPUT_MATERIALIZATION_NOT_CALLED",
                      files=len(final), payload_bytes=sum(row["bytes"] for row in FILES),
                      whole_files=final, fresh_paths=[str(p) for p in fresh],
                      preparation_source=identity(Path(__file__).read_bytes()))
        receipt = write_once(OUT / "preparation.json", report)
        print(json.dumps({"status": report["status"], "files": len(final),
                          "payload_bytes": report["payload_bytes"], "report": receipt}, sort_keys=True))
    except BaseException as error:
        report["error"] = repr(error)
        write_once(OUT / "failure.json", report)
        raise

if __name__ == "__main__":
    main()
