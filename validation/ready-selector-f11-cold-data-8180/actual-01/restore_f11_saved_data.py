#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore one fixed saved-data archive; no archive member is executed."""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import resource
import signal
import stat
import struct
import sys
import traceback
import zlib

INPUT_ROOT = "/tmp/heptakernel-8180-f11-cold-inputs-01"
OUTPUT_ROOT = "/tmp/heptakernel-8180-f11-cold-data-01"
MANIFEST_NAME = "archive-manifest.json"
MANIFEST_PIN = {"bytes":7685,"sha256":"d1cfb6266a1cb265b1cbb139a292fd836c957e941242c42cd90c7bfda48ca6b5","git_blob":"c71df159aa1e5672c5f6bd7f7f1be0820fb2084a"}
GZIP_PIN = {"bytes":205923,"sha256":"e907feadeed7c3572211dcd92bc9a3ef9a68c5e5720ec523c89dfb2abfcd4a29","git_blob":"7acf78cca6bb994f95d9d27f36647cdf133be15d"}
TAR_PIN = {"bytes":2242560,"sha256":"4f6429a86df6e1e7ef3235e20bab653a26462549468dee3fbde99c019384f335","git_blob":"292a2afef8bdaeaf1f4d9d9da5c995e0de686021"}
PARTS = [
  {
    "path": "original-data.tar.gz.part-0001.b64",
    "bytes": 65537,
    "sha256": "9e0159efe408c19b8cce1a15c2c4f394604ebbe82b66767634108812eecd336f",
    "git_blob": "6513a9690ef339a222c0d20c5af2d3a9c4399754"
  },
  {
    "path": "original-data.tar.gz.part-0002.b64",
    "bytes": 65537,
    "sha256": "eddf2a0f42c98f03d3b7d6b555f4d9936e73e0f6d4786749c928b6ca2cc851ce",
    "git_blob": "ba7ab8b7e1f458d988acc2e02ba7887111a728de"
  },
  {
    "path": "original-data.tar.gz.part-0003.b64",
    "bytes": 65537,
    "sha256": "b2759f81caa2ab99fe6cd93c8b38f6594e6c7d947ff6039a0173c61948f9ba74",
    "git_blob": "e1e8f3172881dbf0e4c249a47b4c9ea17e8092c5"
  },
  {
    "path": "original-data.tar.gz.part-0004.b64",
    "bytes": 65537,
    "sha256": "12b63c835c4b37382849879f834a537014ca34b1f169ce1fa0e22bbcdb2c5922",
    "git_blob": "f0efb911648659eed84c56afdb98d183e13d81b7"
  },
  {
    "path": "original-data.tar.gz.part-0005.b64",
    "bytes": 12421,
    "sha256": "73365fa741457e60e79ad37143e76e94712575d3044a8b51509095bb9fa5f0ca",
    "git_blob": "8a6b7aebaeac74179a72538c747b4fc1a6a92567"
  }
]
MEMBERS = [
  {
    "archive_member": "data-01/f11-decoded-report.json",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "decode-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "decode-01.stdout",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "decode_ready_f11.py",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "frozen-launch.json",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c",
    "original_mode": "0644",
    "archive_mode": "0600"
  },
  {
    "archive_member": "independent-source-review.json",
    "bytes": 7815,
    "sha256": "7a8cf3c839e6a0aa651720b2629620291262467085d701e8a14456bdd034a3a3",
    "git_blob": "52f9186ce4f94bbdc8f69db2ff92211bc211dd27",
    "original_mode": "0644",
    "archive_mode": "0600"
  },
  {
    "archive_member": "input-copy-plan.json",
    "bytes": 2458,
    "sha256": "ae1ff55e4dcc213d4b3f0701561f263785ef9fad39c65c3fb928ca58712cabb3",
    "git_blob": "b6e01b95afc68447d288ba14be54e97187389d7b",
    "original_mode": "0644",
    "archive_mode": "0600"
  },
  {
    "archive_member": "inputs/c225-decoder-source.py.txt",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "inputs/disassembly.stdout",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "inputs/stack-delta-report.json",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a",
    "original_mode": "0600",
    "archive_mode": "0600"
  },
  {
    "archive_member": "original-execution.json",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4",
    "original_mode": "0644",
    "archive_mode": "0600"
  },
  {
    "archive_member": "preparation/preparation-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
    "original_mode": "0644",
    "archive_mode": "0600"
  },
  {
    "archive_member": "preparation/preparation-01.stdout",
    "bytes": 267,
    "sha256": "2fc10a2a9bf7cabcdd3deeee6187bf501a0f1831eb21ddae76a016c7bf05eaf9",
    "git_blob": "31751242340bfbe403531ed40d37533e39d8e97d",
    "original_mode": "0644",
    "archive_mode": "0600"
  },
  {
    "archive_member": "preparation/prepare-fresh-inputs.mjs",
    "bytes": 4888,
    "sha256": "48fd810b807beb6ce3c5e3ebc42a3994f7d5e0774c40c6af3b70827cf4fad41e",
    "git_blob": "b3dc928ddd02e1a2d0bbdf22d5ee93ff14a840a0",
    "original_mode": "0644",
    "archive_mode": "0600"
  },
  {
    "archive_member": "preparation-original.json",
    "bytes": 9790,
    "sha256": "ed84df714375dd46a30bbcc52e9d6777eaf027088740f3857f7bf7f751076f56",
    "git_blob": "506f42dfdb94e222b26ff4ebe9d1e6de1c681e4c",
    "original_mode": "0644",
    "archive_mode": "0600"
  },
  {
    "archive_member": "preparation.json",
    "bytes": 3771,
    "sha256": "38569f3cf64f65c43e3b54d26c772836cf22e8c661a752631ef8859476b61c17",
    "git_blob": "5d61061fa832f54e8fe99d1844e5fd981fe0b048",
    "original_mode": "0600",
    "archive_mode": "0600"
  }
]
MAX_SOURCE = 65536
MAX_REPORT = 262144
ZERO_CALLS = {"old_method_calls": 0, "archive_member_imports": 0, "compiler_calls": 0, "target_or_emulator_calls": 0, "guest_calls": 0, "ref_updates": 0}

class Refusal(ValueError):
    pass

def require(ok, why):
    if not ok:
        raise Refusal(why)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def trio(row):
    return {k: row[k] for k in ("bytes", "sha256", "git_blob")}

def duplicate_free(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate manifest key")
        result[key] = value
    return result

def strict_json(raw):
    def reject(token):
        raise Refusal("nonfinite manifest number: " + token)
    return json.loads(raw.decode("ascii"), object_pairs_hook=duplicate_free, parse_constant=reject)

def json_bytes(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")

def no_symlink_path(path, last_kind):
    require(os.path.isabs(path) and os.path.normpath(path) == path, "canonical absolute path")
    parts, current = path.split("/")[1:], "/"
    for index, part in enumerate(parts):
        require(part not in ("", ".", ".."), "simple path component")
        current = os.path.join(current, part)
        info = os.lstat(current)
        require(not stat.S_ISLNK(info.st_mode), "no path symlink")
        last = index == len(parts) - 1
        require(stat.S_ISREG(info.st_mode) if last and last_kind == "file"
                else stat.S_ISDIR(info.st_mode), "expected path component type")
    return os.lstat(path)

def stamp(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_mtime_ns, info.st_ctime_ns]

def whole(path, pin=None, limit=MAX_SOURCE):
    path_info = no_symlink_path(path, "file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600,
                "mode-0600 regular data file")
        require(before.st_nlink == 1 and 0 <= before.st_size <= limit, "bounded single-link data file")
        require(stamp(path_info) == stamp(before), "path and opened file are the same")
        if pin is not None:
            require(before.st_size == pin["bytes"], "complete declared file size")
        chunks, size = [], 0
        while True:
            part = os.read(fd, min(65536, limit + 1 - size))
            if not part:
                break
            size += len(part)
            require(size <= limit, "input exceeds fixed bound")
            chunks.append(part)
        after = os.fstat(fd)
        require(stamp(before) == stamp(after), "stable complete input")
    finally:
        os.close(fd)
    require(stamp(os.lstat(path)) == stamp(after), "opened file remains at the same path")
    raw = b"".join(chunks)
    require(len(raw) == before.st_size, "no short whole-file read")
    got = identity(raw)
    if pin is not None:
        require(got == pin, "whole SHA256/Git/byte identity")
    return raw, {"path": path, **got, "stat": stamp(after), "mode": "0600"}

def recheck(record, expected_raw):
    again, observed = whole(record["path"], trio(record), max(len(expected_raw), 1))
    require(again == expected_raw and observed == record, "whole postread bytes/identity/stat equality")
    return observed

def safe_member_name(name):
    require(type(name) is str and len(name) <= 100
            and re.fullmatch(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*", name) is not None,
            "whitelisted simple relative archive path")
    require(all(x not in (".", "..") for x in name.split("/")), "no dot traversal")

def field(raw):
    cut = raw.find(b"\0")
    if cut < 0:
        return raw
    require(not any(raw[cut:]), "zero bytes after tar string terminator")
    return raw[:cut]

def octal(raw, why):
    require(not (raw[0] & 0x80), "no base256 tar number")
    text = raw.rstrip(b"\0 ").lstrip(b" ")
    require(text and all(c in b"01234567" for c in text), "valid octal " + why)
    return int(text, 8)

def decode_fixed_archive(manifest_raw, part_raws):
    manifest = strict_json(manifest_raw)
    require(manifest["schema"] == "heptakernel.ready-f11-full-decode-data-custody.v1"
            and manifest["status"] == "FULL_SAVED_DATA_ARCHIVE_AND_ALL_MEMBER_READBACK_PASS",
            "fixed original archive manifest schema")
    require(manifest["parts"] == PARTS and manifest["members"] == MEMBERS,
            "whole original whitelist and five part identities")
    require(manifest["gzip"] == GZIP_PIN and manifest["raw_tar"] == TAR_PIN
            and manifest["files"] == 18 and manifest["uncompressed_member_bytes"] == 2218777,
            "exact archive identity and byte budgets")
    require(len(part_raws) == 5, "five complete parts")
    decoded = []
    for raw, pin in zip(part_raws, PARTS):
        require(identity(raw) == trio(pin) and raw.endswith(b"\n") and raw.count(b"\n") == 1,
                "fixed canonical base64 part")
        body = raw[:-1]
        require(len(body) % 4 == 0, "base64 part quantum alignment")
        data = base64.b64decode(body, validate=True)
        require(base64.b64encode(data) == body, "canonical base64 bytes")
        decoded.append(data)
    compressed = b"".join(decoded)
    require(identity(compressed) == GZIP_PIN, "complete original gzip identity")
    require(compressed[:3] == b"\x1f\x8b\x08" and len(compressed) >= 18, "gzip DEFLATE envelope")
    inflater = zlib.decompressobj(wbits=31)
    tar = inflater.decompress(compressed, TAR_PIN["bytes"] + 1)
    require(len(tar) == TAR_PIN["bytes"] and inflater.eof
            and inflater.unused_data == b"" and inflater.unconsumed_tail == b"",
            "single complete bounded gzip stream, no trailing stream or suffix")
    require(identity(tar) == TAR_PIN, "complete bounded raw tar identity")
    crc, isize = struct.unpack("<II", compressed[-8:])
    require((binascii.crc32(tar) & 0xffffffff) == crc
            and (len(tar) & 0xffffffff) == isize, "gzip CRC32 and ISIZE")
    require(len(tar) % 512 == 0, "complete tar block framing")
    expected = {row["archive_member"]: row for row in MEMBERS}
    require(len(expected) == 18, "unique exact whitelist")
    for name in expected:
        safe_member_name(name)
    seen, payloads, observed = set(), {}, []
    offset, zero = 0, b"\0" * 512
    while offset + 512 <= len(tar):
        header = tar[offset:offset + 512]
        if header == zero:
            require(len(tar) - offset >= 1024 and not any(tar[offset:]),
                    "two EOF blocks and only zero archive record padding")
            break
        require(header[257:263] == b"ustar\0" and header[263:265] == b"00",
                "ordinary USTAR header, no extension records")
        require(octal(header[148:156], "checksum") ==
                sum(header[:148]) + 8 * 32 + sum(header[156:]), "complete unsigned tar checksum")
        require(header[156:157] in (b"0", b"\0"), "regular file only")
        require(not any(header[157:257]) and not any(header[345:500]),
                "no link target or path prefix")
        name = field(header[:100]).decode("ascii")
        safe_member_name(name)
        require(name in expected and name not in seen, "one exact whitelisted member")
        entry = expected[name]
        size, mode = octal(header[124:136], "size"), octal(header[100:108], "mode")
        require(mode == 0o600 and entry["archive_mode"] == "0600" and size == entry["bytes"],
                "exact saved regular data mode and size")
        for span, label in [(header[108:116], "uid"), (header[116:124], "gid"),
                            (header[136:148], "mtime")]:
            octal(span, label)
        start, end = offset + 512, offset + 512 + size
        padded = start + ((size + 511) // 512) * 512
        require(end <= padded <= len(tar), "bounded full tar payload")
        raw = tar[start:end]
        require(identity(raw) == trio(entry) and not any(tar[end:padded]),
                "whole member bytes and zero payload padding")
        payloads[name] = raw
        observed.append({"archive_member": name, **identity(raw), "archive_mode": "0600"})
        seen.add(name)
        offset = padded
    else:
        raise Refusal("missing complete tar EOF")
    require(seen == set(expected) and len(payloads) == 18
            and sum(len(v) for v in payloads.values()) == 2218777,
            "all eighteen full members validated before any output copy")
    return payloads, {"gzip": GZIP_PIN, "tar": TAR_PIN, "gzip_crc32_hex": f"{crc:08x}",
                      "gzip_isize": isize, "member_count": 18, "member_bytes": 2218777,
                      "members": observed, "single_gzip_stream": True,
                      "all_regular_no_links_or_duplicates": True,
                      "all_members_before_first_write": True}

def write_data(path, raw, limit=MAX_REPORT):
    require(len(raw) <= limit, "bounded new data file")
    no_symlink_path(os.path.dirname(path), "directory")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        off = 0
        while off < len(raw):
            amount = os.write(fd, raw[off:])
            require(amount > 0, "new data write progress")
            off += amount
        os.fsync(fd)
    finally:
        os.close(fd)
    back, record = whole(path, identity(raw), max(len(raw), 1))
    require(back == raw, "whole output bytes readback")
    return record

def expected_directories():
    dirs = {""}
    for row in MEMBERS:
        parts = row["archive_member"].split("/")[:-1]
        for count in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:count]))
    return dirs

def inventory(root, payloads):
    wanted_dirs, actual_dirs, actual_files = expected_directories(), {""}, set()
    pending = [""]
    while pending:
        rel = pending.pop()
        directory = root if not rel else os.path.join(root, rel)
        no_symlink_path(directory, "directory")
        require(stat.S_IMODE(os.lstat(directory).st_mode) == 0o700, "private data directories")
        count = 0
        with os.scandir(directory) as entries:
            for entry in entries:
                count += 1
                require(count <= 32, "bounded output directory inventory")
                child = entry.name if not rel else rel + "/" + entry.name
                info = entry.stat(follow_symlinks=False)
                require(not stat.S_ISLNK(info.st_mode), "no restored symlink")
                if stat.S_ISDIR(info.st_mode):
                    require(child in wanted_dirs and child not in actual_dirs, "exact output directory set")
                    actual_dirs.add(child)
                    pending.append(child)
                else:
                    require(stat.S_ISREG(info.st_mode) and child in payloads
                            and child not in actual_files, "exact regular output file set")
                    actual_files.add(child)
    require(actual_dirs == wanted_dirs and actual_files == set(payloads), "complete output inventory")
    result = []
    for row in MEMBERS:
        name = row["archive_member"]
        raw, got = whole(os.path.join(root, name), trio(row), max(row["bytes"], 1))
        require(raw == payloads[name], "copied member equals completely verified bytes")
        result.append({"archive_member": name, **got})
    return result

def resource_limits():
    for key, value in [(resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 30),
                       (resource.RLIMIT_AS, 256 * 1024 * 1024),
                       (resource.RLIMIT_FSIZE, 4 * 1024 * 1024),
                       (resource.RLIMIT_NOFILE, 64)]:
        soft, hard = resource.getrlimit(key)
        require(hard == resource.RLIM_INFINITY or hard >= value, "available process limit")
        resource.setrlimit(key, (value, value))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(60)

def restore(state):
    require(sys.platform == "linux" and sys.implementation.name == "cpython",
            "Linux CPython required")
    require(sys.flags.isolated == sys.flags.ignore_environment == sys.flags.no_site ==
            sys.flags.dont_write_bytecode == 1 and sys.flags.optimize == 0 and __debug__,
            "isolated unoptimized python -I -S -B")
    require(set(os.environ) == {"PATH", "LC_ALL"}
            and os.environ["PATH"] == "/usr/local/bin:/usr/bin:/bin" and os.environ["LC_ALL"] == "C",
            "exact cleared environment")
    os.umask(0o077)
    resource_limits()
    no_symlink_path(INPUT_ROOT, "directory")
    require(stat.S_IMODE(os.lstat(INPUT_ROOT).st_mode) == 0o700, "private fixed input directory")
    require(not os.path.lexists(OUTPUT_ROOT), "fresh output root must not exist")
    own_path = os.path.abspath(__file__)
    own_raw, own_record = whole(own_path, limit=MAX_SOURCE)
    manifest_raw, manifest_record = whole(os.path.join(INPUT_ROOT, MANIFEST_NAME),
                                          MANIFEST_PIN, MANIFEST_PIN["bytes"])
    originals = [(own_record, own_raw), (manifest_record, manifest_raw)]
    part_raws = []
    for row in PARTS:
        require(re.fullmatch(r"original-data\.tar\.gz\.part-000[1-5]\.b64", row["path"]) is not None,
                "fixed local part basename")
        raw, record = whole(os.path.join(INPUT_ROOT, row["path"]), trio(row), row["bytes"])
        originals.append((record, raw))
        part_raws.append(raw)
    payloads, archive_report = decode_fixed_archive(manifest_raw, part_raws)
    before_copy = [recheck(record, raw) for record, raw in originals]
    no_symlink_path(os.path.dirname(OUTPUT_ROOT), "directory")
    os.mkdir(OUTPUT_ROOT, 0o700)
    state["output_created"] = True
    data_root = os.path.join(OUTPUT_ROOT, "restored")
    os.mkdir(data_root, 0o700)
    for name in sorted(expected_directories() - {""}, key=lambda x: (x.count("/"), x)):
        os.mkdir(os.path.join(data_root, name), 0o700)
    for row in MEMBERS:
        write_data(os.path.join(data_root, row["archive_member"]),
                   payloads[row["archive_member"]], max(row["bytes"], 1))
    all_outputs = inventory(data_root, payloads)
    after_copy = [recheck(record, raw) for record, raw in originals]
    report = {
        "schema": "heptakernel.f11-saved-data-cold-restoration.v1",
        "status": "SAVED_DATA_COLD_RESTORE_COMPLETE",
        "requires_original_exit_zero_complete_stderr_and_no_failure_marker": True,
        "new_restorer_source": trio(own_record),
        "original_manifest": MANIFEST_PIN,
        "input_root": INPUT_ROOT, "output_root": OUTPUT_ROOT, "data_root": data_root,
        "archive_verification": archive_report,
        "input_and_source_before_copy_readbacks": before_copy,
        "input_and_source_after_copy_readbacks": after_copy,
        "input_and_source_files": 7, "all_input_and_source_postreads_equal": True,
        "output_inventory": all_outputs,
        "restored_regular_files": 18, "restored_payload_bytes": 2218777,
        "data_copy_mode": "0600", "directory_mode": "0700",
        "scope": ZERO_CALLS,
        "qualification": {
            "original_job_resumed": False, "original_producer_rerun": False,
            "decoded_or_source_member_executed": False,
            "kernel_or_native_qualification_changed": False
        },
        "limits": {"CPU_seconds": 30, "wall_SIGALRM_seconds": 60,
                   "address_space_bytes": 268435456, "individual_file_bytes": 4194304,
                   "gzip_bytes": 205923, "tar_bytes": 2242560,
                   "all_original_member_bytes": 2218777},
        "engine": {"implementation": sys.implementation.name, "version": sys.version,
                   "executable": sys.executable, "platform": sys.platform}
    }
    state["report_write_started"] = True
    result = write_data(os.path.join(OUTPUT_ROOT, "restore-report.json"), json_bytes(report))
    state["report_written_and_read_back"] = True
    require(not os.path.lexists(os.path.join(OUTPUT_ROOT, "restore-failure.json")), "no independent failure marker")
    sys.stdout.write(json.dumps({"schema": "heptakernel.f11-cold-restore-terminal.v1",
        "status": report["status"], "report": trio(result), "files": 18,
        "payload_bytes": 2218777, "data_root": data_root, "scope": ZERO_CALLS,
        "requires_original_exit_zero_and_no_failure_marker": True}, sort_keys=True) + "\n")
    sys.stdout.flush()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(args.input_dir == INPUT_ROOT and args.output == OUTPUT_ROOT, "exact fixed cold-copy locations")
    state = {"output_created": False, "report_write_started": False,
             "report_written_and_read_back": False}
    try:
        restore(state)
    except BaseException as error:
        failure = {"schema": "heptakernel.f11-cold-restore-failure.v1", "status": "FAIL",
                   "error_type": type(error).__name__, "message": str(error)[:1024],
                   "traceback": traceback.format_exc()[:4096], "state": state,
                   "any_success_file_is_not_authoritative": True, "scope": ZERO_CALLS}
        if state["output_created"]:
            try:
                write_data(os.path.join(OUTPUT_ROOT, "restore-failure.json"), json_bytes(failure), 65536)
            except BaseException as retain:
                try:
                    sys.stderr.write("failure-retention-error: " + type(retain).__name__ + "\n")
                except BaseException:
                    pass
        try:
            sys.stderr.write(json.dumps(failure, sort_keys=True) + "\n")
            sys.stderr.flush()
        except BaseException:
            pass
        raise

if __name__ == "__main__":
    main()
