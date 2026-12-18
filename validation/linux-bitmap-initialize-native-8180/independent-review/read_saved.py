#!/usr/bin/env python3
"""Read only the frozen bitmap-initialize source, original archive and saved ELF bytes."""
from pathlib import Path, PurePosixPath
import base64, gzip, hashlib, io, json, stat, struct, tarfile

HERE = Path(__file__).resolve().parent
BASE = Path("/workspace/scratch/8180d1087e74/bitmap-initialize-01")
TRIPLE = ("bytes", "sha256", "git_blob")

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def need(condition, message):
    if not condition:
        raise ValueError(message)

def stable(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "ordinary input " + str(path))
    need(before.st_size <= 64 * 1024**2, "64 MiB input bound")
    raw = path.read_bytes()
    after = path.lstat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "stable input")
    return raw, stat.S_IMODE(after.st_mode)

def triple(row):
    return {key: row[key] for key in TRIPLE}

def elf(raw):
    need(len(raw) >= 64, "ELF header")
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    need(h[0][:7] == b"\x7fELF\x02\x01\x01" and h[2:4] == (62, 1), "ELF64 little-endian x86-64")
    need(h[8] == 64 and h[11] == 64 and h[6] + h[12] * 64 <= len(raw), "section table bounds")
    entries = [struct.unpack_from("<IIQQQQIIQQ", raw, h[6] + 64 * i) for i in range(h[12])]
    need(0 < h[13] < len(entries), "section-name index")
    sh = entries[h[13]]
    need(sh[1] == 3 and sh[4] + sh[5] <= len(raw), "section-name table")
    names = raw[sh[4]:sh[4] + sh[5]]
    def name(table, offset):
        need(0 <= offset < len(table) and b"\0" in table[offset:], "terminated ELF name")
        return table[offset:table.index(0, offset)].decode("ascii")
    sections = {}
    for i, s in enumerate(entries):
        n = name(names, s[0])
        need(n not in sections, "unique section names")
        need(s[1] == 8 or s[4] + s[5] <= len(raw), "section file extent")
        sections[n] = {"index": i, "type": s[1], "flags": s[2], "address": s[3],
                       "offset": s[4], "bytes": s[5], "link": s[6], "info": s[7],
                       "alignment": s[8], "entry_bytes": s[9],
                       "data": b"" if s[1] == 8 else raw[s[4]:s[4] + s[5]]}
    tab = sections[".symtab"]
    need(tab["entry_bytes"] == 24 and tab["bytes"] % 24 == 0 and tab["link"] < len(entries), "symbol table")
    strings = entries[tab["link"]]
    need(strings[1] == 3 and strings[4] + strings[5] <= len(raw), "symbol strings")
    strings_raw = raw[strings[4]:strings[4] + strings[5]]
    symbols = []
    for i in range(tab["bytes"] // 24):
        n, info, other, index, value, size = struct.unpack_from("<IBBHQQ", tab["data"], 24 * i)
        symbols.append({"index": i, "name": name(strings_raw, n), "info": info, "other": other,
                        "section_index": index, "value": value, "bytes": size})
    programs = []
    if h[10]:
        need(h[9] == 56 and h[5] + h[10] * 56 <= len(raw), "program table")
        for i in range(h[10]):
            p = struct.unpack_from("<IIQQQQQQ", raw, h[5] + 56 * i)
            need(p[2] + p[5] <= len(raw), "program file extent")
            programs.append(p)
    return h, sections, symbols, programs

def main():
    manifest_raw, _ = stable(HERE / "manifest.json")
    need(identity(manifest_raw)["git_blob"] == "6943300a673aa6173526d78d074cba5aa74c398c", "fixed manifest")
    manifest = json.loads(manifest_raw)
    encoded, _ = stable(HERE / "originals.tar.gz.b64")
    need(identity(encoded)["git_blob"] == "00caa164885f7ea58560514f09009bc01ad9fe20", "fixed remote transport")
    need(encoded.endswith(b"\n") and b"\n" not in encoded[:-1], "canonical Base64 line")
    packed = base64.b64decode(encoded[:-1], validate=True)
    need(base64.b64encode(packed) + b"\n" == encoded, "canonical Base64 round trip")
    need(identity(packed) == manifest["archive"]["gzip"], "complete original gzip identity")
    local_packed, _ = stable(BASE / "originals.tar.gz")
    need(local_packed == packed, "local original archive is remote published archive")
    tarraw = gzip.decompress(packed)
    need(identity(tarraw) == manifest["archive"]["tar"], "whole TAR identity and gzip CRC")
    wanted = {r["name"]: r for r in manifest["archive"]["members"]}
    need(len(wanted) == manifest["archive"]["member_count"] == 18, "eighteen original members")
    files, member_rows = {}, []
    with tarfile.open(fileobj=io.BytesIO(tarraw), mode="r:") as archive:
        for member in archive:
            p = PurePosixPath(member.name)
            need(member.isfile() and member.name in wanted and member.name not in files, "exact ordinary member")
            need(p.as_posix() == member.name and not p.is_absolute() and ".." not in p.parts, "safe member name")
            raw = archive.extractfile(member).read()
            need(identity(raw) == triple(wanted[member.name]) and member.mode == wanted[member.name]["mode"],
                 "whole archived member and mode")
            local, mode = stable(BASE / member.name)
            need(local == raw and mode == member.mode, "whole original local member and mode")
            files[member.name] = raw
            member_rows.append({"path": member.name, "mode": mode, **identity(raw)})
    need(set(files) == set(wanted) and sum(map(len, files.values())) == 67209, "complete original member set")
    for row in manifest["entries"]:
        path = row["path"]
        if path.startswith("validation/"):
            if "/original/" not in path:
                need(path.endswith("/originals.tar.gz") and identity(packed) == triple(row), "archive tree entry")
                continue
            key = path.split("/original/", 1)[1]
        else:
            key = "source/" + path
        need(identity(files[key]) == triple(row), "manifest tree entry matches original member")
    compile_report = json.loads(files["compile-01/report.json"])
    native_report = json.loads(files["native-01/report.json"])
    obj = files["compile-01/bitmap-initialize.o"]
    native = files["native-01/bitmap-initialize-native"]
    need(compile_report["status"] == "DOUBLE_COMPILE_IDENTICAL" and
         native_report["status"] == "NATIVE_BYTE_SEMANTICS_PASS", "original success statuses")
    need(identity(files["source/src/linux_bitmap_initialize.hepta.in"]) == compile_report["source"], "original HIA source")
    compiler, _ = stable(BASE / "compile-01/compiler")
    need(identity(compiler) == compile_report["compiler"], "exact preserved compiler copy")
    need(len(compile_report["commands"]) == 2, "two original compiler commands")
    for index, row in enumerate(compile_report["commands"], 1):
        need(row["label"] == "compile-" + str(index) and row["exit_code"] == 0 and
             row["environment"] == {"PATH": "", "LC_ALL": "C"} and row["timeout_seconds"] == 120,
             "original compiler command")
        out = files["compile-01/compile-" + str(index) + ".stdout"]
        err = files["compile-01/compile-" + str(index) + ".stderr"]
        need(out == obj and err == b"" and identity(out) == row["stdout"] and identity(err) == row["stderr"],
             "complete original compiler streams")
    need(identity(obj) == compile_report["object"] == native_report["object"], "both reports bind same full object")
    need(identity(native) == native_report["native"] and
         identity(files["source/tests/linux_bitmap_initialize_native.c"]) == native_report["harness"], "native inputs")
    need([r["label"] for r in native_report["commands"]] == ["gcc-build", "native"], "exact saved native commands")
    for row in native_report["commands"]:
        need(row["exit_code"] == 0 and row["timeout_seconds"] == 60 and
             row["environment"] == {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, "native command receipts")
        for stream in ("stdout", "stderr"):
            raw = files["native-01/" + row["label"] + "." + stream]
            need(identity(raw) == row[stream], "complete native stream")
            if stream == "stderr" or row["label"] == "gcc-build":
                need(raw == b"", "expected empty original stream")
        need(row["cleanup"]["closed"] is True and row["cleanup"]["signals"] == [] and
             row["cleanup"]["reaped"] == [], "original process closure")
    need(native_report["final_cleanup"]["closed"] is True and
         native_report["final_cleanup"]["signals"] == [] and native_report["final_cleanup"]["reaped"] == [],
         "original final closure")
    oh, os, syms, _ = elf(obj)
    nh, ns, nsyms, programs = elf(native)
    need(oh[1] == 1 and nh[1] == 2, "relocatable object and executable native")
    need(list(os) == ["", ".text", ".symtab", ".strtab", ".shstrtab", ".note.GNU-stack", ".rela.text", ".hia.abi"],
         "all eight original object sections")
    need(oh[6] + oh[12] * 64 == len(obj) and len(obj) == 3200, "exact object EOF")
    need(len(syms) == 4 and os[".symtab"]["info"] == 2 and
         os[".rela.text"]["data"] == b"" and os[".note.GNU-stack"]["data"] == b"", "no external object relocation")
    names = ["native_linux_bitmap_zero", "native_linux_bitmap_fill"]
    need([s["name"] for s in syms[2:]] == names, "exact two global object exports")
    expected_metadata = bytearray(b"HIALVW01" + struct.pack("<3Q", 1, 2, 320))
    for index, name in enumerate(names, 2):
        encoded_name = name.encode()
        expected_metadata.extend(struct.pack("<5Q", 2, len(encoded_name), 2, 3, 12))
        expected_metadata.extend(struct.pack("<16Q", 7, 3, *([0] * 14)))
        expected_metadata.extend(encoded_name + b"\0" * (128 - len(encoded_name)))
        expected_metadata.extend(struct.pack("<3Q", index, 0, 1))
        need(syms[index]["info"] == 18 and syms[index]["other"] == 0 and syms[index]["section_index"] == 1,
             "global function symbol binding")
    expected_metadata = bytes(expected_metadata)
    need(len(expected_metadata) == 672 and os[".hia.abi"]["data"] == expected_metadata ==
         ns[".hia.abi"]["data"], "all original and linked typed metadata bytes")
    text = os[".text"]["data"]
    need(len(text) == 1731 and identity(text) == native_report["canonical_object"]["text"] and
         identity(expected_metadata) == native_report["canonical_object"]["metadata"], "whole reported object sections")
    exported = {s["name"]: s for s in nsyms if s["name"] in names}
    need(set(exported) == set(names), "linked export names")
    base = exported[names[0]]["value"] - syms[2]["value"]
    for index, name in enumerate(names, 2):
        need(exported[name]["value"] == base + syms[index]["value"] and
             exported[name]["bytes"] == syms[index]["bytes"], "same complete native export extents")
    delta = base - ns[".text"]["address"]
    need(0 <= delta <= ns[".text"]["bytes"] - len(text) and
         ns[".text"]["data"][delta:delta + len(text)] == text, "all original HIA text bytes linked unchanged")
    need(all(not (p[1] & 1) for p in programs if p[0] == 0x6474E551), "non-executable GNU stack")
    results = json.loads(files["native-01/native.stdout"])
    counts = list(range(194)) + [255,256,257,511,512,513,4095,4096,4097,65535,65536,65537]
    expected = {"status": "PASS", "ordinary_bit_counts": len(counts),
                "attempts": len(counts) * 18 - 6 + 63 * 2 + 3 * 2 + 8,
                "successes": len(counts) * 12 + 4,
                "short_view_no_write": (len(counts) - 1) * 6 + 3 * 2 + 2,
                "invalid_count_no_write": 63 * 2 + 2,
                "placements": 3, "shapes": 3, "guest_entries": 0}
    # Recount the saved harness's byte comparisons using its x86-64 page geometry.
    compared = 0
    for count in counts:
        required = ((count + 63) // 64) * 8
        capacity = ((required + 32 + 4095) // 4096) * 4096
        compared += capacity * (12 if count == 0 else 18)
    compared += (63 * 2 + 3 * 2) * 64
    expected["whole_buffer_bytes_compared"] = compared
    need(expected == results == native_report["result"], "independently recounted complete native aggregate")
    maximum_bits = 2**32 - 64
    maximum_bytes = ((maximum_bits + 63) // 64) * 8
    need(maximum_bytes == 536870904 and maximum_bits + 63 == 2**32 - 1, "exact nonwrapping boundary")
    data = {"schema": "heptakernel.bitmap-initialize-independent-saved-byte-check.v1",
            "status": "PASS", "source_checkpoint": "874b61fe6740a8070f45496d737960336ed4ec5d",
            "original_manifest": identity(manifest_raw), "archive": identity(packed),
            "archive_member_count": 18, "archive_member_bytes": 67209, "original_members": member_rows,
            "preserved_compiler": identity(compiler), "object": identity(obj), "native": identity(native),
            "whole_text": identity(text), "whole_metadata": identity(expected_metadata),
            "linked_text_base": base, "exports": [{**s, "linked_value": exported[s["name"]]["value"]} for s in syms[2:]],
            "typed_signature": {"parameters": [7, 3], "result": 3, "effects": 12, "contract": 1},
            "actual_original_command_count": 4, "recounted_result": expected,
            "page_size_for_arithmetic_recount": 4096,
            "page_size_evidence": "The saved byte total is consistent with 4096-byte pages; page size was not separately recorded.",
            "maximum_accepted_nbits": maximum_bits, "maximum_required_bytes": maximum_bytes,
            "new_compiler_calls": 0, "new_native_calls": 0, "new_guest_calls": 0,
            "new_Analyzer_calls": 0, "original_checker_functions_executed": 0,
            "limitations": ["The maximum-sized successful write was not executed by the original harness.",
                            "The byte-result oracle is independently authored C, not the complete Linux test suite.",
                            "Valid exclusive mutable views remain a caller obligation.",
                            "No kernel integration, concurrent atomicity or whole-kernel stack qualification is inferred."]}
    out = json.dumps(data, indent=2) + "\n"
    (HERE / "result.json").write_text(out)
    print(json.dumps({"status": "PASS", "report": identity(out.encode()), "members": 18,
                      "whole_text_bytes": len(text), "whole_metadata_bytes": len(expected_metadata),
                      "native_attempts_preserved": results["attempts"], "subject_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
