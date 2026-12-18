from pathlib import Path
import ast
import hashlib
import json
import stat
import struct

ROOT = Path(__file__).resolve().parent

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("nonregular input")
    raw = path.read_bytes()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("input changed")
    return raw

def need(ok, message):
    if not ok:
        raise ValueError(message)

def main():
    raw = regular(ROOT / "compile-01/ether-crc.o")
    need(identity(raw) == {"bytes": 2696, "sha256": "61fa8904a952b2541eb609ef9aac619eed5b16c9b4a32e38f75c02ca5abe886e", "git_blob": "5eac2363de12ea75dd65c4893cae4f6029013f83"}, "actual Ether object")
    original = regular(ROOT / "original/original-frame.py")
    need(identity(original)["git_blob"] == "9db079c9cea596c818119c425f3d9ce5ee15a585", "original canonical method")
    names = ["need", "identity", "canonical_object"]
    selected = [node for node in ast.parse(original).body if isinstance(node, ast.FunctionDef) and node.name in names]
    need(len(selected) == 3 and {node.name for node in selected} == set(names), "exact pure function selection")
    namespace = {"struct": struct, "hashlib": hashlib,
                 "ELF_HEADER": struct.Struct("<16sHHIQQQIHHHHHH"),
                 "SECTION": struct.Struct("<IIQQQQIIQQ"), "SYMBOL": struct.Struct("<IBBHQQ")}
    exec(compile(ast.Module(body=selected, type_ignores=[]), "<pinned-pure-canonical-object>", "exec"), namespace)
    metadata = {"source_export_order": ["native_linux_ether_crc", "native_linux_ether_crc_le"],
                "source_import_order": ["native_linux_crc32_le", "native_linux_bitrev32"],
                "exports": {name: {"parameters": [6], "result": 3, "effects": 10, "call_sites": 0}
                            for name in ["native_linux_ether_crc", "native_linux_ether_crc_le"]},
                "imports": {"native_linux_crc32_le": {"parameters": [3, 6], "result": 3, "effects": 10, "call_sites": 2},
                            "native_linux_bitrev32": {"parameters": [3], "result": 3, "effects": 8, "call_sites": 1}}}
    profile = {"section": ".hia.abi", "magic": "HIALVW01", "records": 4, "external_calls": 3, "contract": 1}
    canonical = namespace["canonical_object"](raw, metadata, profile)
    section_at = struct.unpack_from("<Q", raw, 40)[0]
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, section_at + i * 64) for i in range(8)]
    text = raw[sections[1][4]:sections[1][4] + sections[1][5]]
    rela = raw[sections[6][4]:sections[6][4] + sections[6][5]]
    need(len(rela) == 72, "exact three RELA records")
    expected = [(100, (4 << 32) | 4, -4), (126, (5 << 32) | 4, -4), (262, (4 << 32) | 4, -4)]
    actual = [struct.unpack_from("<QQq", rela, i * 24) for i in range(3)]
    need(actual == expected, "frozen complete relocation triples")
    order = metadata["source_export_order"] + metadata["source_import_order"]
    rows, occupied = [], set()
    counts = {name: 0 for name in metadata["source_import_order"]}
    for offset, info, addend in actual:
        symbol_index, kind = info >> 32, info & 0xffffffff
        need(kind == 4 and addend == -4 and 4 <= symbol_index <= 5, "PLT32 import relocation")
        need(1 <= offset and offset + 4 <= len(text), "CALL displacement bounds")
        need(text[offset - 1] == 0xe8 and text[offset:offset + 4] == bytes(4), "CALL opcode and zero placeholder")
        need(not occupied.intersection(range(offset, offset + 4)), "overlapping relocations")
        occupied.update(range(offset, offset + 4))
        name = order[symbol_index - 2]
        counts[name] += 1
        rows.append({"offset": offset, "symbol_index": symbol_index, "name": name, "type": kind,
                     "type_name": "R_X86_64_PLT32", "addend": addend, "opcode": "e8",
                     "original_displacement_bytes": "00000000", "patch_bytes": 4})
    need(counts == {name: row["call_sites"] for name, row in metadata["imports"].items()}, "import call counts")
    report = {"schema": "heptakernel.ether-crc-canonical-object-and-relocation-review.v1",
              "status": "CANONICAL_OBJECT_AND_THREE_CALL_RELOCATIONS_PASS",
              "object": identity(raw), "original_pure_method": identity(original), "canonical": canonical,
              "metadata": metadata, "profile": profile, "relocation_bytes": identity(rela),
              "relocations": rows, "counts": counts, "displacement_bytes": len(occupied),
              "nonrelocated_text_bytes": len(text) - len(occupied), "full_text_bytes": len(text),
              "linked_relocation_resolution": "PENDING_SEPARATE_THREE_OBJECT_NATIVE_REVIEW",
              "new_HIA_compiler_calls": 0, "GCC_builds": 0, "native_runs": 0, "guest_entries": 0}
    result = (json.dumps(report, indent=2) + "\n").encode()
    with (ROOT / "canonical-object-review.json").open("xb") as stream:
        stream.write(result)
    (ROOT / "canonical-object-review.json").chmod(0o600)
    print(result.decode(), end="")

if __name__ == "__main__":
    main()
