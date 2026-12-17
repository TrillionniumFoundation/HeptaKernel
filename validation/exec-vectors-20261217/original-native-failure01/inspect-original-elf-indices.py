#!/usr/bin/env python3
"""Read existing ELF bytes and reconstruct static rel32 binding. Never load code."""
from pathlib import Path
import hashlib
import json
import struct
import sys

BASE = Path("/tmp/heptakernel-284970/exec100-original-artifact01/selected-original-files/exec-vectors-qualification")
OUT = Path("/tmp/heptakernel-284970/review/exec100-original-elf-index-observation01.json")

def identity(path, raw):
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def c_string(data, at):
    assert 0 <= at < len(data)
    end = data.find(b"\0", at)
    assert end >= at
    return data[at:end].decode("ascii")

def parse(path):
    raw = path.read_bytes()
    assert len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01"
    kind, machine, version = struct.unpack_from("<HHI", raw, 16)
    assert kind in (1, 3) and machine == 62 and version == 1
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    stride, count, shstr = struct.unpack_from("<HHH", raw, 58)
    assert stride == 64 and count and shstr < count
    assert shoff + stride * count <= len(raw)
    headers = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * stride) for i in range(count)]
    row = headers[shstr]
    assert row[1] == 3 and row[4] + row[5] <= len(raw)
    section_names = raw[row[4]:row[4] + row[5]]
    indexed, sections = [], {}
    for i, row in enumerate(headers):
        name = c_string(section_names, row[0])
        assert name not in sections
        if row[1] != 8:
            assert row[4] + row[5] <= len(raw)
        item = dict(index=i, name=name, type=row[1], flags=row[2], address=row[3],
                    offset=row[4], size=row[5], link=row[6], info=row[7],
                    alignment=row[8], stride=row[9],
                    data=b"" if row[1] == 8 else raw[row[4]:row[4] + row[5]])
        indexed.append(item)
        sections[name] = item
    table = sections[".symtab"]
    assert table["type"] == 2 and table["stride"] == 24
    assert table["size"] % 24 == 0 and 0 <= table["link"] < len(indexed)
    strings = indexed[table["link"]]
    assert strings["type"] == 3
    records, symbols = [], {}
    for offset in range(0, table["size"], 24):
        name_at, info, other, section, value, size = struct.unpack_from("<IBBHQQ", table["data"], offset)
        name = c_string(strings["data"], name_at)
        record = dict(index=offset // 24, name=name, info=info, other=other,
                      section=section, value=value, size=size)
        records.append(record)
        if name:
            assert name not in symbols
            symbols[name] = record
    return dict(path=path, raw=raw, identity=identity(path, raw), kind=kind,
                sections=sections, records=records, symbols=symbols)

def relocations(parsed):
    section = parsed["sections"].get(".rela.text")
    if section is None:
        return []
    assert section["type"] == 4 and section["stride"] == 24
    assert section["size"] % 24 == 0
    assert section["link"] == parsed["sections"][".symtab"]["index"]
    assert section["info"] == parsed["sections"][".text"]["index"]
    rows = []
    for offset, info, addend in struct.iter_unpack("<QQq", section["data"]):
        index, kind = info >> 32, info & 0xffffffff
        assert 0 <= index < len(parsed["records"])
        record = parsed["records"][index]
        rows.append(dict(offset=offset, r_info=info, symbol_index=index, type=kind,
                         addend=addend, symbol=dict(record)))
    return rows

files = {
    "caller": BASE / "native/objects/exec-vectors.o",
    "usercopy_plan": BASE / "usercopy-plan/objects/usercopy-plan.o",
    "ownership": BASE / "usercopy-plan/ownership/objects/ownership.o",
    "transfer": BASE / "transfer/transfer/named.o",
}
expected_exports = {
    "caller": {"native_disk_init_exec_vectors"},
    "usercopy_plan": {"native_disk_init_usercopy_plan"},
    "ownership": {"native_disk_init_anon_ownership"},
    "transfer": {"native_disk_init_usercopy"},
}
allowed = {
    "caller": {"native_disk_init_usercopy_plan", "native_disk_init_usercopy"},
    "usercopy_plan": {"native_disk_init_anon_ownership"},
    "ownership": set(),
    "transfer": set(),
}
final = parse(BASE / "native/exec-vectors-static-only.so")
assert final["kind"] == 3
assert not any(s["size"] for s in final["sections"].values() if s["type"] in (4, 9))
text = final["sections"][".text"]
observations, all_parsed = [], [final]
ordinary_metadata = b""
for role, path in files.items():
    obj = parse(path)
    all_parsed.append(obj)
    assert obj["kind"] == 1
    part = obj["sections"][".text"]
    exports = {n: r for n, r in obj["symbols"].items() if r["info"] == 18 and r["section"] == part["index"]}
    assert set(exports) == expected_exports[role]
    bases = {final["symbols"][n]["value"] - r["value"] for n, r in exports.items()}
    assert len(bases) == 1
    base = bases.pop()
    for name, record in exports.items():
        actual = final["symbols"][name]
        assert all(actual[k] == record[k] for k in ("info", "other", "size"))
        assert actual["section"] == text["index"]
    wanted = bytearray(part["data"])
    reloc = relocations(obj)
    for row in reloc:
        offset, name = row["offset"], row["symbol"]["name"]
        assert row["type"] == 4 and row["addend"] == -4
        assert name in allowed[role] and row["symbol"]["section"] == 0
        assert 1 <= offset <= len(wanted) - 4
        assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
        displacement = final["symbols"][name]["value"] - base - offset - 4
        assert -(1 << 31) <= displacement < 1 << 31
        struct.pack_into("<i", wanted, offset, displacement)
        row["linked_displacement"] = displacement
    at = base - text["address"]
    assert at >= 0 and at + len(wanted) <= len(text["data"])
    assert text["data"][at:at + len(wanted)] == wanted
    if ".hia.abi" in obj["sections"]:
        ordinary_metadata += obj["sections"][".hia.abi"]["data"]
    observations.append(dict(role=role, object=obj["identity"], symtab_record_count=len(obj["records"]),
        symbols_in_original_index_order=obj["records"], relocations=reloc, linked_base=base,
        complete_text_bytes=len(wanted), complete_relocated_text_sha256=hashlib.sha256(wanted).hexdigest(),
        complete_text_matches=True))
assert sum(len(row["relocations"]) for row in observations) == 3
assert final["sections"][".hia.abi"]["data"] == ordinary_metadata
caller = all_parsed[1]
assert final["sections"][".hia.uabi"]["data"] == caller["sections"][".hia.uabi"]["data"]
for parsed in all_parsed:
    assert parsed["path"].read_bytes() == parsed["raw"]
report = dict(
    schema="heptakernel.exec100-original-elf-index-static-observation.v1",
    status="PASS_STATIC_ELF_BYTES_ONLY",
    source_commit="50d7de7d80539a6efa691cf6e66fd25d6134e039",
    original_failed_ci_log_git_blob="406f665dc2caa202a2ccb517d22a6ec19163aad3",
    input_kind="Unmodified existing failed-CI artifact bytes",
    parser="Independent standard-library struct parser; no project module imports",
    symbol_index_rule="Read every original 24-byte .symtab record, including null and unnamed records; use r_info >> 32 after checking relocation sh_link",
    linked_library=final["identity"], objects=observations,
    complete_objects_compared=4, external_rel32_relocations_compared=3,
    complete_metadata_bytes_equal=True, original_bytes_reread_unchanged=True,
    original_failed_reports_rewritten=False,
    reviewer_project_imports=0, reviewer_compilations=0, reviewer_elf_loads=0,
    reviewer_native_entries=0, reviewer_privileged_executions=0, reviewer_guest_executions=0,
    source_fix_tested=False, runtime_qualified=False,
    limitation="This reconstructs the already-generated four-object linked bytes. It does not run or qualify the caller, revised builder, host campaign, stack measurement or runtime."
)
OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
print(json.dumps(dict(status=report["status"], output=str(OUT),
    objects=4, relocations=3, elf_loads=0, native_entries=0, report=identity(OUT, OUT.read_bytes())), sort_keys=True))
