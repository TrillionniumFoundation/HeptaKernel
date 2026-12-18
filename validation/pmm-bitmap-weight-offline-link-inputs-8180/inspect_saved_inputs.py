#!/usr/bin/env python3
"""Read saved PMM link inputs only; no compiler, assembler, linker or guest."""
import ast
import base64
import hashlib
import io
import json
import lzma
import os
import signal
import stat
import struct
import sys
import tarfile
import time
from pathlib import Path, PurePosixPath

MAX_ALL = 128 * 1024 * 1024
MAX_ONE = 64 * 1024 * 1024
CHUNK = 65536

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())

def same(raw, wanted, label):
    got = identity(raw)
    need(all(got[k] == wanted[k] for k in ("bytes", "sha256", "git_blob")), label)
    return got

def safe(name):
    p = PurePosixPath(name)
    need(not p.is_absolute() and str(p) == name and all(x not in ("", ".", "..") for x in p.parts), "unsafe path")
    return p

def inventory(root):
    rows = []
    for p in sorted(root.rglob("*")):
        s = p.lstat()
        if stat.S_ISDIR(s.st_mode):
            continue
        need(stat.S_ISREG(s.st_mode), "nonregular physical input")
        need(s.st_size <= MAX_ONE, "member cap")
        rows.append(dict(path=str(p.relative_to(root)), mode=stat.S_IMODE(s.st_mode), **identity(p.read_bytes())))
    need(sum(r["bytes"] for r in rows) <= MAX_ALL, "whole physical cap")
    return rows

def write_new(root, relative, raw):
    safe(relative)
    need(len(raw) <= MAX_ONE, "write member cap")
    current = inventory(root)
    need(sum(r["bytes"] for r in current) + len(raw) <= MAX_ALL, "pending physical cap")
    p = root / relative
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("xb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(raw)
    need(p.read_bytes() == raw, "full readback")
    return dict(path=relative, mode=0o600, **identity(raw))

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2)+"\n").encode()

def original_elf_function(raw, wanted):
    same(raw, wanted, "original ELF reader identity")
    tree = ast.parse(raw, filename="inert-original-elf.py")
    selected = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "elf"]
    need(len(selected) == 1, "single original pure ELF reader")
    namespace = dict(struct=struct)
    exec(compile(ast.Module(body=selected, type_ignores=[]), "inert-original-elf.py", "exec"), namespace)
    return namespace["elf"]

def elf_summary(raw, reader):
    need(raw[:6] == b"\x7fELF\x02\x01" and len(raw) >= 64, "ELF64")
    need(struct.unpack_from("<HH", raw, 16) == (1, 62), "ELF64 x86-64 relocatable")
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    stride, count, names = struct.unpack_from("<HHH", raw, 58)
    need(stride == 64 and 0 < count < 128 and names < count, "bounded section table")
    need(shoff + count * stride <= len(raw), "whole section table")
    for i in range(count):
        s = struct.unpack_from("<IIQQQQIIQQ", raw, shoff+i*64)
        if s[1] != 8:
            need(s[4] <= len(raw) and s[5] <= len(raw)-s[4], "complete section extent")
    e = reader(raw)
    need(len(e["sections"]) == count, "unique section names")
    exports = {n:r for n,r in e["symbols"].items() if r["info"] >> 4 in (1,2) and r["section"] != 0}
    undefined = {n:r for n,r in e["symbols"].items() if r["info"] >> 4 in (1,2) and r["section"] == 0}
    relocations = []
    for name, s in e["sections"].items():
        if s["type"] == 4:
            need(s["stride"] == 24 and s["size"] % 24 == 0, "RELA shape")
            need(s["link"] == e["sections"][".symtab"]["index"], "RELA symtab")
            for at in range(0, s["size"], 24):
                offset, info, addend = struct.unpack_from("<QQq", s["data"], at)
                index = info >> 32
                need(index < len(e["records"]), "relocation symbol")
                relocations.append(dict(section=name, target_section_index=s["info"], offset=offset,
                                        type=info & 0xffffffff, addend=addend,
                                        symbol=e["records"][index]["name"], symbol_index=index))
    sections = {n:{k:v for k,v in s.items() if k != "data"} for n,s in e["sections"].items()}
    for n,s in e["sections"].items():
        if s["type"] != 8:
            sections[n]["identity"] = identity(s["data"])
    return e, dict(identity=identity(raw), sections=sections, exports=exports, undefined=undefined,
                   relocations=relocations)

def main():
    signal.alarm(120)
    started = time.monotonic()
    root = Path(sys.argv[1]).resolve(strict=True)
    need(root.is_dir() and root == Path(sys.argv[1]), "canonical data root")
    need(not (root/"output").exists(), "fresh output")
    before = inventory(root)
    plan_raw = (root/"inputs/inspection-plan.json").read_bytes()
    plan = json.loads(plan_raw)
    need(plan["schema"] == "heptakernel.pmm-bitmap-weight-offline-input-inspection-plan.v1", "plan schema")
    manifest_raw = (root/"inputs/original-manifest.json").read_bytes()
    same(manifest_raw, plan["manifest"], "full original manifest")
    manifest = json.loads(manifest_raw)
    expected = {r["path"]:r for r in manifest["paths"]}
    need(len(expected) == len(manifest["paths"]) == plan["exact_archive_member_count"] == 4266, "whole manifest count")
    need(sum(r["bytes"] for r in expected.values()) == plan["exact_archive_payload_bytes"] == 299913918, "whole payload count")
    selected = {r["path"]:r for r in plan["selected"]}
    need(len(selected) == len(plan["selected"]) <= 96, "selected count")
    need(all(expected[n] == r for n,r in selected.items()), "selected manifest rows")
    part_raws = []
    part_receipts = []
    for r in plan["archive"]["parts"]:
        encoded = (root/("inputs/"+r["path"]+".b64")).read_bytes()
        need(encoded.endswith(b"\n") and not encoded.endswith(b"\n\n"), "canonical base64 newline")
        part = base64.b64decode(encoded[:-1], validate=True)
        need(base64.b64encode(part)+b"\n" == encoded, "canonical base64")
        got = identity(part)
        need(got["bytes"] == r["bytes"] and got["sha256"] == r["sha256"], "original archive part")
        part_raws.append(part)
        part_receipts.append(dict(path=r["path"], **got))
    compressed = b"".join(part_raws)
    need(len(compressed) == plan["archive"]["bytes"] == 3472640 and
         hashlib.sha256(compressed).hexdigest() == plan["archive"]["sha256"], "whole original XZ")
    rows = []
    preserved = {}
    raw_total = 0
    decoder = lzma.LZMAFile(io.BytesIO(compressed), "rb")
    with tarfile.open(fileobj=decoder, mode="r|", bufsize=CHUNK) as tar:
        seen = set()
        for member in tar:
            safe(member.name)
            need(member.isfile() and member.name not in seen and member.name in expected, "whole archive membership")
            row = expected[member.name]
            need(member.size == row["bytes"] and member.mode == row["mode"] and member.size <= MAX_ONE, "member size/mode")
            h = hashlib.sha256()
            g = hashlib.sha1(b"blob "+str(member.size).encode()+b"\0")
            chunks = []
            length = 0
            f = tar.extractfile(member)
            while True:
                data = f.read(CHUNK)
                if not data:
                    break
                h.update(data)
                g.update(data)
                length += len(data)
                if member.name in selected:
                    chunks.append(data)
            need(length == member.size and h.hexdigest() == row["sha256"], "whole member bytes")
            raw_total += length
            seen.add(member.name)
            got = dict(path=member.name, mode=member.mode, bytes=length, sha256=h.hexdigest(), git_blob=g.hexdigest())
            rows.append(got)
            if member.name in selected:
                data = b"".join(chunks)
                preserved[member.name] = data
                write_new(root, "output/preserved/"+member.name, data)
        need(seen == set(expected), "all 4266 members read")
    remainder = decoder.read()
    need(not any(remainder), "only TAR trailing zeros")
    decoder.close()
    need(raw_total == plan["exact_archive_payload_bytes"], "complete payload read")
    source_matches = []
    for row in plan["current_sources"]:
        raw = (root/"inputs/current"/row["path"]).read_bytes()
        same(raw, row, "current source")
        historical = "starting-committed-sources/"+row["path"]
        if historical in preserved and row["path"] != "Makefile":
            need(raw == preserved[historical], "historical source exact match")
        source_matches.append(dict(path=row["path"], historical=historical if historical in preserved else None,
                                   exact_historical_match=historical in preserved and raw == preserved[historical],
                                   identity=identity(raw)))
    cases = json.loads((root/"inputs/current/tests/boot-cases.json").read_bytes())
    packed = b"".join(struct.pack("<6Q", *(c["request"]+c["expected"])) for c in cases["cases"])
    need(packed == preserved["build/boot-cases.bin"], "original bootcases full literal packing")
    reader = original_elf_function((root/"inputs/original-elf.py").read_bytes(), plan["original_elf_reader"])
    supports = []
    for role in plan["support_roles"]+[plan["dishonest"]]:
        raw, base = preserved[role["path"]], preserved[role["base"]]
        parsed, summary = elf_summary(raw, reader)
        parent, parent_summary = elf_summary(base, reader)
        need(set(summary["exports"]) == {role["export"]} and not summary["undefined"], "support exact export/no undefined")
        need(set(parent_summary["exports"]) == {"f0"} and not parent_summary["undefined"], "parent exact f0")
        need(parsed["sections"][".text"]["data"] == parent["sections"][".text"]["data"], "renaming preserves whole text")
        need(not summary["relocations"] and not parent_summary["relocations"], "retained original support has no external relocations")
        supports.append(dict(**role, object=summary, parent=parent_summary, whole_text_unchanged=True))
    report_raw = (root/"inputs/named-consumer-report.json").read_bytes()
    same(report_raw, plan["typed_report"], "original named compile report")
    prior = json.loads(report_raw)
    typed = []
    for r in plan["typed_objects"]:
        encoded = (root/"inputs"/r["base64_file"]).read_bytes()
        data = base64.b64decode(encoded.strip(), validate=True)
        same(data, r["identity"], "retained typed object")
        parsed, summary = elf_summary(data, reader)
        old = next(x for x in prior["typed_closure"]["objects"] if x["label"] == r["label"])
        need(summary["exports"] == old["exports"], "typed exact ELF exports")
        need(identity(parsed["sections"][".text"]["data"]) == old["text"], "typed full text")
        actual = [dict(offset=x["offset"], name=x["symbol"], addend=x["addend"])
                  for x in summary["relocations"]]
        need(actual == old["metadata"]["relocations"], "typed saved CALL set")
        need(all(x["section"] == ".rela.text" and x["type"] == 4 and x["addend"] == -4 for x in summary["relocations"]), "typed rel32 kind")
        summary["label"] = r["label"]
        typed.append(summary)
        write_new(root, "output/typed/"+r["label"]+".o", data)
    need(sum(x["sections"][".hia.abi"]["size"] for x in typed) == 5600 and
         sum(len(x["exports"]) for x in typed) == 11 and
         sum(len(x["undefined"]) for x in typed) == 6 and
         sum(len(x["relocations"]) for x in typed) == 7, "retained 5-object counts")
    boot = []
    support_symbols = set(r["export"] for r in plan["support_roles"])
    typed_symbols = set().union(*(set(x["exports"]) for x in typed))
    need(not (support_symbols & typed_symbols), "support/typed export collision")
    for role in plan["boot_roles"]:
        parsed, summary = elf_summary(preserved[role["path"]], reader)
        allowed = support_symbols | ({"pmm_bitmap_integrity_f0"} if role["variant"] == "noop" else typed_symbols) | {"__kernel_start", "__kernel_end", "__bss_start", "__bss_end"}
        need(set(summary["undefined"]) <= allowed, "all boot undefined symbols resolve")
        need(not (set(summary["exports"]) & allowed), "boot/support duplicate globals")
        boot.append(dict(**role, object=summary, unresolved=[], providers=sorted(allowed)))
    after = inventory(root)
    result = dict(schema="heptakernel.pmm-bitmap-weight-offline-input-inspection.v1",
                  status="SAVED_INPUT_BYTES_AND_SYMBOL_CLOSURE_PASS",
                  source_checkpoint=plan["checkpoint"], source=identity(Path(__file__).read_bytes()),
                  plan=identity(plan_raw), original_manifest=identity(manifest_raw),
                  archive=dict(**identity(compressed), parts=part_receipts, members=len(rows), payload_bytes=raw_total,
                               complete_original_members_hash_checked=True, expanded_tree_materialized=False),
                  selected_members=[r for r in rows if r["path"] in selected],
                  selected_payload_bytes=sum(r["bytes"] for r in selected.values()),
                  source_matches=source_matches, bootcases=dict(cases=len(cases["cases"]), identity=identity(packed)),
                  support=supports, retained_typed_objects=typed, boot=boot,
                  retained_typed_report=identity(report_raw),
                  current_successor_link_images=None, compiler_calls=0, assembler_calls=0, linker_calls=0,
                  objcopy_calls=0, analyzer_calls=0, native_calls=0, guest_calls=0,
                  original_elf_only_selected_function="elf",
                  physical_before=dict(files=len(before), bytes=sum(r["bytes"] for r in before)),
                  physical_before_report=dict(files=len(after), bytes=sum(r["bytes"] for r in after)),
                  elapsed_seconds=time.monotonic()-started)
    result_raw = json_bytes(result)
    write_new(root, "output/report.json", result_raw)
    final = inventory(root)
    print(json.dumps(dict(status=result["status"], report=identity(result_raw), selected=len(selected),
                          all_members=len(rows), original_payload_bytes=raw_total,
                          physical_files=len(final), physical_bytes=sum(r["bytes"] for r in final),
                          subjects=0)), flush=True)

if __name__ == "__main__":
    main()
