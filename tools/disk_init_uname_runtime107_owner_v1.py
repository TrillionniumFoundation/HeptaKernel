#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back the exact native UTS graph without loading or executing its code."""
from __future__ import annotations
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("UTS graph readback requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_uname64_initial_v1 as author
import hia_view_prelink24 as prelink
from hia_link_scalar_support import elf,sha
from hia_link_views_support import bundle

def require(condition,message):
    if not condition: raise ValueError(message)

def shared_bindings(raws,shared):
    """Bind complete original text, export offsets and every resolved rel32."""
    require(struct.unpack_from("<HHI",shared,16)==(3,62,1),"Expected native shared ELF64")
    final=elf(shared)
    require(".rela.dyn" not in final["sections"] and ".rela.plt" not in final["sections"],
            "Dynamic relocations in admitted UTS graph")
    text=final["sections"][".text"]
    require(text["type"]==1 and text["flags"]==6,"Wrong linked text section")
    require(not [r for r in final["symbols"].values() if r["name"] and r["section"]==0],
            "Undefined UTS graph symbol")
    providers={}
    originals=[elf(raw) for raw in raws]
    for original in originals:
        section=original["sections"][".text"]
        for name,row in original["symbols"].items():
            if row["info"]==18 and row["section"]==section["index"]:
                require(name not in providers,"Duplicate UTS graph provider")
                providers[name]=row
    rows=[];spans=[]
    for raw,original in zip(raws,originals,strict=True):
        source=original["sections"][".text"]
        exports={n:r for n,r in original["symbols"].items()
                 if r["info"]==18 and r["section"]==source["index"]}
        require(exports,"UTS object has no text exports")
        bases=set()
        for name,row in exports.items():
            target=final["symbols"][name]
            require(target["info"]==18 and target["section"]==text["index"]
                    and target["size"]==row["size"],"UTS export shape changed")
            bases.add(target["value"]-row["value"])
        require(len(bases)==1,"UTS export offsets changed")
        base=bases.pop();expected=bytearray(source["data"])
        require(text["address"]<=base and base+len(expected)<=text["address"]+text["size"],
                "UTS object outside linked text")
        reloc=original["sections"][".rela.text"]
        require(reloc["type"]==4 and reloc["stride"]==24 and reloc["size"]%24==0,"Wrong UTS RELA section")
        changed=set();relocations=[]
        for at in range(0,reloc["size"],24):
            offset,info,addend=struct.unpack_from("<QQq",reloc["data"],at)
            imported=original["records"][info>>32];name=imported["name"]
            require(name in providers and imported["section"]==0 and info&0xffffffff==4 and addend==-4,
                    "Unexpected UTS relocation")
            require(1<=offset and offset+4<=len(expected) and expected[offset-1]==0xe8
                    and expected[offset:offset+4]==bytes(4),"Wrong UTS direct-call operand")
            touched=set(range(offset,offset+4));require(not changed&touched,"Overlapping UTS relocation");changed|=touched
            displacement=final["symbols"][name]["value"]+addend-base-offset
            require(-(1<<31)<=displacement<(1<<31),"UTS rel32 overflow")
            struct.pack_into("<i",expected,offset,displacement)
            relocations.append(dict(offset=offset,symbol=name,displacement=displacement))
        start=base-text["address"]
        require(text["data"][start:start+len(expected)]==expected,"Tested UTS library differs from admitted object")
        rows.append(dict(object_sha256=sha(raw),original_text_sha256=sha(source["data"]),
                         linked_text_sha256=sha(expected),only_declared_rel32_changed=True,relocations=relocations))
        spans.append((base,base+len(expected)))
    spans.sort()
    require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"UTS object text overlaps")
    require(final["sections"][".hia.abi"]["data"]==
            b"".join(p["sections"][".hia.abi"]["data"] for p in originals),"Linked UTS metadata changed")
    return rows

def binding(report):
    built=report["build"];objects=built["objects"];gate=built["graph"]["prelink"]
    paths=[author.FRAME_SOURCE,author.OWNER_SOURCE,author.PROVIDER]
    require(len(objects)==len(paths)==3,"Wrong UTS graph inventory")
    raws=[];files=[]
    for row,source in zip(objects,paths,strict=True):
        path=Path(row["path"]);raw=path.read_bytes();parsed=elf(raw)
        require(path.stem==source.stem,"UTS object order changed")
        require(path.with_suffix(".hepta").read_bytes()==source.read_bytes()
                and row["source_sha256"]==sha(source.read_bytes()),"Compiled UTS source changed")
        require(row["object_sha256"]==sha(raw) and row["text_bytes"]==parsed["sections"][".text"]["size"]
                and row["text_sha256"]==sha(parsed["sections"][".text"]["data"]),"UTS object receipt changed")
        for number in range(2):
            stdout=path.with_name(path.stem+f".compile-{number}.stdout")
            stderr=path.with_name(path.stem+f".compile-{number}.stderr")
            require(stdout.read_bytes()==raw and stderr.read_bytes()==b"","UTS repeated compiler output changed")
            files.extend([stdout,stderr])
        files.extend([path,path.with_suffix(".hepta")]);raws.append(raw)
    library=Path(built["library"]["path"])
    bindings=shared_bindings(raws,library.read_bytes())
    require(bindings==built["graph"]["linked"]["bindings"],"Saved UTS native bindings changed")
    admission=library.parent.parent
    payload,answer,workspace=[(admission/name).read_bytes() for name in
                              ("bundle.bin","gate-output.bin","gate-workspace.bin")]
    require(payload==bundle(raws) and sha(payload)==gate["input_sha256"],"Admitted UTS bundle differs")
    require(len(answer)==256 and answer[:8]==b"HIALVO01" and struct.unpack_from("<3Q",answer,8)==(3,5,2)
            and list(struct.unpack_from("<3Q",answer,32))==gate["order"]
            and sorted(gate["order"])==[0,1,2] and answer[56:]==bytes(200)
            and sha(answer)==gate["output_sha256"],"Saved UTS gate output differs")
    require(len(workspace)==65536 and sha(workspace)==gate["workspace_sha256"],"UTS gate workspace changed")
    lock=prelink.load_lock();native=gate["native_gate"]
    gate_raw=(admission/"gate.o").read_bytes();gate_library=elf((admission/"gate.so").read_bytes())
    require((admission/"gate.hepta").read_bytes()==prelink.SOURCE.read_bytes()
            and (admission/"gate.stdout").read_bytes()==gate_raw
            and (admission/"gate.stderr").read_bytes()==b"","Original native gate compilation changed")
    for field in ("source_sha256","object_sha256","compiler_sha256"):
        require(native[field]==lock[field],"Native gate lock differs: "+field)
    require(sha(gate_raw)==lock["object_sha256"]
            and native["lock_sha256"]==sha(prelink.LOCK_PATH.read_bytes())
            and native["loaded_complete_text_sha256"]==lock["text_sha256"]
            and sha(gate_library["sections"][".text"]["data"])==lock["text_sha256"]
            and gate_library["sections"][".text"]["data"]==elf(gate_raw)["sections"][".text"]["data"],
            "Native admission gate text changed")
    require(gate["linux_memfd_seals"]==15 and gate["object_capacity"]==24
            and gate["output_bytes"]==256 and gate["selected_by_object_count"] is True,
            "Original admission scope differs")
    files.extend([library]+[admission/name for name in
        ("bundle.bin","gate-output.bin","gate-workspace.bin","gate.hepta","gate.stdout","gate.stderr","gate.o","gate.so")])
    receipts={str(path):dict(bytes=path.stat().st_size,sha256=sha(path.read_bytes())) for path in files}
    return dict(schema="heptakernel.uname-runtime107-owner-readback.v1",status="BOUND",bindings=bindings,
                evidence_files=receipts,complete_compiler_outputs_bound=True,complete_tested_library_text_bound=True,
                native_admission_inputs_bound=True,new_native_calls=0,full_linux_acceptance="HOLD")
