#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute native PMM/first-claim composition with independent stage models.

Late PMM refusal permits only its existing private scratch ranges to vary.
These observed bytes are retained and excluded from comparison credit.
Controlled imports receive no real-provider or guest execution credit.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory-start tests require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import disk_init_memory_start_build_support as native
import test_disk_init_pmm as pmm_fixtures
import test_disk_init_pmm_reference as pmm_reference
import test_disk_init_user_memory_claim as claim_fixtures
import test_disk_init_user_memory_claim_reference as claim_reference

MASK=(1<<64)-1
MEMORY_BYTES,PMM_AT,CLAIM_AT=61504,36864,49216
SHAPES=[16384,MEMORY_BYTES,32]
GAPS=((4096,32768),(49152,64))
PMM_PRIVATE=((128,4176),(4320,32),(4352,32),(4384,24),(4416,4096))
sha,identity=native.sha,native.identity


class Root:
    def __init__(self,raw):
        self.owner=C.create_string_buffer(b"\x69"*32+bytes(raw)+b"\xb7"*32,len(raw)+64)
        self.pointer=C.addressof(self.owner)+32

    def read(self):
        raw=self.owner.raw
        assert raw[:32]==b"\x69"*32 and raw[-32:]==b"\xb7"*32
        return raw[32:-32]


def word(raw,at):
    return struct.unpack_from("<Q",raw,at)[0]


def put(raw,at,value):
    struct.pack_into("<Q",raw,at,value&MASK)


def memory(work,metadata,claim_work,marker=17):
    assert (len(work),len(metadata),len(claim_work))==(12288,4096,12288)
    raw=bytearray((i*17+marker)&255 for i in range(MEMORY_BYTES))
    raw[:4096],raw[PMM_AT:PMM_AT+12288],raw[CLAIM_AT:]=metadata,work,claim_work
    return bytes(raw)


def predict(before,lengths,control=None):
    boot,initial_memory,initial_counters=before
    after=[boot,bytearray(initial_memory),bytearray(initial_counters)]
    result=dict(calls=[],unconstrained_memory_ranges=[],pmm_status=None,claim_status=None,
                physical_pages=[],pmm_publication_allowed=False,claim_publication_allowed=False)
    if lengths!=SHAPES:
        return dict(result,status=(-22)&MASK,after=list(map(bytes,after)))
    put(after[2],0,word(initial_counters,0)+1)
    result["calls"].append("pmm")
    if control is None:
        pmm=pmm_reference.model(boot,initial_memory[PMM_AT:PMM_AT+12288],initial_memory[:4096])
        status=pmm["status"];after[1][:4096]=pmm["metadata"]
        if pmm["work"] is None:
            assert status!=0 and pmm["private_scratch_may_change"]
            assert pmm["receipt"]==initial_memory[PMM_AT:PMM_AT+128]
            result["unconstrained_memory_ranges"]=[[PMM_AT+start,size] for start,size in PMM_PRIVATE]
        else:
            after[1][PMM_AT:PMM_AT+12288]=pmm["work"]
        result["pmm_publication_allowed"]=pmm["publication_allowed"]
    else:
        status=control[0];after[1][PMM_AT+128]=0xa1
        if status==0:after[1][0]=0xb2
    result["pmm_status"]=status;put(after[2],8,status)
    if status:return dict(result,status=status,after=list(map(bytes,after)))
    put(after[2],16,word(initial_counters,16)+1);result["calls"].append("claim")
    if control is None:
        # Stage two consumes only the first-stage MODEL, never native output.
        claim=claim_reference.reference(pmm,initial_work=initial_memory[CLAIM_AT:],
                                        initial_metadata=pmm["metadata"])
        status=claim["status"]
        after[1][:4096],after[1][CLAIM_AT:]=claim["metadata"],claim["work"]
        assert claim["pmm_work"]==pmm["work"]
        result["physical_pages"]=claim["physical_pages"]
        result["claim_publication_allowed"]=claim["publication_allowed"]
    else:
        status=control[1];after[1][CLAIM_AT+256]=0xc3
        if status==0:after[1][4095]=0xd4
    result["claim_status"]=status;put(after[2],24,status)
    return dict(result,status=status,after=list(map(bytes,after)))


def real_cases():
    for index,(label,boot,work,metadata) in enumerate(pmm_fixtures.cases()):
        if (len(work),len(metadata))!=(12288,4096):
            continue
        claim_work=claim_fixtures.scratch(12288,0x31+index,256)
        yield dict(label="pmm-"+label,boot=boot,memory=memory(work,metadata,claim_work,index),
                   replay=label=="ordinary-64m")
    for index,(label,boot,pool_fill,claim_fill) in enumerate(claim_fixtures.pool_cases()):
        work=bytes(12288) if pool_fill==0 else claim_fixtures.scratch(12288,pool_fill)
        claim_work=bytes(12288) if claim_fill==0 else claim_fixtures.scratch(12288,claim_fill,256)
        yield dict(label="claim-"+label,boot=boot,memory=memory(work,bytes(4096),claim_work,index+71),
                   replay=label in ("exactly-six-contiguous","exactly-six-fragmented"))
    boot=pmm_reference.boot_fixture()
    base=memory(pmm_fixtures.scratch(0x57),bytes(4096),claim_fixtures.scratch(12288,0x39,256))
    for at in (0,7,8,40,127,128,223,255):
        changed=bytearray(base);changed[CLAIM_AT+at]=1
        yield dict(label=f"busy-claim-receipt-{at}",boot=boot,memory=bytes(changed))
    for pages in (1,5):
        limited=pmm_reference.boot_fixture([(pmm_reference.WINDOW_LOW,pages*4096,1,1)])
        changed=bytearray(base);changed[CLAIM_AT]=1
        yield dict(label=f"busy-claim-precedes-shortage-{pages}",boot=limited,memory=bytes(changed))
    invalid_boot=pmm_fixtures.setword(boot,32,0)
    for label,at in (("metadata",4095),("pmm-receipt",PMM_AT+127)):
        changed=bytearray(base);changed[at]=1
        yield dict(label="busy-"+label+"-precedes-bad-boot",boot=invalid_boot,memory=bytes(changed))
    for root,wanted in ((1,MEMORY_BYTES),(2,32)):
        for length in (0,wanted-1,wanted+1):
            lengths=list(SHAPES);lengths[root]=length
            yield dict(label=f"outer-root-{root}-length-{length}",boot=boot,memory=base,lengths=lengths)


DOUBLES=r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
static const unsigned char *boot;
static unsigned char *memory, *counters;
static uint64_t previous[4], pmm_code, claim_code;
static uint32_t pmms, claims, bad;
static uint64_t word(const unsigned char *p) { uint64_t x; memcpy(&x,p,8); return x; }
void configure(const unsigned char *b,unsigned char *m,unsigned char *c,uint64_t p,uint64_t q) {
 boot=b; memory=m; counters=c; pmm_code=p; claim_code=q; pmms=claims=bad=0;
 for(size_t i=0;i<4;i++) previous[i]=word(c+8*i);
}
uint64_t observations(void) { return pmms | ((uint64_t)claims<<16) | ((uint64_t)bad<<32); }
uint64_t native_disk_init_pmm(const unsigned char *b,size_t bn,unsigned char *w,size_t wn,unsigned char *m,size_t mn) {
 pmms++;
 if(b!=boot || bn!=16384 || w!=memory+36864 || wn!=12288 || m!=memory || mn!=4096 || claims ||
    word(counters)!=previous[0]+1 || word(counters+8)!=previous[1] ||
    word(counters+16)!=previous[2] || word(counters+24)!=previous[3]) bad++;
 w[128]=0xa1; if(!pmm_code)m[0]=0xb2;
 return pmm_code;
}
uint64_t native_disk_init_user_memory_claim(const unsigned char *p,size_t pn,unsigned char *m,size_t mn,unsigned char *w,size_t wn) {
 claims++;
 if(p!=memory+36864 || pn!=12288 || m!=memory || mn!=4096 || w!=memory+49216 || wn!=12288 || pmms!=1 || pmm_code ||
    word(counters)!=previous[0]+1 || word(counters+8)!=0 ||
    word(counters+16)!=previous[2]+1 || word(counters+24)!=previous[3] || p[128]!=0xa1 || m[0]!=0xb2) bad++;
 w[256]=0xc3; if(!claim_code)m[4095]=0xd4;
 return claim_code;
}
"""


def load_function(path):
    library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes,function.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint64
    parsed=native.elf(Path(path).read_bytes())
    base=C.cast(function,C.c_void_p).value-parsed["symbols"][native.EXPORT]["value"]
    section=parsed["sections"][".text"]
    def reread():
        assert C.string_at(base+section["address"],section["size"])==section["data"]
    reread()
    return library,function,reread


def invoke(function,case,index,stream,library=None):
    if "before" in case:
        before=list(case["before"])
    else:
        pmm_count,claim_count=case.get("counts",(index+9,MASK-index))
        before=[case["boot"],case["memory"],struct.pack("<4Q",pmm_count,
                0xdeadbeef00000000|index,claim_count,0xcafef00d00000000|index)]
    lengths=case.get("lengths",[len(raw) for raw in before])
    control=case.get("control")
    expected=predict(before,lengths,control)
    roots=[Root(raw) for raw in before]
    spans=sorted((C.addressof(root.owner),C.addressof(root.owner)+len(root.owner)) for root in roots)
    assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    if library is not None:
        library.configure(*(root.pointer for root in roots),*control)
    status=int(function(*(part for root,length in zip(roots,lengths) for part in (root.pointer,length))))
    actual=[root.read() for root in roots]
    assert status==expected["status"],(case["label"],status,expected["status"])
    assert actual[0]==before[0]==expected["after"][0]
    assert actual[2]==expected["after"][2],(case["label"],"counters")
    allowed=bytearray(len(actual[1]))
    for start,size in expected["unconstrained_memory_ranges"]:
        allowed[start:start+size]=bytes([1])*size
    assert all(ok or a==b for ok,a,b in zip(allowed,actual[1],expected["after"][1])),(case["label"],"memory")
    for start,size in GAPS:
        assert actual[1][start:start+size]==before[1][start:start+size]
    calls=None
    if library is not None:
        observed=int(library.observations())
        assert observed>>32==0,(case["label"],observed)
        calls=["pmm"]*(observed&65535)+["claim"]*((observed>>16)&65535)
        assert calls==expected["calls"]
    row=dict(label=case["label"],status="PASS",actual=status,expected=expected["status"],
        controlled_providers=control,expected_calls=expected["calls"],instrumented_calls=calls,
        pmm_status=expected["pmm_status"],claim_status=expected["claim_status"],
        physical_pages=expected["physical_pages"],declared_lengths=lengths,
        unconstrained_memory_ranges=expected["unconstrained_memory_ranges"],
        observed_root_bytes=sum(map(len,actual)),exact_compared_bytes=sum(map(len,actual))-sum(allowed),
        allowed_private_scratch_bytes_not_counted=sum(allowed),full_memory_compared=not any(allowed),
        gap_bytes_compared=sum(size for _,size in GAPS),guard_bytes_compared=192,
        before_hex=[raw.hex() for raw in before],after_hex=[raw.hex() for raw in actual])
    stream.write(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n")
    return {key:value for key,value in row.items() if key not in ("before_hex","after_hex")},expected["after"]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    built=native.verify(json.loads(args.native_report.read_bytes()))
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema="heptakernel.disk-init-memory-start-host.v1",status="FAIL",
        runtime_qualified=False,guest_executions=0,full_linux_acceptance="HOLD",
        native_report=identity(args.native_report),commands=[])
    try:
        paths={Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            name=getattr(module,"__file__",None)
            if name:
                path=Path(name).resolve()
                if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
        report["source_inputs"]={str(path.relative_to(ROOT)):identity(path) for path in sorted(paths)}
        for name,row in report["source_inputs"].items():
            destination=output/"inputs"/name
            destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_bytes((ROOT/name).read_bytes())
            assert sha(destination.read_bytes())==row["sha256"]
        report["tools"]={name:identity(Path(shutil.which(name)).resolve()) for name in ("cc","ld")}
        report["tools"]["python"]=identity(Path(sys.executable).resolve())
        real_library,function,reread_real=load_function(built["shared_library"]["path"])
        src,obj,shared=output/"provider-controls.c",output/"provider-controls.o",output/"caller-controls.so"
        src.write_text(DOUBLES)
        commands=[
            [report["tools"]["cc"]["path"],"-O2","-Wall","-Wextra","-Werror","-fPIC","-fno-stack-protector","-c",str(src),"-o",str(obj)],
            [report["tools"]["ld"]["path"],"-shared","-Bsymbolic","-z","noexecstack","-o",str(shared),built["caller"]["path"],str(obj)],
        ]
        for index,argv in enumerate(commands):
            if index==1:
                inputs=[built["caller"]["path"],str(obj)]
                hashes=[built["caller"]["object_sha256"],sha(obj.read_bytes())]
                with native.prior.sealed_objects(inputs,hashes) as sealed:
                    argv=argv[:-2]+sealed["paths"]
                    completed=subprocess.run(argv,capture_output=True,timeout=60,pass_fds=sealed["descriptors"])
                    native.prior.verify_originals(inputs,sealed["payloads"])
                    report["controlled_link_sealed_inputs"]=dict(object_sha256=sealed["sha256"],seals=sealed["seals"])
            else:
                completed=subprocess.run(argv,capture_output=True,timeout=60)
            for channel in ("stdout","stderr"):
                (output/f"command-{index}.{channel}").write_bytes(getattr(completed,channel))
            report["commands"].append(dict(argv=list(map(str,argv)),returncode=completed.returncode,
                stdout=identity(output/f"command-{index}.stdout"),stderr=identity(output/f"command-{index}.stderr")))
            assert completed.returncode==0,completed.stderr
        controlled,control_function,reread_control=load_function(shared)
        controlled.configure.argtypes,controlled.configure.restype=[C.c_void_p]*3+[C.c_uint64]*2,None
        controlled.observations.argtypes,controlled.observations.restype=[],C.c_uint64
        rows=[]
        with gzip.open(output/"calls.jsonl.gz","wt",encoding="utf-8") as stream:
            for case in real_cases():
                row,predicted_after=invoke(function,case,len(rows),stream)
                rows.append(row)
                if case.get("replay"):
                    assert row["actual"]==0 and row["full_memory_compared"]
                    replay=dict(label=case["label"]+"-replay",before=predicted_after)
                    row,_=invoke(function,replay,len(rows),stream)
                    assert row["actual"]==(-16)&MASK and row["expected_calls"]==["pmm"]
                    rows.append(row)
            boot=pmm_reference.boot_fixture()
            data=memory(pmm_fixtures.scratch(0x93),bytes(4096),claim_fixtures.scratch(12288,0x81,256))
            statuses=(0,1,8,0xffffffff,0x100000000,0x8000000000000000,0xdeadbeef01234567,MASK-21,MASK-15,MASK)
            for pmm_status in statuses:
                for claim_status in statuses:
                    for counts in ((0,0),(MASK,5),(7,MASK),(MASK,MASK)):
                        case=dict(label=f"controlled-{pmm_status}-{claim_status}-{counts[0]}-{counts[1]}",
                            boot=boot,memory=data,counts=counts,control=(pmm_status,claim_status))
                        row,_=invoke(control_function,case,len(rows),stream,controlled)
                        rows.append(row)
        reread_real();reread_control()
        native.verify(built)
        assert identity(args.native_report)==report["native_report"]
        for name,row in report["source_inputs"].items():
            assert identity(ROOT/name)==row and sha((output/"inputs"/name).read_bytes())==row["sha256"]
        for row in report["tools"].values():assert identity(row["path"])==row
        real=[row for row in rows if row["controlled_providers"] is None]
        controls=[row for row in rows if row["controlled_providers"] is not None]
        report.update(status="PASS",native_calls=len(rows),real_coordinator_calls=len(real),controlled_coordinator_calls=len(controls),
            successful_real_cases=sum(row["actual"]==0 for row in real),
            real_pmm_refusals=sum(row["pmm_status"] not in (None,0) for row in real),
            real_claim_refusals=sum(row["claim_status"] not in (None,0) for row in real),
            shape_refusals=sum(not row["expected_calls"] for row in real),
            replay_refusals=sum(row["label"].endswith("-replay") for row in real),
            real_expected_provider_entries={name:sum(name in row["expected_calls"] for row in real) for name in ("pmm","claim")},
            controlled_instrumented_provider_entries={name:sum(name in row["instrumented_calls"] for row in controls) for name in ("pmm","claim")},
            observed_root_bytes=sum(row["observed_root_bytes"] for row in rows),
            exact_root_bytes_compared=sum(row["exact_compared_bytes"] for row in rows),
            allowed_private_scratch_bytes_not_counted=sum(row["allowed_private_scratch_bytes_not_counted"] for row in rows),
            complete_gap_bytes_compared=sum(row["gap_bytes_compared"] for row in rows),
            complete_guard_bytes_compared=sum(row["guard_bytes_compared"] for row in rows),
            full_u64_statuses_saved_and_forwarded=True,stage_two_oracle_uses_only_modeled_stage_one=True,
            original_four_provider_objects_preserved=True,all_sources_tools_and_native_inputs_reread=True,
            complete_loaded_text_unchanged=True,trace=identity(output/"calls.jsonl.gz"),
            controlled_library=identity(shared),controlled_source=identity(src),cases=rows)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error))
        raise
    finally:
        native.write_json(output/"report.json",report)
    print(json.dumps({name:report[name] for name in ("status","native_calls","real_coordinator_calls",
        "controlled_coordinator_calls","successful_real_cases","real_pmm_refusals","real_claim_refusals",
        "shape_refusals","exact_root_bytes_compared")}))


if __name__=="__main__":
    main()
