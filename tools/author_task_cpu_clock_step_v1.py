#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a staged ordinary HPET-domain to CPU-interval update transaction."""
from __future__ import annotations
import argparse,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("CPU clock source checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_task_cpu_intervals_v1 as cpu
import author_task_accounting_owner as accounting
import author_hpet_clock_domain_v1 as clock
SOURCE=Path("src/task_cpu_clock_step_v1.hepta")
ABI=Path("compatibility/task-cpu-clock-step-v1-abi.json")
EXPORTS=("native_task_cpu_clock_step_v1",)
CLOCK_SAMPLE="native_hpet_clock_domain_sample_v1"
CPU_UPDATE="native_task_cpu_intervals_update_v1"
FUNCTIONS=EXPORTS+("ccs_copy","ccs_read","ccs_write")
PINS={
    "compatibility/hpet-clock-domain-v1-abi.json": "d84dd658cee41588874b5aa76cdc7acf9dbae905ea7b8e56dc0ba59b841a1a54",
    "compatibility/task-cpu-intervals-v1-abi.json": "40bc1aea17f40e72e62b72b08c5e992a4184d325f0716a4437599d485733c479",
    "src/hpet_clock_domain_v1.hepta": "9007507041c06d79539f1daa5a06bbc69fd120a48fee7f1d1523ab6ebc2fedaf",
    "src/hpet_epoch_ns_values_v1.hepta": "feae3576b891fa724a2da0c28c48fcecc9e9638348effcf846b005391d33cdf0",
    "src/task_cpu_intervals_v1.hepta": "d89096825f577a285535fb15a6ed2379ed11c78bcbd091f310f15c58a58a8aa2",
    "tests/hpet_clock_domain_v1_oracle.py": "6f60207283512d334d221ab936cfe69d8f9aa4febb290aa8df9608077f17c43b",
    "tests/task_cpu_intervals_v1_oracle.py": "66733ae4d25e29c7e49095d74203cc57894cba7d2288a8e50458bf08844096cc",
    "tools/author_hpet_clock_domain_v1.py": "f64f3ed6ba3a464fd519967642139c66faa2e5672137aaf28130d168c8ccedc7",
    "tools/author_task_accounting_owner.py": "88584a0eab41fc74ef86d3f69b4029e88f7ecd29fa0ae8c08e704f40fb1285f3",
    "tools/author_task_cpu_intervals_v1.py": "e08c0d06b00ff98eba1124f01524eec6a995467a3637882039f97907460273f0"
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
class Code(cpu.Code):
    def read(self,root,word):
        at=self.const(word*8,"usize")
        return self.value("u64",f'call({root},{at}) {{"function":"ccs_read"}}')
    def store(self,root,word,value):
        at=self.const(word*8,"usize")
        self.value("u32",f'call({root},{at},{value}) {{"function":"ccs_write"}}')
def borrow(c,root,offset,size,mutable=False):
    lo,count=c.const(offset,"usize"),c.const(size,"usize")
    return c.value("mutbuf" if mutable else "readbuf",
        f'borrow.{"mut" if mutable else "read"}_range({root},{lo},{count})')
def end(c,view):c.line(f"_ = loan.end({view})")
def copy(c,work,source,destination,size):
    read=borrow(c,work,source,size)
    write=borrow(c,work,destination,size,True)
    c.value("u32",f'call({read},{write}) {{"function":"ccs_copy"}}')
    end(c,write);end(c,read)
def bridge():
    c=Code(EXPORTS[0],"domain:readbuf,packet:readbuf,workspace:mutbuf","u64","read,write,trap")
    cpu.shape(c,(("domain",64),("packet",112),("workspace",448)),"clock(domain,packet,workspace)")
    c.block("clock","clock_domain:readbuf,clock_packet:readbuf,clock_workspace:mutbuf")
    sample=borrow(c,"clock_packet",0,64)
    work=borrow(c,"clock_workspace",128,128,True)
    status=c.value("u64",f'call(clock_domain,{sample},{work}) {{"function":"{CLOCK_SAMPLE}"}}')
    end(c,work);end(c,sample)
    okay=c.eq(status,c.const(0))
    c.line(f"branch {okay} stage(clock_packet,clock_workspace) refused({status})")
    c.block("stage","stage_packet:readbuf,stage_workspace:mutbuf")
    copy(c,"stage_workspace",0,320,128)
    result=borrow(c,"stage_workspace",200,32)
    incarnation,now=c.read(result,0),c.read(result,1)
    end(c,result)
    values=[c.read("stage_packet",i) for i in (8,9,10,11)]
    values+=[incarnation,now,c.read("stage_packet",12),c.read("stage_packet",13)]
    for word,value in enumerate(values,32):c.store("stage_workspace",word,value)
    request=borrow(c,"stage_workspace",256,64)
    staged=borrow(c,"stage_workspace",320,128,True)
    status=c.value("u64",f'call({request},{staged}) {{"function":"{CPU_UPDATE}"}}')
    end(c,staged);end(c,request)
    okay=c.eq(status,c.const(0))
    c.line(f"branch {okay} commit(stage_workspace) refused({status})")
    c.block("commit","commit_workspace:mutbuf")
    copy(c,"commit_workspace",320,0,128)
    c.line(f"ret({c.const(0)})")
    c.block("refused","refused_status:u64");c.line("ret(refused_status)")
    c.retcode("bad_shape",1)
    return c.finish()
def generated(root=ROOT):
    root=Path(root)
    for name,wanted in PINS.items():assert sha((root/name).read_bytes())==wanted,name
    cpu.check(root);clock.check(root)
    assert accounting.render().encode("ascii")==(root/"src/task_accounting_owner.hepta").read_bytes()
    copied=accounting.HELPERS[accounting.HELPERS.index("fn ao_copy("):].replace("ao_copy","ccs_copy")
    scalars=cpu.HELPERS[cpu.HELPERS.index("fn cpu_read("):].replace("cpu_read","ccs_read").replace("cpu_write","ccs_write")
    raw=("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+EXPORTS[0]+")\n"+
         "import "+CLOCK_SAMPLE+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"+
         "import "+CPU_UPDATE+"(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"+
         bridge()+copied+scalars).encode("ascii")
    abi=dict(schema="heptakernel.task-cpu-clock-step-abi.v1",source=str(SOURCE),source_sha256=sha(raw),profile="hepta.hia.program.disjoint.v1",
        exports=[dict(name=EXPORTS[0],parameters=["readbuf","readbuf","mutbuf"],root_bytes=[64,112,448],result="u64",effects=["read","write","trap"],register_words=6)],
        imports=[dict(name=CLOCK_SAMPLE,parameters=["readbuf","readbuf","mutbuf"],result="u64",effects=["read","write","trap"],register_words=6),dict(name=CPU_UPDATE,parameters=["readbuf","mutbuf"],result="u64",effects=["read","write","trap"],register_words=4)],
        complete_graph=dict(objects=4,exports=7,ABI_records=10,external_relocations=3,complete_original_clock_domain=True,complete_original_converter=True,complete_original_CPU=True),
        domain=dict(bytes=64,immutable=True,original_complete_validation=True),
        packet=dict(bytes=112,sample=[0,64],control=[64,112],control_fields=["version1","tid","task_incarnation","expected_CPU_revision","target_phase","reserved_zero"]),
        workspace=dict(bytes=448,public_owner=[0,128],private_clock_workspace=[128,256],private_update_request=[256,320],private_staged_owner=[320,448],every_nonzero_preserves_public_owner=True,shape_refusal_preserves_whole_workspace=True,private_suffix_may_change_on_refusal=True,clock_scratch_tail_unchanged=[232,256]),
        update_fields=["packet.version","packet.tid","packet.task_incarnation","packet.expected_CPU_revision","clock.incarnation","clock.absolute_ns","packet.target_phase","packet.reserved_zero"],
        status=dict(success=0,invalid_shape=1,provider_status_forwarded_full_u64=True,both_provider_calls_require_full_u64_zero=True,overlapping_provider_status_codes=True),
        priority=["all_shapes","complete_clock_domain_sample_validation_and_conversion","full_u64_clock_status","stage_complete_CPU_owner_and_update_request","original_CPU_update_validation","full_u64_CPU_status","copy_complete_staged_CPU_owner_to_public"],
        numeric=dict(absolute_floor_ns=True,full_u64=True,additional_signed_range_restriction=False,nanosecond_timestamp_reversal_refused_by_original_CPU=True,equal_time_updates_allowed=True),
        ownership=dict(fully_allocated_disjoint_roots=True,exclusive_serialization=True,read_roots_unchanged=True,publication_atomic=False,arbitrary_memory_fault_rollback=False),
        untouched_providers=PINS,
        limitations=["Ordinary supplied domain, sample, identity, phase and revision values only.","Caller must establish successful live HPET sampling and trusted current identity before entry.","No sample-number freshness is stored; equal time with current revision is permitted.","Bytewise commit requires external serialization; machine faults do not imply rollback.","No accounting-owner publication, privileged transport, syscall hooks or runtime adoption."],
        qualification=dict(source_candidate=True,native_executed=False,guest_executed=False,hardware_clock_connected=False,actual_current_authority_authenticated=False,default_runtime_integrated=False,full_linux_acceptance="HOLD"))
    return raw,(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()
def check(root=ROOT):
    raw,abi=generated(root)
    assert (Path(root)/SOURCE).read_bytes()==raw
    assert (Path(root)/ABI).read_bytes()==abi
    return dict(source=str(SOURCE),source_sha256=sha(raw),abi_sha256=sha(abi))
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--check",action="store_true");args=parser.parse_args()
    if not args.check:
        for name,raw in zip((SOURCE,ABI),generated(),strict=True):
            path=ROOT/name
            with path.open("xb") as stream:stream.write(raw)
            path.chmod(0o644)
    print(json.dumps(dict(status="SOURCE_CHECK_PASS",**check(),native_calls=0),sort_keys=True))
if __name__=="__main__":main()
