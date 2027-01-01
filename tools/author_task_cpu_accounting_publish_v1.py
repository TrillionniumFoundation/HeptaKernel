#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a staged ordinary CPU-interval to accounting-owner publication bridge."""
from __future__ import annotations
import argparse,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("CPU publication source checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_task_cpu_intervals_v1 as cpu
import author_task_accounting_owner as accounting
SOURCE=Path("src/task_cpu_accounting_publish_v1.hepta")
ABI=Path("compatibility/task-cpu-accounting-publish-v1-abi.json")
EXPORTS=("native_task_cpu_accounting_publish_v1",)
CPU_SNAPSHOT="native_task_cpu_intervals_snapshot_v1"
ACCOUNTING_PUBLISH="native_task_accounting_publish"
FUNCTIONS=EXPORTS+("cpap_copy","cpap_read","cpap_write")
PINS={
    "compatibility/task-accounting-owner-abi.json": "add9ebd181537900edb66fe17887a362344bd5f6b891074920a8e6b1c7a64f1d",
    "compatibility/task-cpu-intervals-v1-abi.json": "40bc1aea17f40e72e62b72b08c5e992a4184d325f0716a4437599d485733c479",
    "docs/native-task-cpu-intervals-v1.md": "b8f1b2365937f4b4b1d3f0e89deb88b6d9cc2c8655bc0fab649c7ab07992af2b",
    "src/task_accounting_owner.hepta": "0090b0b85d9d158923210bbfdc8dec128623842af3d08c015140b6af3d75561b",
    "src/task_cpu_intervals_v1.hepta": "d89096825f577a285535fb15a6ed2379ed11c78bcbd091f310f15c58a58a8aa2",
    "tests/task_cpu_intervals_v1_build_support.py": "269617cd41a7270c16414afaa8167f4f31c8659a27f56168ac25de21c75a366c",
    "tests/task_cpu_intervals_v1_oracle.py": "66733ae4d25e29c7e49095d74203cc57894cba7d2288a8e50458bf08844096cc",
    "tests/test_task_cpu_intervals_v1.py": "fc7a47c03bc07a50a7da55da715cd3ad14608d6f56d1d625954b5a84a8c7c8fa",
    "tools/author_task_accounting_owner.py": "88584a0eab41fc74ef86d3f69b4029e88f7ecd29fa0ae8c08e704f40fb1285f3",
    "tools/author_task_cpu_intervals_v1.py": "e08c0d06b00ff98eba1124f01524eec6a995467a3637882039f97907460273f0",
    "tools/author_task_rusage_values.py": "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3",
    "tests/task_accounting_owner_oracle.py": "de189426063aed6ebcc9eadc4ddb2c9f7e12ea0ecdd88e159c6ce9797964989b"
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
class Code(cpu.Code):
    def read(self,root,word):
        at=self.const(word*8,"usize")
        return self.value("u64",f'call({root},{at}) {{"function":"cpap_read"}}')
    def store(self,root,word,value):
        at=self.const(word*8,"usize")
        self.value("u32",f'call({root},{at},{value}) {{"function":"cpap_write"}}')
def borrow(c,root,offset,size,mutable=False):
    lo,count=c.const(offset,"usize"),c.const(size,"usize")
    return c.value("mutbuf" if mutable else "readbuf",
        f'borrow.{"mut" if mutable else "read"}_range({root},{lo},{count})')
def end(c,view):c.line(f"_ = loan.end({view})")
def copy(c,work,source,destination,size):
    read=borrow(c,work,source,size)
    write=borrow(c,work,destination,size,True)
    c.value("u32",f'call({read},{write}) {{"function":"cpap_copy"}}')
    end(c,write);end(c,read)
def bridge():
    c=Code(EXPORTS[0],"request:readbuf,cpu_owner:readbuf,workspace:mutbuf","u64","read,write,trap")
    cpu.shape(c,(("request",48),("cpu_owner",128),("workspace",928)),"snapshot(request,cpu_owner,workspace)")
    c.block("snapshot","snapshot_request:readbuf,snapshot_cpu:readbuf,snapshot_workspace:mutbuf")
    request=borrow(c,"snapshot_request",0,40)
    output=borrow(c,"snapshot_workspace",328,64,True)
    code=c.value("u64",f'call({request},snapshot_cpu,{output}) {{"function":"{CPU_SNAPSHOT}"}}')
    end(c,output);end(c,request)
    okay=c.eq(code,c.const(0))
    c.line(f"branch {okay} stage(snapshot_request,snapshot_workspace) refused({code})")
    c.block("stage","stage_request:readbuf,stage_workspace:mutbuf")
    copy(c,"stage_workspace",0,600,328)
    copy(c,"stage_workspace",664,424,88)
    copy(c,"stage_workspace",752,512,88)
    for destination,source in ((49,0),(50,1),(51,2),(52,5)):
        c.store("stage_workspace",destination,c.read("stage_request",source))
    times=borrow(c,"stage_workspace",328,64)
    user,system=c.read(times,0),c.read(times,1)
    end(c,times)
    c.store("stage_workspace",55,user)
    c.store("stage_workspace",56,system)
    publish_request=borrow(c,"stage_workspace",392,208)
    staged_owner=borrow(c,"stage_workspace",600,328,True)
    status=c.value("u64",f'call({publish_request},{staged_owner}) {{"function":"{ACCOUNTING_PUBLISH}"}}')
    end(c,staged_owner);end(c,publish_request)
    okay=c.eq(status,c.const(0))
    c.line(f"branch {okay} commit(stage_workspace) refused({status})")
    c.block("commit","commit_workspace:mutbuf")
    copy(c,"commit_workspace",600,0,328)
    c.line(f"ret({c.const(0)})")
    c.block("refused","refused_status:u64");c.line("ret(refused_status)")
    c.retcode("bad_shape",1)
    return c.finish()
def generated(root=ROOT):
    root=Path(root)
    for name,wanted in PINS.items():assert sha((root/name).read_bytes())==wanted,name
    cpu.check(root)
    assert accounting.render().encode("ascii")==(root/"src/task_accounting_owner.hepta").read_bytes()
    copied=accounting.HELPERS[accounting.HELPERS.index("fn ao_copy("):].replace("ao_copy","cpap_copy")
    scalars=cpu.HELPERS[cpu.HELPERS.index("fn cpu_read("):].replace("cpu_read","cpap_read").replace("cpu_write","cpap_write")
    raw=("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+EXPORTS[0]+")\n"+
         "import "+CPU_SNAPSHOT+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"+
         "import "+ACCOUNTING_PUBLISH+"(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"+
         bridge()+copied+scalars).encode("ascii")
    abi=dict(schema="heptakernel.task-cpu-accounting-publish-abi.v1",
        source=str(SOURCE),source_sha256=sha(raw),profile="hepta.hia.program.disjoint.v1",
        exports=[dict(name=EXPORTS[0],parameters=["readbuf","readbuf","mutbuf"],
                      root_bytes=[48,128,928],result="u64",effects=["read","write","trap"],register_words=6)],
        imports=[dict(name=CPU_SNAPSHOT,parameters=["readbuf","readbuf","mutbuf"],result="u64",
                      effects=["read","write","trap"],register_words=6),
                 dict(name=ACCOUNTING_PUBLISH,parameters=["readbuf","mutbuf"],result="u64",
                      effects=["read","write","trap"],register_words=4)],
        complete_graph=dict(objects=3,exports=7,ABI_records=9,external_relocations=2,
                            complete_original_CPU=True,complete_original_accounting_owner=True),
        request=dict(bytes=48,fields=["version1","tid_equals_accounting_pid","task_incarnation",
                     "expected_CPU_revision","clock_incarnation","expected_accounting_revision"],
                     CPU_snapshot_request=[0,40],accounting_request_revision_from=40),
        CPU_owner=dict(bytes=128,read_only=True,full_original_snapshot_validation=True,
                       EXITED_snapshot_allowed=True,no_clock_read_or_extrapolation=True),
        workspace=dict(bytes=928,public_owner=[0,328],private_CPU_snapshot=[328,392],
                       private_publish_request=[392,600],private_staged_owner=[600,928],
                       public_changes_on_success=[[32,40],[80,96],[256,272]],
                       shape_refusal_preserves_whole_workspace=True,
                       every_nonzero_preserves_public_owner=True,private_suffix_may_change_on_refusal=True,
                       original_owner_publish_executes_only_on_private_staged_owner=True),
        mapping=dict(user_ns=dict(CPU_owner=56,CPU_snapshot=0,publish_request=48,SELF=80,THREAD=256),
                     system_ns=dict(CPU_owner=64,CPU_snapshot=8,publish_request=56,SELF=88,THREAD=264),
                     irq_and_off_cpu_not_published=True,all_non_CPU_own_fields_preserved=True,
                     entire_CHILDREN_record_preserved=True,SELF_THREAD_complete_88_bytes_equal=True),
        revisions=dict(independent=True,CPU_unchanged_by_bridge=True,accounting_success_increments_once=True,
                       accounting_UINT64_MAX_refuses=True,no_exactly_once_or_last_CPU_revision_record=True),
        status=dict(success=0,invalid_shape=1,provider_status_forwarded_full_u64=True,
                    CPU_snapshot_and_accounting_publish_each_require_full_u64_zero=True,
                    component_status_is_not_new_Linux_errno=True),
        priority=["all_shapes","original_CPU_snapshot_validation_and_full_u64_status",
                  "private_stage_complete_owner_and_request","original_accounting_publish_full_owner_validation",
                  "full_u64_accounting_status","copy_complete_staged_owner_to_public"],
        numeric=dict(raw_nanoseconds_bits=64,additional_signed_range_restriction=False,
                     no_narrowing_rounding_clamp_or_CPU_addition=True,
                     later_rusage_projection_interprets_raw_ns_as_signed_s64=True,
                     nonnegative_Linux_time_requires_separate_producer_domain_proof=True),
        ownership=dict(exclusive_serialization=True,read_roots_unchanged=True,fully_allocated_disjoint_roots=True,
                       physical_928_byte_allocation_required=True,publication_atomic=False,
                       arbitrary_memory_fault_rollback=False,handles_are_not_authentication=True),
        untouched_providers=PINS,
        limitations=["Ordinary supplied values only; no hardware clock, scheduler, MMIO or current-task authentication.",
                     "The last committed CPU revision can be republished; no freshness or deduplication is inferred.",
                     "No combined transaction with a prior CPU update; rejected publication leaves older public accounting.",
                     "All non-CPU fields are retained, not acquired or newly qualified by this bridge.",
                     "No default syscall, runtime108/runtime109, child-reap or production hook changes."],
        qualification=dict(source_candidate=True,native_executed=False,guest_executed=False,
             real_process_cpu_time=False,hardware_clock_connected=False,actual_current_authority_authenticated=False,
             default_runtime_integrated=False,syscall_complete=False,full_linux_acceptance="HOLD"))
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
