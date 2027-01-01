#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author one ordinary transaction for HPET/CPU stepping and accounting publication."""
from __future__ import annotations
import argparse,hashlib,json,sys,tempfile
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("CPU clock/accounting source checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
_SOURCE_CACHE=tempfile.TemporaryDirectory(prefix="heptakernel-cpu-clock-account-source-")
sys.pycache_prefix=_SOURCE_CACHE.name
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT/"tools"))
import author_task_cpu_clock_step_v1 as step
import author_task_cpu_accounting_publish_v1 as publication
cpu=step.cpu
clock=step.clock
accounting=publication.accounting
SOURCE=Path("src/task_cpu_clock_account_v1.hepta")
ABI=Path("compatibility/task-cpu-clock-account-v1-abi.json")
EXPORTS=("native_task_cpu_clock_account_v1",)
CLOCK_STEP=step.EXPORTS[0]
CPU_PUBLISH=publication.EXPORTS[0]
FUNCTIONS=EXPORTS+("ccac_copy","ccac_read","ccac_write")
PINS={
    "compatibility/hpet-clock-domain-v1-abi.json": "d84dd658cee41588874b5aa76cdc7acf9dbae905ea7b8e56dc0ba59b841a1a54",
    "compatibility/task-accounting-owner-abi.json": "add9ebd181537900edb66fe17887a362344bd5f6b891074920a8e6b1c7a64f1d",
    "compatibility/task-cpu-accounting-publish-v1-abi.json": "e66fdafe30d4c1978e2dd8def8a454804f9762b82e641bf970d01c279a7c7d86",
    "compatibility/task-cpu-clock-step-v1-abi.json": "fddb4c8a8ed66406536e1828d9b3f2ffda54431fca7a8cd937d40530f2caeb5e",
    "compatibility/task-cpu-intervals-v1-abi.json": "40bc1aea17f40e72e62b72b08c5e992a4184d325f0716a4437599d485733c479",
    "docs/native-task-cpu-intervals-v1.md": "b8f1b2365937f4b4b1d3f0e89deb88b6d9cc2c8655bc0fab649c7ab07992af2b",
    "src/hpet_clock_domain_v1.hepta": "9007507041c06d79539f1daa5a06bbc69fd120a48fee7f1d1523ab6ebc2fedaf",
    "src/hpet_epoch_ns_values_v1.hepta": "feae3576b891fa724a2da0c28c48fcecc9e9638348effcf846b005391d33cdf0",
    "src/task_accounting_owner.hepta": "0090b0b85d9d158923210bbfdc8dec128623842af3d08c015140b6af3d75561b",
    "src/task_cpu_accounting_publish_v1.hepta": "496b3479b2e1fce3a92e796b78e1a2e3e0b6d79f4dfc89a02d25682e69f30d01",
    "src/task_cpu_clock_step_v1.hepta": "6d6def5f9e235cfc966f11fe908ec910e1cc01680febe81e132dfd58caf18bda",
    "src/task_cpu_intervals_v1.hepta": "d89096825f577a285535fb15a6ed2379ed11c78bcbd091f310f15c58a58a8aa2",
    "tests/hpet_clock_domain_v1_oracle.py": "6f60207283512d334d221ab936cfe69d8f9aa4febb290aa8df9608077f17c43b",
    "tests/task_accounting_owner_oracle.py": "de189426063aed6ebcc9eadc4ddb2c9f7e12ea0ecdd88e159c6ce9797964989b",
    "tests/task_cpu_accounting_publish_v1_oracle.py": "c6b0af368605dfc880e9fa16767fa8600fed76339ee1f310bd304401d11800af",
    "tests/task_cpu_clock_step_v1_oracle.py": "31fb6f3641742ca0c1bb660f16d7a2e3a255a383003cd26b2cd3f85facdc1ab2",
    "tests/task_cpu_intervals_v1_build_support.py": "269617cd41a7270c16414afaa8167f4f31c8659a27f56168ac25de21c75a366c",
    "tests/task_cpu_intervals_v1_oracle.py": "66733ae4d25e29c7e49095d74203cc57894cba7d2288a8e50458bf08844096cc",
    "tests/test_task_cpu_intervals_v1.py": "fc7a47c03bc07a50a7da55da715cd3ad14608d6f56d1d625954b5a84a8c7c8fa",
    "tools/author_hpet_clock_domain_v1.py": "f64f3ed6ba3a464fd519967642139c66faa2e5672137aaf28130d168c8ccedc7",
    "tools/author_task_accounting_owner.py": "88584a0eab41fc74ef86d3f69b4029e88f7ecd29fa0ae8c08e704f40fb1285f3",
    "tools/author_task_cpu_accounting_publish_v1.py": "f96cfb7e1e06530a1d7f19369b5b1744f8843488d78f12addd1a7c8fa5efc6f3",
    "tools/author_task_cpu_clock_step_v1.py": "1b28607700f1cb3507e0682cb2dcd9e0947cdbdcf2dbab69d045a4aa0e29d6b6",
    "tools/author_task_cpu_intervals_v1.py": "e08c0d06b00ff98eba1124f01524eec6a995467a3637882039f97907460273f0",
    "tools/author_task_rusage_values.py": "ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3"
}

def sha(raw):return hashlib.sha256(raw).hexdigest()
class Code(cpu.Code):
    def read(self,root,word):
        at=self.const(word*8,"usize")
        return self.value("u64",f'call({root},{at}) {{"function":"ccac_read"}}')
    def store(self,root,word,value):
        at=self.const(word*8,"usize")
        self.value("u32",f'call({root},{at},{value}) {{"function":"ccac_write"}}')
def borrow(c,root,offset,size,mutable=False):
    lo,count=c.const(offset,"usize"),c.const(size,"usize")
    return c.value("mutbuf" if mutable else "readbuf",f'borrow.{"mut" if mutable else "read"}_range({root},{lo},{count})')
def end(c,view):c.line(f"_ = loan.end({view})")
def copy(c,work,source,destination,size):
    read=borrow(c,work,source,size)
    write=borrow(c,work,destination,size,True)
    c.value("u32",f'call({read},{write}) {{"function":"ccac_copy"}}')
    end(c,write);end(c,read)

def bridge():
    c=Code(EXPORTS[0],"domain:readbuf,packet:readbuf,workspace:mutbuf","u64","read,write,trap")
    cpu.shape(c,(("domain",64),("packet",120),("workspace",1880)),"step(domain,packet,workspace)")
    c.block("step","step_domain:readbuf,step_packet:readbuf,step_workspace:mutbuf")
    copy(c,"step_workspace",0,456,128)
    packet=borrow(c,"step_packet",0,112)
    workspace=borrow(c,"step_workspace",456,448,True)
    status=c.value("u64",f'call(step_domain,{packet},{workspace}) {{"function":"{CLOCK_STEP}"}}')
    end(c,workspace);end(c,packet)
    okay=c.eq(status,c.const(0))
    c.line(f"branch {okay} publication(step_packet,step_workspace) refused({status})")
    c.block("publication","publication_packet:readbuf,publication_workspace:mutbuf")
    copy(c,"publication_workspace",128,904,328)
    state=borrow(c,"publication_workspace",456,128)
    values=[c.const(1)]+[c.read(state,i) for i in (2,3,4,12)]
    end(c,state)
    values.append(c.read("publication_packet",14))
    for word,value in enumerate(values,229):c.store("publication_workspace",word,value)
    request=borrow(c,"publication_workspace",1832,48)
    cpu_state=borrow(c,"publication_workspace",456,128)
    workspace=borrow(c,"publication_workspace",904,928,True)
    status=c.value("u64",f'call({request},{cpu_state},{workspace}) {{"function":"{CPU_PUBLISH}"}}')
    end(c,workspace);end(c,cpu_state);end(c,request)
    okay=c.eq(status,c.const(0))
    c.line(f"branch {okay} commit(publication_workspace) refused({status})")
    c.block("commit","commit_workspace:mutbuf")
    copy(c,"commit_workspace",456,0,128)
    copy(c,"commit_workspace",904,128,328)
    c.line(f"ret({c.const(0)})")
    c.block("refused","refused_status:u64");c.line("ret(refused_status)")
    c.retcode("bad_shape",1)
    return c.finish()

def generated(root=ROOT):
    root=Path(root)
    for name,wanted in PINS.items():assert sha((root/name).read_bytes())==wanted,name
    step.check(root);publication.check(root)
    copied=accounting.HELPERS[accounting.HELPERS.index("fn ao_copy("):].replace("ao_copy","ccac_copy")
    scalars=cpu.HELPERS[cpu.HELPERS.index("fn cpu_read("):].replace("cpu_read","ccac_read").replace("cpu_write","ccac_write")
    raw=("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+EXPORTS[0]+")\n"+
         "import "+CLOCK_STEP+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"+
         "import "+CPU_PUBLISH+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"+
         bridge()+copied+scalars).encode("ascii")
    abi=dict(schema="heptakernel.task-cpu-clock-account-abi.v1",source=str(SOURCE),source_sha256=sha(raw),profile="hepta.hia.program.disjoint.v1",
        exports=[dict(name=EXPORTS[0],parameters=["readbuf","readbuf","mutbuf"],root_bytes=[64,120,1880],result="u64",effects=["read","write","trap"],register_words=6)],
        imports=[dict(name=name,parameters=["readbuf","readbuf","mutbuf"],result="u64",effects=["read","write","trap"],register_words=6) for name in (CLOCK_STEP,CPU_PUBLISH)],
        complete_graph=dict(objects=7,exports=12,ABI_records=19,external_relocations=7,all_original_provider_objects_complete=True),
        domain=dict(bytes=64,immutable=True,original_complete_validation=True),
        packet=dict(bytes=120,original_clock_step_packet=[0,112],expected_accounting_revision=[112,120]),
        workspace=dict(bytes=1880,public_CPU=[0,128],public_accounting=[128,456],private_step_workspace=[456,904],private_publication_workspace=[904,1832],private_publication_request=[1832,1880],every_nonzero_preserves_both_public_owners=True,shape_refusal_preserves_whole_workspace=True,private_suffix_may_change_on_refusal=True),
        publication_request=["version1","successful_staged_CPU.tid","successful_staged_CPU.incarnation","successful_staged_CPU.revision","successful_staged_CPU.clock_incarnation","packet.expected_accounting_revision"],
        success=dict(CPU_revision_increments_once=True,accounting_revision_increments_once=True,independent_revisions=True,own_user_and_system_match_staged_CPU=True,complete_CHILDREN_and_non_CPU_fields_preserved=True,EXITED_transition_can_publish_its_final_snapshot=True),
        status=dict(success=0,invalid_shape=1,provider_status_forwarded_full_u64=True,both_provider_calls_require_full_u64_zero=True,provider_status_namespaces_not_tagged=True,clock_and_CPU_positive_statuses_can_overlap=True,accounting_uses_unsigned_errno_bit_patterns=True),
        priority=["all_shapes","copy_CPU_to_private_step","complete_clock_step","full_u64_step_status","stage_complete_accounting_and_actual_CPU_snapshot_request","complete_CPU_accounting_publication","full_u64_publication_status","copy_staged_CPU_then_staged_accounting_to_public"],
        numeric=dict(full_u64=True,absolute_floor_ns=True,nanosecond_timestamp_reversal_refused_by_original_CPU=True,equal_ns_and_repeated_sample_with_current_revisions_allowed=True,no_sample_sequence_freshness=True,additional_signed_range_restriction=False,downstream_rusage_interprets_raw_ns_as_signed_s64=True,initial_cross_owner_CPU_equality_not_required=True,unconditional_accounting_time_monotonicity=False),
        ownership=dict(fully_allocated_disjoint_roots=True,exclusive_serialization=True,read_roots_unchanged=True,publication_atomic=False,arbitrary_memory_fault_rollback=False,private_staging_is_not_rollback_for_external_effects=True),
        untouched_providers=PINS,
        limitations=["Ordinary supplied domain, sample, identity, phase and revisions; no hardware/current authentication.","A refused publication does not commit the successfully staged CPU step; retry uses both unchanged public revisions.","The two final bytewise copies require exclusion of observers; a fault between them is outside this ordinary-buffer contract.","The original sample-freshness and signed-rusage projection obligations remain unchanged.","Canonical input accounting may contain larger CPU counters; publication overwrites them. Monotonic accounting requires caller-maintained synchronized owners.","No privileged transport, syscall hooks, guest execution or runtime adoption."],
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
