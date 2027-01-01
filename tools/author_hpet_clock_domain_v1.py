#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary immutable clock domain and exact HPET sample bridge."""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path
import author_hpet_epoch_ns_values_v1 as converter
ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path("src/hpet_clock_domain_v1.hepta")
ABI=Path("compatibility/hpet-clock-domain-v1-abi.json")
EXPORTS=("native_hpet_clock_domain_init_v1","native_hpet_clock_domain_sample_v1")
CONVERTER="native_hpet_epoch_ns_values_v1"
MAGIC=int.from_bytes(b"HIACLK01","little")
PINS={
 "tools/author_hpet_epoch_ns_values_v1.py":"fca5eacd0d128c8bb68b36c849569ecfb05bcb7697b5cc78eafb2c545ac6b209",
 "src/hpet_epoch_ns_values_v1.hepta":"feae3576b891fa724a2da0c28c48fcecc9e9638348effcf846b005391d33cdf0",
 "compatibility/hpet-epoch-ns-values-v1-abi.json":"4d7a4c1f597c21b6100ba0103874c3f778b46334cb20bab33e9dcb4657360202",
 "tests/hpet_epoch_ns_values_v1_oracle.py":"54c2a84dee0d7eb83362fccc0a4191d3b8fe01ad8f8cc62a1180c75e4e1ccfe4",
 "tests/hpet_epoch_ns_values_v1_build_support.py":"80ffffa72f6adaab9494e5e79d077a73ff0c7e30cb22b5958a1569d77c4058fe",
 "tests/test_hpet_epoch_ns_values_v1.py":"9eb6b1175708f51ee2c94e0e57b84dbc26869c1c0f72fe3af51c472e44e94e2c",
 "docs/native-hpet-epoch-ns-values-v1.md":"60cdb83ddc93ff60bdbc0b33a769d37dcd87fbb924eed612940b65c0c5e75cdf"}
def sha(raw):return hashlib.sha256(raw).hexdigest()
class Code(converter.Code):
    def read(self,root,word):
        at=self.const(word*8,"usize")
        return self.value("u64",f'call({root},{at}) {{"function":"clock_read"}}')
    def store(self,root,word,value):
        at=self.const(word*8,"usize")
        self.value("u32",f'call({root},{at},{value}) {{"function":"clock_write"}}')

def shape(c,roots,destination):
    checks=[]
    for name,size in roots:
        actual=c.value("usize",f"buffer.len({name})")
        checks.append(c.eq(actual,c.const(size,"usize")))
    c.line(f"branch {c.every(checks)} {destination} bad_shape()")

def hardware_fields(c,owner,period,capability,configuration):
    extracted_period=c.value("u64",f"int.shr.checked({capability},{c.const(32)})")
    width=c.value("u64",f"bit.and({capability},{c.const(8192)})")
    revision=c.value("u64",f"bit.and({capability},{c.const(255)})")
    enabled=c.value("u64",f"bit.and({configuration},{c.const(3)})")
    return c.every([c.nonzero(owner),c.nonzero(period),c.lt(period,c.const(100000001)),
                    c.eq(period,extracted_period),c.eq(width,c.const(8192)),
                    c.nonzero(revision),c.eq(enabled,c.const(1))])

def sample_valid():
    c=Code("clock_sample_valid","sample:readbuf","bool","read,trap")
    cycles,period,epoch,elapsed,count,owner,capability,configuration=[c.read("sample",i) for i in range(8)]
    common=hardware_fields(c,owner,period,capability,configuration)
    chronological=c.value("bool",f"compare.ge({cycles},{epoch})")
    delta=c.value("u64",f"int.sub.wrap({cycles},{epoch})")
    result=c.every([common,chronological,c.eq(delta,elapsed),c.nonzero(count)])
    c.line(f"ret({result})")
    return c.finish()

def domain_valid():
    c=Code("clock_domain_valid","domain:readbuf","bool","read,trap")
    magic,version,incarnation,owner,period,epoch,capability,configuration=[c.read("domain",i) for i in range(8)]
    fields=hardware_fields(c,owner,period,capability,configuration)
    result=c.every([c.eq(magic,c.const(MAGIC)),c.eq(version,c.const(1)),c.nonzero(incarnation),fields])
    c.line(f"ret({result})")
    return c.finish()

def zero():
    c=Code("clock_zero","domain:readbuf","bool","read,trap")
    zero=c.const(0)
    result=c.every([c.eq(c.read("domain",i),zero) for i in range(8)])
    c.line(f"ret({result})")
    return c.finish()

def init():
    c=Code(EXPORTS[0],"config:readbuf,sample:readbuf,domain:mutbuf","u64","read,write,trap")
    shape(c,(("config",16),("sample",64),("domain",64)),"empty(config,sample,domain)")
    c.block("empty","empty_config:readbuf,empty_sample:readbuf,empty_domain:mutbuf")
    at,size=c.const(0,"usize"),c.const(64,"usize")
    view=c.value("readbuf",f"borrow.read_range(empty_domain,{at},{size})")
    clear=c.value("bool",f'call({view}) {{"function":"clock_zero"}}')
    c.line(f"_ = loan.end({view})")
    c.line(f"branch {clear} config_fields(empty_config,empty_sample,empty_domain) not_empty()")
    c.block("config_fields","fields_config:readbuf,fields_sample:readbuf,fields_domain:mutbuf")
    version,incarnation=c.read("fields_config",0),c.read("fields_config",1)
    valid_config=c.both(c.eq(version,c.const(1)),c.nonzero(incarnation))
    c.line(f"branch {valid_config} first_sample(fields_sample,fields_domain,{incarnation}) bad_config()")
    c.block("first_sample","first_sample:readbuf,first_domain:mutbuf,first_incarnation:u64")
    valid_sample=c.value("bool",'call(first_sample) {"function":"clock_sample_valid"}')
    count=c.read("first_sample",4)
    first=c.both(valid_sample,c.eq(count,c.const(1)))
    c.line(f"branch {first} publish(first_sample,first_domain,first_incarnation) bad_sample()")
    c.block("publish","publish_sample:readbuf,publish_domain:mutbuf,publish_incarnation:u64")
    owner,period,epoch,capability,configuration=[c.read("publish_sample",i) for i in (5,1,2,6,7)]
    values={1:c.const(1),2:"publish_incarnation",3:owner,4:period,5:epoch,6:capability,7:configuration}
    for word,value in values.items():c.store("publish_domain",word,value)
    c.store("publish_domain",0,c.const(MAGIC))
    c.line(f"ret({c.const(0)})")
    for name,status in (("bad_shape",1),("not_empty",2),("bad_config",3),("bad_sample",5)):c.retcode(name,status)
    return c.finish()

def sample():
    c=Code(EXPORTS[1],"domain:readbuf,sample:readbuf,workspace:mutbuf","u64","read,write,trap")
    shape(c,(("domain",64),("sample",64),("workspace",128)),"domain_fields(domain,sample,workspace)")
    c.block("domain_fields","checked_domain:readbuf,checked_sample:readbuf,checked_workspace:mutbuf")
    valid=c.value("bool",'call(checked_domain) {"function":"clock_domain_valid"}')
    c.line(f"branch {valid} sample_fields(checked_domain,checked_sample,checked_workspace) bad_domain()")
    c.block("sample_fields","valid_domain:readbuf,valid_sample:readbuf,valid_workspace:mutbuf")
    valid=c.value("bool",'call(valid_sample) {"function":"clock_sample_valid"}')
    c.line(f"branch {valid} binding(valid_domain,valid_sample,valid_workspace) bad_sample()")
    c.block("binding","bound_domain:readbuf,bound_sample:readbuf,bound_workspace:mutbuf")
    equal=[]
    for domain_word,sample_word in ((3,5),(4,1),(5,2),(6,6),(7,7)):
        equal.append(c.eq(c.read("bound_domain",domain_word),c.read("bound_sample",sample_word)))
    c.line(f"branch {c.every(equal)} stage(bound_domain,bound_sample,bound_workspace) mismatch()")
    c.block("stage","stage_domain:readbuf,stage_sample:readbuf,stage_workspace:mutbuf")
    incarnation=c.read("stage_domain",2)
    cycles,period,epoch,count=[c.read("stage_sample",i) for i in (0,1,2,4)]
    for word,value in enumerate((c.const(1),cycles,epoch,period,c.const(0))):c.store("stage_workspace",word,value)
    zero,request_bytes=c.const(0,"usize"),c.const(40,"usize")
    request=c.value("readbuf",f"borrow.read_range(stage_workspace,{zero},{request_bytes})")
    result_at,result_bytes=c.const(40,"usize"),c.const(32,"usize")
    output=c.value("mutbuf",f"borrow.mut_range(stage_workspace,{result_at},{result_bytes})")
    status=c.value("u64",f'call({request},{output}) {{"function":"{CONVERTER}"}}')
    c.line(f"_ = loan.end({output})");c.line(f"_ = loan.end({request})")
    ok=c.eq(status,c.const(0))
    c.line(f"branch {ok} converted(stage_workspace,{incarnation},{count}) conversion_refused()")
    c.block("converted","converted_workspace:mutbuf,converted_incarnation:u64,converted_count:u64")
    at,size=c.const(40,"usize"),c.const(32,"usize")
    result=c.value("readbuf",f"borrow.read_range(converted_workspace,{at},{size})")
    ns,remainder=c.read(result,0),c.read(result,1)
    c.line(f"_ = loan.end({result})")
    for word,value in ((9,"converted_incarnation"),(10,ns),(11,remainder),(12,"converted_count")):
        c.store("converted_workspace",word,value)
    c.line(f"ret({c.const(0)})")
    for name,status in (("bad_shape",1),("bad_domain",4),("bad_sample",5),("mismatch",6),("conversion_refused",7)):c.retcode(name,status)
    return c.finish()

def generated(root=ROOT):
    root=Path(root)
    for name,wanted in PINS.items():assert sha((root/name).read_bytes())==wanted,name
    converter.check(root)
    helpers=converter.HELPERS.replace("hpet_read","clock_read").replace("hpet_write","clock_write")
    source=("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+",".join(EXPORTS)+")\n"+
            "import "+CONVERTER+"(readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"+
            init()+sample()+zero()+sample_valid()+domain_valid()+helpers+"\n").encode()
    abi=dict(schema="heptakernel.hpet-clock-domain-abi.v1",source=str(SOURCE),source_sha256=sha(source),
        profile="hepta.hia.program.disjoint.v1",
        exports=[dict(name=EXPORTS[0],parameters=["readbuf","readbuf","mutbuf"],root_bytes=[16,64,64],result="u64",effects=["read","write","trap"],register_words=6),
                 dict(name=EXPORTS[1],parameters=["readbuf","readbuf","mutbuf"],root_bytes=[64,64,128],result="u64",effects=["read","write","trap"],register_words=6)],
        imports=[dict(name=CONVERTER,parameters=["readbuf","mutbuf"],result="u64",effects=["read","write","trap"],register_words=4)],
        complete_graph=dict(objects=2,exports=3,ABI_records=4,external_relocations=1,complete_original_converter=True),
        config=dict(bytes=16,fields=["version_1","clock_incarnation_nonzero"]),
        domain=dict(bytes=64,fields=["magic_HIACLK01","version_1","clock_incarnation","provider_owner","period_fs","epoch_cycles","capabilities","enabled_configuration"],
                    complete_zero_before_init=True,first_successful_sample_number=1,magic_written_last=True,immutable_after_initialization=True),
        sample=dict(bytes=64,fields=["cycles","period_fs","epoch_cycles","elapsed_cycles","sample_number","provider_owner","capabilities","enabled_configuration"],
                    full_u64=True,all_fields_validated=True,elapsed_equals_cycles_minus_epoch=True,period_equals_capability_high32=True),
        workspace=dict(bytes=128,private_request=[0,40],private_conversion=[40,72],published=[72,104],untouched_tail=[104,128],
                       published_fields=["clock_incarnation","now_ns","remainder_fs","sample_number"],
                       early_refusal_preserves_whole_workspace=True,conversion_refusal_may_change_private_scratch=True,
                       every_refusal_preserves_published_and_tail=True,success_preserves_tail=True),
        status_codes=dict(OK=0,BAD_SHAPE=1,STATE_NOT_EMPTY=2,BAD_BOOT_CONFIG=3,BAD_DOMAIN=4,BAD_SAMPLE=5,SAMPLE_BINDING_MISMATCH=6,CONVERSION_REFUSED=7),
        priority=dict(init=["all_shapes","whole_domain_zero","config_version_and_nonzero_incarnation","complete_sample_and_number_one","publish_magic_last"],
                      sample=["all_shapes","complete_domain","complete_sample","five_full_width_bindings","stage_request40","complete_u64_converter_zero","publish_clock32"]),
        external_status=dict(bits=64,accepted=0,all_nonzero_mapped_to=7),
        untouched_converter=PINS,
        limitations=[
            "Ordinary values only: supplied incarnation is not issued or authenticated here.",
            "Kernel boot transport must bind the actual protected HPET state/output/domain roots and prohibit incarnation reuse while an old consumer exists.",
            "The two read-only roots are always unchanged; init refusals preserve the entire domain.",
            "The private workspace prefix is staging, not published state and not promised unchanged on conversion refusal.",
            "No inter-sample ordering or freshness is inferred from these immutable ordinary values; the protected provider enforces its own counter and sample sequence.",
            "No privileged imports, MMIO access, hardware rollback, concurrent publication, SMP or nested IRQ support.",
            "No production CPU hooks, syscall accounting or integrated guest claim."],
        qualification=dict(source_candidate=True,native_executed=False,guest_executed=False,hardware_clock_connected=False,
                           actual_current_authority_authenticated=False,clock_incarnation_issued=False,default_runtime_integrated=False,full_linux_acceptance="HOLD"))
    return source,(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()
def check(root=ROOT):
    source,abi=generated(root)
    assert (Path(root)/SOURCE).read_bytes()==source
    assert (Path(root)/ABI).read_bytes()==abi
    return dict(source=str(SOURCE),source_sha256=sha(source),abi_sha256=sha(abi))
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--check",action="store_true");args=parser.parse_args()
    if not args.check:
        for name,raw in zip((SOURCE,ABI),generated(),strict=True):
            path=ROOT/name;path.write_bytes(raw);path.chmod(0o644)
    print(json.dumps(dict(status="SOURCE_CHECK_PASS",**check(),native_calls=0),sort_keys=True))
if __name__=="__main__":main()
