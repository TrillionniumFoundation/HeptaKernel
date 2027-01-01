#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author exact fixed-epoch HPET cycle-to-nanosecond numerical conversion."""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path("src/hpet_epoch_ns_values_v1.hepta")
ABI=Path("compatibility/hpet-epoch-ns-values-v1-abi.json")
EXPORTS=("native_hpet_epoch_ns_values_v1",)
FUNCTIONS=EXPORTS+("hpet_read","hpet_write")
MAX=(1<<64)-1
DENOMINATOR=1000000
PERIOD_MAX=100000000
PINS={
 "src/linux_clocksource_cyc2ns_v1.hepta":"9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6",
 "src/linux_clocksource_elapsed_v1.hepta":"dfaef9422151c2193930d23e1fcb576e7174eb65b783ade2e8190591fe35a715",
 "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json":"bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150",
 "compatibility/native-linux-clocksource-elapsed-v1-abi.json":"c824f89035e8575dd1ebd8ea351e720e61212500418d30840caee11f02e670fb"}
def sha(raw):return hashlib.sha256(raw).hexdigest()

class Code:
    def __init__(self, name, params, result, effects):
        self.lines = [f"fn {name}({params}) -> ({result}) effects({effects}) entry(start)",
                      f"block start({params})"]
        self.counter = 0
    def line(self, text):
        self.lines.append(text if text.startswith("block ") else "  " + text)
    def value(self, kind, expression):
        name = "v" + str(self.counter)
        self.counter += 1
        self.line(f"{name}:{kind} = {expression}")
        return name
    def const(self, value, kind="u64"):
        return self.value(kind, "const() " + json.dumps({"value":value}, separators=(",",":")))
    def read(self, root, word):
        at = self.const(word * 8, "usize")
        return self.value("u64", f'call({root},{at}) {{"function":"hpet_read"}}')
    def store(self, root, word, value):
        at = self.const(word * 8, "usize")
        self.value("u32", f'call({root},{at},{value}) {{"function":"hpet_write"}}')
    def eq(self, a, b):
        return self.value("bool", f"compare.eq({a},{b})")
    def lt(self, a, b):
        return self.value("bool", f"compare.lt({a},{b})")
    def both(self, a, b):
        return self.value("bool", f"bool.and({a},{b})")
    def either(self, a, b):
        return self.value("bool", f"bool.or({a},{b})")
    def every(self, values):
        result = values[0]
        for value in values[1:]:
            result = self.both(result, value)
        return result
    def nonzero(self, value):
        return self.lt(self.const(0), value)
    def block(self, name, params=""):
        self.line(f"block {name}({params})")
    def retcode(self, label, code):
        self.block(label)
        self.line(f"ret({self.const(code)})")
    def finish(self):
        return "\n".join(self.lines + ["end"]) + "\n"

HELPERS = "fn hpet_read(bytes:readbuf,base:usize) -> (u64) effects(read,trap) entry(start)\nblock start(bytes:readbuf,base:usize)\n  initial:u64 = const() {\"value\":0}\n  jump loop(bytes,base,initial,initial)\nblock loop(loop_bytes:readbuf,loop_base:usize,index:u64,accumulator:u64)\n  limit:u64 = const() {\"value\":8}\n  more:bool = compare.lt(index,limit)\n  branch more byte(loop_bytes,loop_base,index,accumulator) done(accumulator)\nblock byte(byte_bytes:readbuf,byte_base:usize,byte_index:u64,byte_accumulator:u64)\n  offset:usize = int.cast(byte_index) {\"mode\":\"wrap\"}\n  address:usize = int.add.wrap(byte_base,offset)\n  octet:u8 = buffer.load(byte_bytes,address)\n  wide:u64 = int.cast(octet) {\"mode\":\"wrap\"}\n  eight:u64 = const() {\"value\":8}\n  shift:u64 = int.mul.wrap(byte_index,eight)\n  part:u64 = int.shl.checked(wide,shift)\n  combined:u64 = bit.or(byte_accumulator,part)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(byte_index,one)\n  jump loop(byte_bytes,byte_base,next,combined)\nblock done(result:u64)\n  ret(result)\nend\nfn hpet_write(bytes:mutbuf,base:usize,value:u64) -> (u32) effects(write,trap) entry(start)\nblock start(bytes:mutbuf,base:usize,value:u64)\n  initial:u64 = const() {\"value\":0}\n  jump loop(bytes,base,value,initial)\nblock loop(loop_bytes:mutbuf,loop_base:usize,loop_value:u64,index:u64)\n  limit:u64 = const() {\"value\":8}\n  more:bool = compare.lt(index,limit)\n  branch more byte(loop_bytes,loop_base,loop_value,index) done()\nblock byte(byte_bytes:mutbuf,byte_base:usize,byte_value:u64,byte_index:u64)\n  offset:usize = int.cast(byte_index) {\"mode\":\"wrap\"}\n  address:usize = int.add.wrap(byte_base,offset)\n  eight:u64 = const() {\"value\":8}\n  shift:u64 = int.mul.wrap(byte_index,eight)\n  part:u64 = int.shr.checked(byte_value,shift)\n  octet:u8 = int.cast(part) {\"mode\":\"wrap\"}\n  _ = buffer.store(byte_bytes,address,octet)\n  one:u64 = const() {\"value\":1}\n  next:u64 = int.add.wrap(byte_index,one)\n  jump loop(byte_bytes,byte_base,byte_value,next)\nblock done()\n  success:u32 = const() {\"value\":0}\n  ret(success)\nend"

def component():
    c=Code(EXPORTS[0],"request:readbuf,output:mutbuf","u64","read,write,trap")
    req_size=c.value("usize","buffer.len(request)")
    out_size=c.value("usize","buffer.len(output)")
    shapes=c.both(c.eq(req_size,c.const(40,"usize")),c.eq(out_size,c.const(32,"usize")))
    c.line(f"branch {shapes} request_words(request,output) bad_shape()")
    c.block("request_words","fields_request:readbuf,fields_output:mutbuf")
    version,cycles,epoch,period,reserved=[c.read("fields_request",i) for i in range(5)]
    valid_request=c.both(c.eq(version,c.const(1)),c.eq(reserved,c.const(0)))
    c.line(f"branch {valid_request} period({cycles},{epoch},{period},fields_output) bad_request()")
    c.block("period","period_cycles:u64,period_epoch:u64,period_fs:u64,period_output:mutbuf")
    positive=c.lt(c.const(0),"period_fs")
    bounded=c.lt("period_fs",c.const(PERIOD_MAX+1))
    admitted_period=c.both(positive,bounded)
    c.line(f"branch {admitted_period} chronological(period_cycles,period_epoch,period_fs,period_output) bad_period()")
    c.block("chronological","time_cycles:u64,time_epoch:u64,time_period:u64,time_output:mutbuf")
    backwards=c.lt("time_cycles","time_epoch")
    c.line(f"branch {backwards} before_epoch() split(time_cycles,time_epoch,time_period,time_output)")
    c.block("split","split_cycles:u64,split_epoch:u64,split_period:u64,split_output:mutbuf")
    delta=c.value("u64","int.sub.wrap(split_cycles,split_epoch)")
    denominator=c.const(DENOMINATOR)
    quotient=c.value("u64",f"int.div.checked({delta},{denominator})")
    remainder=c.value("u64",f"int.rem.checked({delta},{denominator})")
    maximum=c.const(MAX)
    capacity=c.value("u64",f"int.div.checked({maximum},split_period)")
    fits=c.value("bool",f"compare.le({quotient},{capacity})")
    c.line(f"branch {fits} scale({delta},{quotient},{remainder},split_period,split_output) overflow()")
    c.block("scale","scale_delta:u64,scale_quotient:u64,scale_remainder:u64,scale_period:u64,scale_output:mutbuf")
    whole=c.value("u64","int.mul.wrap(scale_quotient,scale_period)")
    # remainder < 1e6 and period <= 1e8 prove this product < 1e14.
    fraction_product=c.value("u64","int.mul.wrap(scale_remainder,scale_period)")
    denom=c.const(DENOMINATOR)
    fraction_ns=c.value("u64",f"int.div.checked({fraction_product},{denom})")
    fraction_fs=c.value("u64",f"int.rem.checked({fraction_product},{denom})")
    total=c.value("u64",f"int.add.wrap({whole},{fraction_ns})")
    wrapped=c.lt(total,whole)
    c.line(f"branch {wrapped} overflow() publish({total},{fraction_fs},scale_delta,scale_period,scale_output)")
    c.block("publish","result_ns:u64,result_fs:u64,result_delta:u64,result_period:u64,result_output:mutbuf")
    for index,value in enumerate(("result_ns","result_fs","result_delta","result_period")):
        c.store("result_output",index,value)
    c.line(f"ret({c.const(0)})")
    for label,status in (("bad_shape",1),("bad_request",2),("bad_period",3),("before_epoch",4),("overflow",5)):
        c.retcode(label,status)
    return c.finish()

def generated(root=ROOT):
    root=Path(root)
    for name,wanted in PINS.items():
        assert sha((root/name).read_bytes())==wanted,name
    source="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+EXPORTS[0]+")\n"
    source+=component()+HELPERS+"\n"
    raw=source.encode()
    abi=dict(schema="heptakernel.hpet-epoch-ns-values-abi.v1",source=str(SOURCE),source_sha256=sha(raw),
        profile="hepta.hia.program.disjoint.v1",
        exports=[dict(name=EXPORTS[0],parameters=["readbuf","mutbuf"],root_bytes=[40,32],
                      result="u64",effects=["read","write","trap"],register_words=4)],
        imports=[],complete_objects=1,ordinary_abi_records=1,external_relocations=0,
        input=dict(bytes=40,encoding="five little-endian u64",fields=["version_1","cycles","epoch_cycles","period_fs","reserved_zero"],
                   cycles_full_u64=True,epoch_full_u64=True,period_min=1,period_max=PERIOD_MAX),
        output=dict(bytes=32,encoding="four little-endian u64",
                    fields=["now_ns","subnanosecond_remainder_fs","delta_cycles","period_fs"],
                    remainder_min=0,remainder_max=DENOMINATOR-1,maximum_ns=MAX),
        exact_identity="(cycles-epoch_cycles)*period_fs = now_ns*1000000 + subnanosecond_remainder_fs",
        arithmetic=dict(denominator=DENOMINATOR,split="delta=q*1000000+r",
                        whole_guard="q <= UINT64_MAX/period_fs",
                        bounded_fraction_product_max=(DENOMINATOR-1)*PERIOD_MAX,
                        addition_guard="whole+floor(r*period_fs/1000000) must not wrap",
                        ns="floor((cycles-epoch_cycles)*period_fs/1000000)",
                        remainder="((cycles-epoch_cycles)*period_fs) modulo 1000000",
                        repeated_per_interval_floor=False,approximate_multiplier_shift=False),
        status_codes=dict(OK=0,BAD_SHAPE=1,BAD_REQUEST=2,BAD_PERIOD=3,CYCLES_BEFORE_EPOCH=4,NS_OVERFLOW=5),
        admission_order=["both_exact_lengths","request_version_and_reserved","period_range","cycles_not_before_epoch",
                         "whole_product_capacity","final_addition_capacity","all_output_stores"],
        effects=dict(read_root_unchanged=True,entire_output_preserved_on_any_refusal=True,
                     all_checks_before_first_store=True,ordinary_disjoint_caller_memory=True),
        existing_converters=dict(unchanged=PINS,
            reason="Existing Linux cyc2ns intentionally normalizes mult/shift to u32 and wraps multiplication; elapsed additionally masks/clamps deltas. These released semantics do not implement exact bounded femtosecond division."),
        caller_contract=[
            "Supply live disjoint ordinary allocations and serialize mutable output access.",
            "The same device period and epoch must be bound by a future protected clock-domain producer across samples.",
            "This stateless converter rejects cycles below the supplied epoch, not cycles below a previous request.",
            "No MMIO, hardware clock reads, device qualification or counter-wrap reconstruction occurs here.",
            "No identity is authenticated and no clock_incarnation is issued; boot-owned authority is a separate interface.",
            "All output stores are bytewise and not an atomic publication.",
            "The three request values can be selected from a qualified HPET sample, but that transport is not implemented here."],
        qualification=dict(source_candidate=True,native_executed=False,guest_executed=False,
            hardware_clock_connected=False,actual_current_authority_authenticated=False,
            clock_incarnation_issued=False,default_runtime_integrated=False,full_linux_acceptance="HOLD"))
    return raw,(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()

def check(root=ROOT):
    raw,abi=generated(root)
    assert (Path(root)/SOURCE).read_bytes()==raw
    assert (Path(root)/ABI).read_bytes()==abi
    return dict(source=str(SOURCE),source_sha256=sha(raw),abi_sha256=sha(abi))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    if not args.check:
        source,abi=generated()
        for name,raw in ((SOURCE,source),(ABI,abi)):
            path=ROOT/name;path.write_bytes(raw);path.chmod(0o644)
    print(json.dumps(dict(status="SOURCE_CHECK_PASS",**check(),native_calls=0),sort_keys=True))
if __name__=="__main__":main()
