#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the bounded single-BSP HPET counter owner; no accounting claim."""
from pathlib import Path
import argparse,hashlib,json
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/x86_hpet_counter_v1.hepta"
ABI=ROOT/"compatibility/x86-hpet-counter-v1-abi.json"
PROFILE="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf"
BASE=0xfed00000
STATE_BYTES=512
OUTPUT_BYTES=64
MAGIC=int.from_bytes(b"HIAHPET1","little")
MAX=(1<<64)-1
ATTEMPTS=8

# SSA author helper from tools/x86_owner_stack_reclaim_v7.py, SHA256 e77a488fa5ee88dc723b7156b37205f4af86db716d424904f70bd858f6187bcb
class H:
    """Small authoring helper; emits function-wide unique HIA SSA identifiers."""
    def __init__(self, name, args):
        self.name, self.n, self.lines = name, 0, []
        self.block('start', args)
    def block(self, label, args):
        self.env = {}; params = []
        for arg in args:
            value = 'v' + str(self.n); self.n += 1
            self.env[arg] = value; params.append(value + ':u64')
        if not self.lines:
            self.lines.append('fn ' + self.name + '(' + ','.join(params) +
                ') -> (u64) effects(privilege,atomic,read,write,trap) entry(start)')
        self.lines.append('block ' + label + '(' + ','.join(params) + ')')
    def op(self, op, *args, typ='u64', attr=None):
        value = 'v' + str(self.n); self.n += 1
        self.lines.append('  ' + value + ':' + typ + ' = ' + op + '(' + ','.join(args) + ')' +
            (' ' + json.dumps(attr, separators=(',', ':')) if attr is not None else ''))
        return value
    def effect(self, op, *args): self.lines.append('  _ = ' + op + '(' + ','.join(args) + ')')
    def const(self, value, typ='u64'): return self.op('const', typ=typ, attr={'value': value})
    def p(self, key): return self.env[key]
    def call(self, fn, *args): return self.op('call', *args, attr={'function': fn})
    def add(self, value, offset): return self.op('int.add.wrap', value, self.const(offset))
    def eq(self, left, right): return self.op('compare.eq', left, right, typ='bool')
    def expect(self, value, wanted): return self.eq(value, self.const(wanted))
    def all(self, *args):
        value = args[0]
        for other in args[1:]: value = self.op('bool.and', value, other, typ='bool')
        return value
    def edge(self, label, keys): return label + '(' + ','.join(self.p(k) for k in keys) + ')'
    def branch(self, cond, label, keys, bad='bad', bad_keys=()):
        self.lines.append('  branch ' + cond + ' ' + self.edge(label, keys) + ' ' + self.edge(bad, bad_keys))
    def jump(self, label, keys): self.lines.append('  jump ' + self.edge(label, keys))
    def ret(self, value): self.lines.append('  ret(' + self.const(value) + ')')
    def finish(self): return '\n'.join(self.lines + ['end']) + '\n'

def read(h,base,offset=0):
    return h.call("f2",h.add(base,offset))
def put(h,base,offset,value):
    h.call("f3",h.add(base,offset),value)
def timer_count(h,cap):
    return h.add(h.op("bit.and",h.op("int.shr.checked",cap,h.const(8)),h.const(31)),1)
def finish(h,rows):
    for label,value in rows:
        h.block(label,[]);h.ret(value)
    return h.finish()

def counter(h,prefix,keys,after,failure):
    """A bounded coherent high/low/high read. No software memory is written."""
    h.env["attempt"]=h.const(0)
    h.jump(prefix+"_read",keys+["attempt"])
    h.block(prefix+"_read",keys+["attempt"])
    high1=h.op("x86.mmio.read32",h.const(BASE+0xf4),typ="u32")
    low=h.op("x86.mmio.read32",h.const(BASE+0xf0),typ="u32")
    high2=h.op("x86.mmio.read32",h.const(BASE+0xf4),typ="u32")
    h.env[prefix]=h.op("bit.or",h.op("int.cast",low,attr={"mode":"wrap"}),
        h.op("int.shl.checked",h.op("int.cast",high1,attr={"mode":"wrap"}),h.const(32)))
    h.env["attempt"]=h.add(h.p("attempt"),1)
    h.branch(h.eq(high1,high2),after,keys+[prefix],prefix+"_retry",keys+["attempt"])
    h.block(prefix+"_retry",keys+["attempt"])
    h.branch(h.op("compare.lt",h.p("attempt"),h.const(ATTEMPTS),typ="bool"),
        prefix+"_read",keys+["attempt"],failure)

def generate():
    pieces=[]
    h=H("f0",["state","bytes","owner","base"])
    h.branch(h.expect(h.call("f5"),1),"shape",["state","bytes","owner","base"],"context")
    h.block("shape",["state","bytes","owner","base"])
    h.branch(h.all(h.expect(h.p("bytes"),STATE_BYTES),
        h.expect(h.call("f4",h.p("state"),h.const(STATE_BYTES)),1),
        h.op("compare.ne",h.p("owner"),h.const(0),typ="bool"),
        h.expect(h.p("base"),BASE)),"empty",["state","owner"],"shape_bad")
    h.block("empty",["state","owner"])
    h.branch(h.expect(h.call("f8",h.p("state"),h.const(0),h.const(STATE_BYTES)),1),
        "cap",["state","owner"],"occupied")
    h.block("cap",["state","owner"])
    h.env["cap"]=read(h,h.const(BASE))
    h.branch(h.expect(h.call("f9",h.p("cap")),1),"configuration",["state","owner","cap"],"cap_bad")
    h.block("configuration",["state","owner","cap"])
    h.env["config"]=read(h,h.const(BASE),0x10)
    h.env["period"]=h.op("int.shr.checked",h.p("cap"),h.const(32))
    h.env["timers"]=timer_count(h,h.p("cap"))
    h.env["cr3"]=h.op("x86.cr3.read")
    keys=["state","owner","cap","config","period","timers","cr3"]
    h.branch(h.expect(h.op("bit.and",h.p("config"),h.const(3)),0),"quiet",keys,"busy")
    h.block("quiet",keys)
    h.branch(h.expect(h.call("f6",h.p("cap"),h.const(0),h.const(0)),1),"epoch",keys,"irq")
    h.block("epoch",keys)
    counter(h,"epoch_value",keys,"recheck","unstable")
    keys+=["epoch_value"]
    h.block("recheck",keys)
    h.branch(h.all(h.eq(read(h,h.const(BASE)),h.p("cap")),
        h.eq(read(h,h.const(BASE),0x10),h.p("config")),
        h.expect(h.call("f6",h.p("cap"),h.const(0),h.const(0)),1)),
        "enable",keys,"changed")
    h.block("enable",keys)
    h.env["enabled"]=h.op("bit.or",h.p("config"),h.const(1))
    narrow=h.op("int.cast",h.p("enabled"),typ="u32",attr={"mode":"wrap"})
    h.effect("x86.mmio.write32",h.const(BASE+0x10),narrow)
    h.effect("x86.fence.mfence")
    keys+=["enabled"]
    h.branch(h.all(h.eq(read(h,h.const(BASE)),h.p("cap")),
        h.eq(read(h,h.const(BASE),0x10),h.p("enabled")),
        h.expect(h.call("f6",h.p("cap"),h.const(0),h.const(0)),1)),
        "post_counter",keys,"hardware_partial")
    h.block("post_counter",keys)
    counter(h,"initial_last",keys,"post_monotonic","hardware_partial")
    keys+=["initial_last"]
    h.block("post_monotonic",keys)
    h.branch(h.op("compare.ge",h.p("initial_last"),h.p("epoch_value"),typ="bool"),
        "publish",keys,"hardware_partial")
    h.block("publish",keys)
    h.call("f10",h.p("state"),h.p("cap"))
    for offset,name in ((16,"owner"),(24,"state"),(40,"cap"),(48,"enabled"),
        (56,"period"),(64,"epoch_value"),(72,"initial_last"),(88,"timers"),(96,"cr3"),(104,"config")):
        put(h,h.p("state"),offset,h.p(name))
    put(h,h.p("state"),8,h.const(1))
    put(h,h.p("state"),32,h.const(BASE))
    h.effect("x86.fence.mfence")
    put(h,h.p("state"),0,h.const(MAGIC))
    h.ret(0)
    pieces.append(finish(h,[("shape_bad",1),("context",2),("occupied",3),
        ("cap_bad",4),("busy",5),("irq",6),("unstable",7),("changed",8),("hardware_partial",128)]))
    args=["state","bytes","owner","output","output_bytes"]
    h=H("f1",args)
    h.branch(h.expect(h.call("f5"),1),"shape",args,"context")
    h.block("shape",args)
    a=h.op("compare.le",h.add(h.p("state"),STATE_BYTES),h.p("output"),typ="bool")
    b=h.op("compare.le",h.add(h.p("output"),OUTPUT_BYTES),h.p("state"),typ="bool")
    h.branch(h.all(h.expect(h.p("bytes"),STATE_BYTES),h.expect(h.p("output_bytes"),OUTPUT_BYTES),
        h.expect(h.call("f4",h.p("state"),h.const(STATE_BYTES)),1),
        h.expect(h.call("f4",h.p("output"),h.const(OUTPUT_BYTES)),1),
        h.op("compare.ne",h.p("owner"),h.const(0),typ="bool"),h.op("bool.or",a,b,typ="bool")),
        "owner",["state","owner","output"],"shape_bad")
    keys=["state","owner","output"]
    h.block("owner",keys)
    h.branch(h.expect(h.call("f7",h.p("state"),h.p("owner")),1),"budget",keys,"state_bad")
    h.block("budget",keys)
    h.env["samples"]=read(h,h.p("state"),80)
    h.env["cap"]=read(h,h.p("state"),40)
    h.env["config"]=read(h,h.p("state"),48)
    h.env["epoch"]=read(h,h.p("state"),64)
    h.env["last"]=read(h,h.p("state"),72)
    keys+=["samples","cap","config","epoch","last"]
    h.branch(h.op("compare.ne",h.p("samples"),h.const(MAX),typ="bool"),"bound",keys,"overflow")
    h.block("bound",keys)
    h.branch(h.all(h.eq(read(h,h.const(BASE)),h.p("cap")),
        h.eq(read(h,h.const(BASE),0x10),h.p("config")),
        h.expect(h.call("f6",h.p("cap"),h.p("state"),h.const(1)),1)),
        "read_counter",keys,"changed")
    h.block("read_counter",keys)
    counter(h,"cycles",keys,"monotonic","unstable")
    keys+=["cycles"]
    h.block("monotonic",keys)
    h.branch(h.op("compare.ge",h.p("cycles"),h.p("last"),typ="bool"),"recheck",keys,"backwards")
    h.block("recheck",keys)
    h.branch(h.all(h.eq(read(h,h.const(BASE)),h.p("cap")),
        h.eq(read(h,h.const(BASE),0x10),h.p("config")),
        h.expect(h.call("f6",h.p("cap"),h.p("state"),h.const(1)),1)),
        "publish",keys,"changed")
    h.block("publish",keys)
    new_count=h.add(h.p("samples"),1)
    period=h.op("int.shr.checked",h.p("cap"),h.const(32))
    elapsed=h.op("int.sub.wrap",h.p("cycles"),h.p("epoch"))
    put(h,h.p("state"),72,h.p("cycles"));put(h,h.p("state"),80,new_count)
    for offset,value in enumerate((h.p("cycles"),period,h.p("epoch"),elapsed,
        new_count,h.p("owner"),h.p("cap"),h.p("config"))):
        put(h,h.p("output"),offset*8,value)
    h.ret(0)
    pieces.append(finish(h,[("shape_bad",1),("context",2),("state_bad",9),
        ("overflow",10),("unstable",7),("changed",8),("backwards",11)]))

    h=H("f2",["address"])
    low=h.op("x86.mmio.read32",h.p("address"),typ="u32")
    high=h.op("x86.mmio.read32",h.add(h.p("address"),4),typ="u32")
    low=h.op("int.cast",low,attr={"mode":"wrap"})
    high=h.op("int.cast",high,attr={"mode":"wrap"})
    value=h.op("bit.or",low,h.op("int.shl.checked",high,h.const(32)))
    h.lines.append("  ret("+value+")");pieces.append(h.finish())
    h=H("f3",["address","value"])
    low=h.op("int.cast",h.p("value"),typ="u32",attr={"mode":"wrap"})
    high=h.op("int.cast",h.op("int.shr.checked",h.p("value"),h.const(32)),typ="u32",attr={"mode":"wrap"})
    h.effect("x86.mmio.write32",h.p("address"),low)
    h.effect("x86.mmio.write32",h.add(h.p("address"),4),high)
    h.ret(0);pieces.append(h.finish())
    h=H("f4",["address","bytes"])
    h.branch(h.all(h.op("compare.ge",h.p("address"),h.const(0x100000),typ="bool"),
        h.op("compare.gt",h.p("bytes"),h.const(0),typ="bool"),
        h.op("compare.le",h.p("bytes"),h.const(0x40000000),typ="bool"),
        h.op("compare.le",h.p("address"),h.op("int.sub.wrap",h.const(0x40000000),h.p("bytes")),typ="bool"),
        h.expect(h.op("bit.and",h.p("address"),h.const(7)),0)),"good",[])
    pieces.append(finish(h,[("good",1),("bad",0)]))
    h=H("f5",[])
    flags=h.op("x86.rflags.read")
    apic=h.op("x86.msr.read",h.const(27,"u32"))
    cr0=h.op("x86.cr0.read");cr3=h.op("x86.cr3.read");cr4=h.op("x86.cr4.read")
    efer=h.op("x86.msr.read",h.const(0xc0000080,"u32"))
    h.branch(h.all(h.expect(h.op("bit.and",flags,h.const(1536)),0),
        h.expect(h.op("bit.and",apic,h.const(256)),256),
        h.expect(h.op("bit.and",cr0,h.const(0x80000001)),0x80000001),
        h.expect(h.op("bit.and",cr4,h.const(0x21020)),32),
        h.expect(h.op("bit.and",efer,h.const(0x500)),0x500),
        h.expect(h.op("bit.and",cr3,h.const(4095)),0),
        h.expect(h.call("f4",cr3,h.const(4096)),1)),"good",[])
    pieces.append(finish(h,[("good",1),("bad",0)]))
    h=H("f6",["cap","state","bound"])
    h.env["count"]=timer_count(h,h.p("cap"));h.env["i"]=h.const(0)
    mask=h.op("int.sub.wrap",h.op("int.shl.checked",h.const(1),h.p("count")),h.const(1))
    irq=h.op("int.cast",h.op("x86.mmio.read32",h.const(BASE+0x20),typ="u32"),attr={"mode":"wrap"})
    keys=["state","bound","count","i"]
    h.branch(h.expect(h.op("bit.and",irq,mask),0),"timer",keys)
    h.block("timer",keys)
    at=h.op("int.add.wrap",h.const(BASE+0x100),h.op("int.mul.wrap",h.p("i"),h.const(32)))
    h.env["value"]=read(h,at)
    h.branch(h.expect(h.op("bit.and",h.p("value"),h.const(0x4004)),0),
        "binding",keys+["value"])
    h.block("binding",keys+["value"])
    h.branch(h.expect(h.p("bound"),0),"next",keys,"compare",keys+["value"])
    h.block("compare",keys+["value"])
    off=h.add(h.op("int.mul.wrap",h.p("i"),h.const(8)),128)
    saved=read(h,h.op("int.add.wrap",h.p("state"),off))
    h.branch(h.eq(saved,h.p("value")),"next",keys)
    h.block("next",keys);h.env["i"]=h.add(h.p("i"),1)
    h.branch(h.op("compare.lt",h.p("i"),h.p("count"),typ="bool"),"timer",keys,"good",[])
    pieces.append(finish(h,[("good",1),("bad",0)]))
    h=H("f7",["state","owner"])
    cap=read(h,h.p("state"),40);config=read(h,h.p("state"),48)
    period=read(h,h.p("state"),56);epoch=read(h,h.p("state"),64)
    last=read(h,h.p("state"),72);count=read(h,h.p("state"),88)
    prior=read(h,h.p("state"),104)
    checks=[h.expect(read(h,h.p("state"),0),MAGIC),h.expect(read(h,h.p("state"),8),1),
        h.eq(read(h,h.p("state"),16),h.p("owner")),h.eq(read(h,h.p("state"),24),h.p("state")),
        h.expect(read(h,h.p("state"),32),BASE),h.expect(h.call("f9",cap),1),
        h.eq(period,h.op("int.shr.checked",cap,h.const(32))),h.eq(count,timer_count(h,cap)),
        h.expect(h.op("bit.and",prior,h.const(3)),0),h.eq(config,h.op("bit.or",prior,h.const(1))),
        h.op("compare.ge",last,epoch,typ="bool"),
        h.eq(read(h,h.p("state"),96),h.op("x86.cr3.read")),
        h.expect(read(h,h.p("state"),112),0),h.expect(read(h,h.p("state"),120),0)]
    h.env["count"]=count
    h.branch(h.all(*checks),"padding",["state","count"])
    h.block("padding",["state","count"])
    start=h.add(h.op("int.mul.wrap",h.p("count"),h.const(8)),128)
    h.env["i"]=h.const(0)
    h.branch(h.expect(h.call("f8",h.p("state"),start,h.const(STATE_BYTES)),1),
        "timer",["state","count","i"])
    h.block("timer",["state","count","i"])
    address=h.op("int.add.wrap",h.add(h.p("state"),128),h.op("int.mul.wrap",h.p("i"),h.const(8)))
    h.branch(h.expect(h.op("bit.and",read(h,address),h.const(0x4004)),0),
        "next",["state","count","i"])
    h.block("next",["state","count","i"]);h.env["i"]=h.add(h.p("i"),1)
    h.branch(h.op("compare.lt",h.p("i"),h.p("count"),typ="bool"),"timer",["state","count","i"],"good",[])
    pieces.append(finish(h,[("good",1),("bad",0)]))
    h=H("f8",["base","offset","end"])
    h.jump("loop",["base","offset","end"])
    h.block("loop",["base","offset","end"])
    h.branch(h.op("compare.lt",h.p("offset"),h.p("end"),typ="bool"),
        "word",["base","offset","end"],"good",[])
    h.block("word",["base","offset","end"])
    address=h.op("int.add.wrap",h.p("base"),h.p("offset"))
    h.branch(h.expect(read(h,address),0),"next",["base","offset","end"])
    h.block("next",["base","offset","end"]);h.env["offset"]=h.add(h.p("offset"),8)
    h.jump("loop",["base","offset","end"])
    pieces.append(finish(h,[("good",1),("bad",0)]))
    h=H("f9",["cap"])
    period=h.op("int.shr.checked",h.p("cap"),h.const(32))
    h.branch(h.all(h.op("compare.gt",period,h.const(0),typ="bool"),
        h.op("compare.le",period,h.const(100000000),typ="bool"),
        h.expect(h.op("bit.and",h.p("cap"),h.const(8192)),8192),
        h.op("compare.ne",h.op("bit.and",h.p("cap"),h.const(255)),h.const(0),typ="bool")),
        "good",[])
    pieces.append(finish(h,[("good",1),("bad",0)]))
    h=H("f10",["state","cap"]);h.env["count"]=timer_count(h,h.p("cap"));h.env["i"]=h.const(0)
    keys=["state","count","i"];h.jump("timer",keys);h.block("timer",keys)
    address=h.op("int.add.wrap",h.const(BASE+0x100),h.op("int.mul.wrap",h.p("i"),h.const(32)))
    value=read(h,address)
    target=h.op("int.add.wrap",h.add(h.p("state"),128),h.op("int.mul.wrap",h.p("i"),h.const(8)))
    put(h,target,0,value)
    h.env["i"]=h.add(h.p("i"),1)
    h.branch(h.op("compare.lt",h.p("i"),h.p("count"),typ="bool"),"timer",keys,"done",[])
    h.block("done",[]);h.ret(0);pieces.append(h.finish())
    return PROFILE+"\nexports(f0,f1)\n"+"".join(pieces)

def contract():
    return dict(schema="heptakernel.x86-hpet-counter.v1",
        profile=PROFILE,source="src/x86_hpet_counter_v1.hepta",
        source_sha256=hashlib.sha256(generate().encode()).hexdigest(),
        complete_exports=[
            dict(symbol="f0",role="initialize",parameters=["state:u64","state_bytes:u64","owner:u64","base:u64"],result="u64"),
            dict(symbol="f1",role="sample",parameters=["state:u64","state_bytes:u64","owner:u64","output:u64","output_bytes:u64"],result="u64")],
        effects=["privilege","atomic","read","write","trap"],imports=[],
        root_geometry=dict(state_bytes=STATE_BYTES,output_bytes=OUTPUT_BYTES,alignment=8,
            resident_low=0x100000,resident_end=0x40000000,output_state_disjoint=True),
        hpet=dict(base=BASE,mapped_bytes=4096,capabilities=0,configuration=0x10,
            interrupt_status=0x20,counter=0xf0,timer_config_base=0x100,timer_stride=32,
            period_unit="femtoseconds",period_min=1,period_max=100000000,
            required_counter_bits=64,bounded_high_low_high_attempts=ATTEMPTS,
            counter_reset_by_subject=False,only_device_write="configuration low32 OR 1"),
        state_words={"magic":0,"version":8,"owner":16,"self":24,"hpet_base":32,
            "capabilities":40,"enabled_configuration":48,"period_fs":56,"epoch_cycles":64,
            "last_cycles":72,"sample_count":80,"timer_count":88,"page_root":96,
            "original_configuration":104,"reserved_zero":[112,120]},
        timer_binding=dict(offset=128,stride=8,slots=32,unused_zero=True),
        padding_zero=[384,512],
        sample_words=["cycles","period_fs","epoch_cycles","elapsed_cycles","sample_number",
            "owner","capabilities","enabled_configuration"],
        statuses={"ok":0,"bad_shape":1,"bad_execution_context":2,"state_not_empty":3,
            "bad_capabilities":4,"already_active_or_legacy":5,"timer_interrupts_active":6,
            "counter_unstable":7,"hardware_binding_changed":8,"invalid_state_or_owner":9,
            "sample_count_overflow":10,"counter_backwards_or_wrapped":11,
            "hardware_changed_after_enable_fail_stop":128},
        preconditions=[
            "One BSP; CPL0 long mode; IF and DF clear; no nested NMI or concurrent writer.",
            "Fixed trusted supervisor uncacheable HPET mapping; generic ACPI discovery is not implemented.",
            "State and output are resident exclusive real allocations without physical aliases; numeric range checks do not prove authority.",
            "Caller must fail-stop on status128 or a trap after the device-write boundary; no hardware rollback is claimed.",
            "Only the bound owner may operate this hardware instance; owner is an equality handle, not authentication."],
        publication=dict(all_software_validation_before_software_writes=True,
            initialization_magic_last=True,atomic_multiword_publication=False,
            hardware_enable_before_state_publish=True,hardware_failure_rollback=False),
        scope=dict(continuous_counter_source=True,real_hardware_requires_guest_qualification=True,
            host_privileged_execution=False,cpu_accounting_connected=False,
            production_runtime_integrated=False,smp=False,suspend_resume=False,
            nanosecond_conversion=False,full_linux_acceptance="HOLD"))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    source=generate().encode()
    abi=(json.dumps(contract(),sort_keys=True,indent=2)+"\n").encode()
    if args.write:
        SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    print(json.dumps(dict(status="SOURCE_BOUND",source_bytes=len(source),
        source_sha256=hashlib.sha256(source).hexdigest(),
        abi_sha256=hashlib.sha256(abi).hexdigest(),native_subject_calls=0,guest_executions=0),sort_keys=True))

if __name__=="__main__":main()
