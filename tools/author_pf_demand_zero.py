#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the bounded HIA #PF callback and retain the exact original VM body.

This file runs only while preparing source. It never participates in a guest,
builds no machine instructions, and does not service page faults on the host.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/x86_pf_demand_zero.hepta"
VM = ROOT / "src/x86_guest_anon_publish.hepta"
RECORD_BYTES = 12928
OBS_BYTES = 40960
PHYS = 0x400000
VIRTUAL = 0x40000000
VM_NAMES = {"f0": "vm_publish", "ptr_valid": "vm_ptr_valid",
            "parent_matches": "vm_parent_matches", "valid_table": "vm_valid_table",
            "paging_mode": "vm_paging_mode"}


class Function:
    def __init__(self, name, params, result, effects, entry="start"):
        self.name, self.index = name, 0
        self.lines = [f"fn {name}({','.join(k+':'+t for k,t in params)}) -> ({result}) effects({effects}) entry({entry})"]
        self.block(entry, params)

    def block(self, name, params=()):
        self.lines.append(f"block {name}({','.join(k+':'+t for k,t in params)})")

    def value(self, typ, operation, *args, attribute=""):
        self.index += 1
        name = f"{self.name}__v{self.index}"
        self.lines.append(f"  {name}:{typ} = {operation}({','.join(args)})" + (" " + attribute if attribute else ""))
        return name

    def const(self, value, typ="u64"):
        return self.value(typ, "const", attribute='{"value":'+str(value)+'}')

    def call(self, target, *args, typ="u64"):
        return self.value(typ, "call", *args, attribute='{"function":"'+target+'"}')

    def effect(self, operation, *args, attribute=""):
        self.lines.append(f"  _ = {operation}({','.join(args)})" + (" " + attribute if attribute else ""))

    def read(self, base, offset):
        return self.call("pf_read", base, self.const(offset))

    def write(self, base, offset, value):
        self.effect("call", base, self.const(offset), value, attribute='{"function":"pf_write"}')

    def copy(self, source, target, size):
        self.effect("call", source, target, self.const(size), attribute='{"function":"pf_copy"}')

    def add(self, base, offset):
        return self.value("u64", "int.add.wrap", base, self.const(offset))

    def test(self, op, a, b):
        return self.value("bool", "compare."+op, a, b)

    def all(self, values):
        result = values[0]
        for value in values[1:]:result = self.value("bool", "bool.and", result, value)
        return result

    def branch(self, value, yes, no):
        self.lines.append(f"  branch {value} {yes} {no}")

    def jump(self, target):
        self.lines.append("  jump " + target)

    def ret(self, value):
        self.lines.append(f"  ret({value})")

    def text(self):
        return "\n".join(self.lines+["end", ""])


def callbacks():
    effects = "privilege,atomic,read,write,trap"
    f = Function("f0", [("raw","u64")], "u64", effects)
    modes = f.call("vm_paging_mode", typ="bool")
    f.branch(modes, "owned(raw)", "unowned()")
    f.block("owned", [("owned_raw", "u64")])
    state = f.value("u64", "x86.msr.read", f.const(0xc0000101,"u32"))
    accepted = f.call("pf_extent",state,f.const(4096),f.const(4095),typ="bool")
    f.branch(accepted, f"configuration({state},owned_raw)", "unowned()")
    f.block("configuration",[("s","u64"),("r","u64")])
    flags = f.value("u64","x86.rflags.read")
    valid = f.call("pf_resources","s","r",typ="bool")
    quiet = f.test("eq",f.value("u64","bit.and",flags,f.const(0x600)),f.const(0))
    cr4 = f.value("u64","x86.cr4.read")
    fsgs = f.test("eq",f.value("u64","bit.and",cr4,f.const(0x10000)),f.const(0))
    okay = f.all([valid,quiet,fsgs])
    f.branch(okay,f"admit_record(s,r,{flags})","unowned()")
    f.block("admit_record",[("s1","u64"),("r1","u64"),("fl1","u64")])
    calls,count = f.read("s1",16),f.read("s1",24)
    bounded=f.all([f.test("lt",calls,f.const(3)),f.test("le",count,f.const(2))])
    f.branch(bounded,f"record(s1,r1,fl1,{calls},{count})","unowned()")
    f.block("record",[("s2","u64"),("r2","u64"),("fl2","u64"),("calls2","u64"),("count2","u64")])
    obs=f.read("s2",240)
    rec=f.value("u64","int.add.wrap",obs,f.value("u64","int.mul.wrap","calls2",f.const(RECORD_BYTES)))
    active=f.read("s2",88);spare=f.read("s2",96);ret=f.read("s2",32)
    kgs=f.value("u64","x86.msr.read",f.const(0xc0000102,"u32"));cr3=f.value("u64","x86.cr3.read")
    parent=f.read(f.read("s2",80),0)
    for offset,value in ((0,"r2"),(8,"fl2"),(16,"s2"),(24,kgs),(32,"count2"),(48,ret),
                         (56,cr3),(64,parent),(72,parent),(80,active),(88,spare),(104,f.const(0xffffffffffffffff)),
                         (112,active),(120,"count2")):
        f.write(rec,offset,value)
    f.copy("r2",f.add(rec,128),176)
    f.copy(active,f.add(rec,640),4096)
    for offset,value in ((16,f.value("u64","int.add.wrap","calls2",f.const(1))),(40,"r2"),(48,"fl2"),
                         (160,"s2"),(168,kgs),(176,cr3),(192,parent),(200,parent)):
        f.write("s2",offset,value)
    available=f.test("lt","count2",f.const(2))
    f.branch(available,f"fault(s2,r2,{rec},count2,{active},{spare},{ret})",f"refuse(s2,r2,{rec},{f.const(2)})")
    f.block("fault",[("s3","u64"),("r3","u64"),("rec3","u64"),("count3","u64"),("a3","u64"),("p3","u64"),("ret3","u64")])
    address=f.value("u64","int.add.wrap",f.const(VIRTUAL+128),f.value("u64","int.mul.wrap","count3",f.const(4096)))
    first=f.test("eq","count3",f.const(0))
    error=f.value("u64","select",first,f.const(4),f.const(6))
    rip_offset=f.value("u64","select",first,f.const(112),f.const(120))
    expected_rip=f.call("pf_read","s3",rip_offset)
    matches=f.all([f.test("eq",f.read("r3",0),address),f.test("eq",f.read("r3",128),error),
                   f.test("eq",f.read("r3",136),expected_rip),
                   f.test("eq",f.read("r3",160),f.read("s3",208))])
    f.branch(matches,"ownership(s3,r3,rec3,count3,a3,p3,ret3)",f"refuse(s3,r3,rec3,{f.const(3)})")
    f.block("ownership",[("s4","u64"),("r4","u64"),("rec4","u64"),("count4","u64"),("a4","u64"),("p4","u64"),("ret4","u64")])
    owned=f.call("pf_table_owned","a4","count4",typ="bool")
    f.branch(owned,"prepare(s4,r4,rec4,count4,a4,p4,ret4)",f"refuse(s4,r4,rec4,{f.const(4)})")
    f.block("prepare",[("s5","u64"),("r5","u64"),("rec5","u64"),("count5","u64"),("a5","u64"),("p5","u64"),("ret5","u64")])
    physical=f.value("u64","int.add.wrap",f.const(PHYS),f.value("u64","int.mul.wrap","count5",f.const(4096)))
    f.write("rec5",96,physical)
    f.effect("call",physical,attribute='{"function":"pf_zero"}')
    f.copy(physical,f.add("rec5",8832),4096)
    f.copy("a5","p5",4096)
    slot=f.value("u64","int.mul.wrap","count5",f.const(8))
    leaf=f.value("u64","bit.or",physical,f.const(0x8000000000000007))
    f.effect("call","p5",slot,leaf,attribute='{"function":"pf_write"}')
    f.copy("p5",f.add("rec5",4736),4096)
    f.copy(f.add("r5",8),"ret5",120)
    f.copy(f.add("r5",136),f.add("ret5",120),40)
    f.copy("ret5",f.add("rec5",480),160)
    published=f.call("vm_publish",f.read("s5",56),f.read("s5",64),f.read("s5",72),f.read("s5",80),"a5","p5")
    f.write("rec5",104,published);f.write("s5",184,published)
    okay=f.test("eq",published,f.const(0))
    f.branch(okay,"committed(s5,r5,rec5,count5,a5,p5,ret5)",f"refuse(s5,r5,rec5,{published})")
    f.block("committed",[("s6","u64"),("r6","u64"),("rec6","u64"),("count6","u64"),("a6","u64"),("p6","u64"),("ret6","u64")])
    new_count=f.value("u64","int.add.wrap","count6",f.const(1))
    parent_after=f.read(f.read("s6",80),0)
    for offset,value in ((24,new_count),(88,"p6"),(96,"a6"),(144,f.const(0)),(152,"ret6"),(200,parent_after)):
        f.write("s6",offset,value)
    for offset,value in ((40,f.const(0)),(72,parent_after),(112,"p6"),(120,new_count)):
        f.write("rec6",offset,value)
    f.copy("r6",f.add("rec6",304),176)
    f.ret("ret6")
    f.block("refuse",[("rs","u64"),("rr","u64"),("rc","u64"),("code","u64")])
    f.write("rs",144,"code");f.write("rc",40,"code")
    f.copy("rr",f.add("rc",304),176)
    f.ret(f.const(0))
    f.block("unowned")
    f.ret(f.const(0))
    return f.text()


def resources():
    f=Function("pf_resources",[("s","u64"),("raw","u64")],"bool","privilege,read,trap")
    selected=f.read("s",32);obs=f.read("s",240);top=f.read("s",8);bottom=f.read("s",232)
    pages=[f.read("s",offset) for offset in (56,64,72,80,88,96)]
    accepted=[f.call("pf_extent",selected,f.const(160),f.const(15),typ="bool"),
              f.call("pf_extent",obs,f.const(OBS_BYTES),f.const(4095),typ="bool"),
              f.call("pf_extent",bottom,f.const(16384),f.const(15),typ="bool")]
    accepted += [f.call("pf_extent",page,f.const(4096),f.const(4095),typ="bool") for page in pages]
    accepted += [f.test("eq",top,f.add(bottom,16384)),f.test("eq",top,f.add("raw",176)),
                 f.test("eq",f.read("s",104),f.const(PHYS)),f.test("eq",f.read("s",224),f.const(2))]
    ranges=[("s",4096),(selected,160),(obs,OBS_BYTES),(bottom,16384),*((page,4096) for page in pages)]
    for i,(a,extent_a) in enumerate(ranges):
        for b,extent_b in ranges[i+1:]:
            left=f.test("le",f.add(a,extent_a),b);right=f.test("le",f.add(b,extent_b),a)
            accepted.append(f.value("bool","bool.or",left,right))
    f.ret(f.all(accepted))
    return f.text()


def helpers():
    result=[]
    f=Function("pf_extent",[("base","u64"),("extent","u64"),("mask","u64")],"bool","")
    maximum=f.value("u64","int.sub.wrap",f.const(0x400000),"extent")
    f.ret(f.all([f.test("ge","base",f.const(4096)),f.test("le","base",maximum),
                 f.test("eq",f.value("u64","bit.and","base","mask"),f.const(0))]))
    result.append(f.text())
    f=Function("pf_read",[("base","u64"),("offset","u64")],"u64","privilege,read,trap")
    address=f.value("u64","int.add.wrap","base","offset")
    low=f.value("u32","x86.mmio.read32",address);high=f.value("u32","x86.mmio.read32",f.add(address,4))
    lo=f.value("u64","int.cast",low,attribute='{"mode":"wrap"}');hi=f.value("u64","int.cast",high,attribute='{"mode":"wrap"}')
    f.ret(f.value("u64","bit.or",lo,f.value("u64","int.shl.checked",hi,f.const(32))))
    result.append(f.text())
    f=Function("pf_write",[("base","u64"),("offset","u64"),("value","u64")],"","privilege,write,trap")
    address=f.value("u64","int.add.wrap","base","offset")
    low=f.value("u32","int.cast","value",attribute='{"mode":"wrap"}')
    high=f.value("u32","int.cast",f.value("u64","int.shr.checked","value",f.const(32)),attribute='{"mode":"wrap"}')
    f.effect("x86.mmio.write32",address,low);f.effect("x86.mmio.write32",f.add(address,4),high);f.ret("")
    result.append(f.text())
    f=Function("pf_copy",[("source","u64"),("target","u64"),("bytes","u64")],"","privilege,read,write,trap")
    f.jump(f"loop(source,target,bytes,{f.const(0)})")
    f.block("loop",[("s","u64"),("t","u64"),("n","u64"),("i","u64")])
    more=f.test("lt","i","n");f.branch(more,"copy(s,t,n,i)","done()")
    f.block("copy",[("cs","u64"),("ct","u64"),("cn","u64"),("ci","u64")])
    word=f.call("pf_read","cs","ci");f.effect("call","ct","ci",word,attribute='{"function":"pf_write"}')
    f.jump(f"loop(cs,ct,cn,{f.value('u64','int.add.wrap','ci',f.const(8))})")
    f.block("done");f.ret("");result.append(f.text())
    f=Function("pf_zero",[("target","u64")],"","privilege,write,trap")
    f.jump(f"loop(target,{f.const(0)})")
    f.block("loop",[("t","u64"),("i","u64")])
    more=f.test("lt","i",f.const(4096));f.branch(more,"write(t,i)","done()")
    f.block("write",[("t1","u64"),("i1","u64")])
    f.effect("call","t1","i1",f.const(0),attribute='{"function":"pf_write"}')
    f.jump(f"loop(t1,{f.value('u64','int.add.wrap','i1',f.const(8))})")
    f.block("done");f.ret("");result.append(f.text())
    f=Function("pf_table_owned",[("table","u64"),("count","u64")],"bool","privilege,read,trap")
    f.jump(f"loop(table,count,{f.const(0)})")
    f.block("loop",[("t","u64"),("n","u64"),("i","u64")])
    more=f.test("lt","i",f.const(512));f.branch(more,"read(t,n,i)","yes()")
    f.block("read",[("t1","u64"),("n1","u64"),("i1","u64")])
    actual=f.call("pf_read","t1",f.value("u64","int.mul.wrap","i1",f.const(8)))
    owned=f.test("lt","i1","n1")
    f.branch(owned,f"owned(t1,n1,i1,{actual})",f"hole(t1,n1,i1,{actual})")
    f.block("owned",[("t2","u64"),("n2","u64"),("i2","u64"),("a2","u64")])
    physical=f.value("u64","int.add.wrap",f.const(PHYS),f.value("u64","int.mul.wrap","i2",f.const(4096)))
    expected=f.value("u64","bit.or",physical,f.const(0x8000000000000007))
    masked=f.value("u64","bit.and","a2",f.const(0xffffffffffffff9f))
    okay=f.test("eq",masked,expected);f.branch(okay,"next(t2,n2,i2)","no()")
    f.block("hole",[("t3","u64"),("n3","u64"),("i3","u64"),("a3","u64")])
    zero=f.test("eq","a3",f.const(0));f.branch(zero,"next(t3,n3,i3)","no()")
    f.block("next",[("t4","u64"),("n4","u64"),("i4","u64")])
    f.jump(f"loop(t4,n4,{f.value('u64','int.add.wrap','i4',f.const(1))})")
    f.block("yes");f.ret(f.const(True,"bool"))
    f.block("no");f.ret(f.const(False,"bool"))
    result.append(f.text())
    return "".join(result)


def inherited_vm():
    source=VM.read_text().split("exports(f0)\n",1)[1]
    for old,new in VM_NAMES.items():
        source=re.sub(r"(?<=fn )"+re.escape(old)+r"(?=\()",new,source)
        source=source.replace('"function":"'+old+'"','"function":"'+new+'"')
    return source


def document():
    return ("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"+
            callbacks()+resources()+helpers()+inherited_vm()).replace('"value":True','"value":true').replace('"value":False','"value":false')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args();source=document()
    if args.check:assert SOURCE.read_text()==source
    else:SOURCE.write_text(source)
    print(f"{SOURCE}: {len(source.encode())} bytes; complete original VM publisher retained")


if __name__=="__main__":main()
