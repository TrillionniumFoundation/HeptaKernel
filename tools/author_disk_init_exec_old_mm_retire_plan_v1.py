#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded old-MM retirement plan from explicit pending ownership.

The plan records old bootstrap and anonymous data frames and snapshots all
three ownership-provider inputs. It neither releases frames nor grants a
lease. Live publication and translation retirement are separate obligations.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from author_disk_init_usercopy_plan import Text, functions

if sys.flags.optimize or not __debug__:
    raise SystemExit("Retirement-plan authoring requires assertions")

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/disk_init_exec_old_mm_retire_plan_v1.hepta"
ABI = ROOT / "compatibility/disk-init-exec-old-mm-retire-plan-v1-abi.json"
EXPORT = "native_disk_init_exec_old_mm_retire_plan_v1"
PROVIDER = "native_disk_init_current_mm_ownership_v1"
OWNER_SOURCE = ROOT / "src/disk_init_current_mm_ownership_v1.hepta"
OWNER_SHA = "04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb"
ORIGINAL_OWNER = ROOT / "src/disk_init_anon_ownership.hepta"
ORIGINAL_OWNER_SHA = "31e8e87d19032bbbf9af116315aa1d204f8be8cddd67b7715078d491cbd901cf"
ORIGINAL_PLAN = ROOT / "src/disk_init_usercopy_plan.hepta"
ORIGINAL_PLAN_SHA = "0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe"
INPUT_BYTES, OUTPUT_BYTES = 65600, 36864
MAGIC = int.from_bytes(b"HKXRT001", "little")
U64 = (1 << 64) - 1
sha = lambda raw: hashlib.sha256(raw).hexdigest()


class Writer(Text):
    def value(self, kind, expression):
        self.serial += 1
        name = "rp_v" + str(self.serial)
        self.line("  " + name + ":" + kind + " = " + expression)
        return name

    def read(self, root, at):
        return self.call("u64", "rp_read", root, self.c(at) if isinstance(at, int) else at)

    def write(self, root, at, value):
        return self.call("u64", "rp_write", root, self.c(at) if isinstance(at, int) else at, value)

    def add(self, a, b):
        return self.op("u64", "int.add.wrap", a, self.c(b) if isinstance(b, int) else b)

    def mul(self, a, b):
        return self.op("u64", "int.mul.wrap", a, self.c(b) if isinstance(b, int) else b)

    def clear(self, root):
        self.line("  _ = buffer.fill_range(" + ",".join(
            (root, self.c(0, "usize"), self.c(OUTPUT_BYTES, "usize"), self.c(0, "u8"))) + ")")


def entry(t):
    t.line("fn " + EXPORT + "(owners:readbuf,plan:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(owners:readbuf,plan:mutbuf)")
    sizes = [
        t.op("bool", "compare.eq", t.op("usize", "buffer.len", "owners"), t.c(INPUT_BYTES, "usize")),
        t.op("bool", "compare.eq", t.op("usize", "buffer.len", "plan"), t.c(OUTPUT_BYTES, "usize")),
    ]
    t.line("  branch " + t.all(sizes) + " owner(owners,plan) invalid()")
    t.line("block owner(o:readbuf,p:mutbuf)")
    t.clear("p")
    pool, claim, state = t.borrow("o",40960,12288), t.borrow("o",53312,12288), t.borrow("o",4096,8192)
    result = t.call("u64", PROVIDER, pool, claim, state)
    t.end(state, claim, pool)
    t.line("  branch " + t.eq(result,0) + " phase(o,p) refused(" + result + ")")
    t.line("block phase(o:readbuf,p:mutbuf)")
    t.line("  branch " + t.eq(t.read("o",10256),1) + " records(o,p) busy()")
    t.line("block records(o:readbuf,p:mutbuf)")
    count = t.call("u64", "rp_records", "o", "p")
    good = t.all([t.op("bool","compare.ge",count,t.c(6)), t.op("bool","compare.le",count,t.c(70))])
    t.line("  branch " + good + " publish(o,p," + count + ") inconsistent(p)")
    t.line("block publish(o:readbuf,p:mutbuf,n:u64)")
    for source, size, target in [(40960,12288,4096),(53312,12288,16384),(4096,8192,28672)]:
        t.call("u64", "rp_copy", "o", t.c(source), t.c(size), "p", t.c(target))
    fields = {
        8:t.c(1), 16:t.c(OUTPUT_BYTES), 24:t.c(32), 32:t.c(70),
        40:"n", 48:t.op("u64","int.sub.wrap","n",t.c(6)), 56:t.c(8),
        64:t.read("o",8208), 72:t.read("o",10304), 80:t.c(1),
        88:t.c(4096), 96:t.c(16384), 104:t.c(28672), 112:t.c(256),
        120:t.c(INPUT_BYTES), 128:t.read("o",40992),
        136:t.read("o",10416), 144:t.read("o",10424),
        160:t.read("o",10312), 168:t.read("o",10320), 176:t.read("o",10328),
    }
    for at, value in fields.items():
        t.write("p",at,value)
    t.write("p",0,t.c(MAGIC))
    t.line("  ret(" + t.c(0) + ")")
    t.line("block inconsistent(p:mutbuf)")
    t.clear("p")
    t.line("  ret(" + t.c((-5)&U64) + ")")
    t.line("block refused(status:u64)")
    t.line("  ret(status)")
    for label, status in [("invalid",-22),("busy",-16)]:
        t.line("block " + label + "()")
        t.line("  ret(" + t.c(status&U64) + ")")
    t.line("end")


def records(t):
    t.line("fn rp_records(owners:readbuf,plan:mutbuf) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(owners:readbuf,plan:mutbuf)")
    t.line("  jump boot(owners,plan," + t.c(0) + ")")
    t.line("block boot(o:readbuf,p:mutbuf,i:u64)")
    t.line("  branch " + t.op("bool","compare.lt","i",t.c(6)) + " boot_frame(o,p,i) anon(o,p," + t.c(0) + "," + t.c(6) + ")")
    t.line("block boot_frame(o:readbuf,p:mutbuf,i:u64)")
    pa=t.read("o",t.add(t.mul("i",8),53440))
    arena=t.call("u64","rp_arena","o",t.c(4096),pa)
    t.line("  branch " + t.op("bool","compare.ne",arena,t.c(U64)) + " boot_record(o,p,i," + pa + "," + arena + ") fail()")
    t.line("block boot_record(o:readbuf,p:mutbuf,i:u64,pa:u64,arena:u64)")
    t.call("u64","rp_record","p","i",t.c(1),"i","pa","arena")
    t.line("  jump boot(o,p," + t.add("i",1) + ")")
    t.line("block anon(o:readbuf,p:mutbuf,i:u64,n:u64)")
    t.line("  branch " + t.op("bool","compare.lt","i",t.c(64)) + " anon_frame(o,p,i,n) done(n)")
    t.line("block anon_frame(o:readbuf,p:mutbuf,i:u64,n:u64)")
    pa=t.read("o",t.add(t.mul("i",8),8224))
    t.line("  branch " + t.eq(pa,0) + " next(o,p,i,n) anon_arena(o,p,i,n," + pa + ")")
    t.line("block anon_arena(o:readbuf,p:mutbuf,i:u64,n:u64,pa:u64)")
    arena=t.call("u64","rp_arena","o",t.c(4096),"pa")
    t.line("  branch " + t.op("bool","compare.ne",arena,t.c(U64)) + " anon_record(o,p,i,n,pa," + arena + ") fail()")
    t.line("block anon_record(o:readbuf,p:mutbuf,i:u64,n:u64,pa:u64,arena:u64)")
    t.call("u64","rp_record","p","n",t.c(2),"i","pa","arena")
    t.line("  jump next(o,p,i," + t.add("n",1) + ")")
    t.line("block next(o:readbuf,p:mutbuf,i:u64,n:u64)")
    t.line("  jump anon(o,p," + t.add("i",1) + ",n)")
    t.line("block done(n:u64)")
    t.line("  ret(n)")
    t.line("block fail()")
    t.line("  ret(" + t.c(U64) + ")")
    t.line("end")

    t.line("fn rp_record(plan:mutbuf,index:u64,kind:u64,slot:u64,pa:u64,arena:u64) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(plan:mutbuf,index:u64,kind:u64,slot:u64,pa:u64,arena:u64)")
    at=t.add(t.mul("index",32),256)
    for delta,value in [(0,"kind"),(8,"slot"),(16,"pa"),(24,"arena")]:
        t.write("plan",t.add(at,delta),value)
    t.line("  ret(" + t.c(0) + ")")
    t.line("end")


def copy_bytes(t):
    t.line("fn rp_copy(source:readbuf,at:u64,count:u64,target:mutbuf,offset:u64) -> (u64) effects(read,write,trap) entry(start)")
    t.line("block start(source:readbuf,at:u64,count:u64,target:mutbuf,offset:u64)")
    t.line("  jump loop(source,at,count,target,offset," + t.c(0) + ")")
    t.line("block loop(s:readbuf,a:u64,n:u64,t:mutbuf,o:u64,i:u64)")
    t.line("  branch " + t.op("bool","compare.lt","i","n") + " octet(s,a,n,t,o,i) done()")
    t.line("block octet(s:readbuf,a:u64,n:u64,t:mutbuf,o:u64,i:u64)")
    x=t.value("usize","int.cast("+t.add("a","i")+') {"mode":"wrap"}')
    y=t.value("usize","int.cast("+t.add("o","i")+') {"mode":"wrap"}')
    byte=t.op("u8","buffer.load","s",x)
    t.line("  _ = buffer.store(t," + y + "," + byte + ")")
    t.line("  jump loop(s,a,n,t,o," + t.add("i",1) + ")")
    t.line("block done()")
    t.line("  ret(" + t.c(0) + ")")
    t.line("end")


def unique_block_parameters(raw):
    output=[]
    for name,body in functions(raw).items():
        text=body.decode().splitlines();header=text[0]
        label=re.search(r'entry\((\w+)\)',header)[1]
        entry=re.search(r'^block '+label+r'\(([^)]*)\)$',body.decode(),re.M)[1]
        def declaration(params,label):
            rows=[p.split(':') for p in params.split(',') if p]
            return ','.join('bp_'+label+'_'+n+':'+typ for n,typ in rows),{n:'bp_'+label+'_'+n for n,_ in rows}
        args,_=declaration(entry,label)
        header=re.sub(r'^(fn \w+\()[^)]*(\))',lambda m:m[1]+args+m[2],header)
        lines=[header];mapping={}
        for line in text[1:]:
            match=re.fullmatch(r'block (\w+)\(([^)]*)\)',line)
            if match:
                params,mapping=declaration(match[2],match[1]);lines.append('block '+match[1]+'('+params+')')
            elif line=='end':lines.append(line)
            else:
                line=re.sub(r'\(([^()]*)\)',lambda m:'('+','.join(mapping.get(x,x) for x in m[1].split(','))+')',line)
                line=re.sub(r'^(  branch )(\w+)',lambda m:m[1]+mapping.get(m[2],m[2]),line)
                lines.append(line)
        output.append(('\n'.join(lines)+'\n').encode())
    assert len(output)==len(functions(raw))
    return b''.join(output)


def check_ssa_inverse(original,renamed):
    old,new=functions(original),functions(renamed)
    assert old.keys()==new.keys() and b"bp_" not in original
    evidence=[]
    for name,body in old.items():
        inverse=new[name];mapping={}
        for match in re.finditer(rb'^block (\w+)\(([^)]*)\)$',body,re.M):
            label,params=match.groups()
            for declaration in params.split(b","):
                if not declaration:continue
                parameter=declaration.split(b":")[0]
                replacement=b"bp_"+label+b"_"+parameter
                assert replacement not in mapping
                mapping[replacement]=parameter
        for replacement,parameter in mapping.items():
            inverse=re.sub(rb"\b"+replacement+rb"\b",parameter,inverse)
        assert inverse==body,(name,"complete SSA inverse differs")
        definitions=[]
        for match in re.finditer(rb'^block \w+\(([^)]*)\)$',new[name],re.M):
            definitions += [p.split(b":")[0] for p in match[1].split(b",") if p]
        definitions += re.findall(rb'^  (\w+):\w+ = ',new[name],re.M)
        assert len(definitions)==len(set(definitions)),(name,"duplicate SSA definition")
        evidence.append(dict(function=name,complete_inverse_equal=True,
            original_sha256=sha(body),normalized_sha256=sha(new[name]),
            renamed_block_parameters=len(mapping),definitions=len(definitions)))
    assert b"".join(old.values())==original and b"".join(new.values())==renamed
    return evidence


def compose():
    old_owner, old_plan, current = ORIGINAL_OWNER.read_bytes(), ORIGINAL_PLAN.read_bytes(), OWNER_SOURCE.read_bytes()
    assert sha(old_owner)==ORIGINAL_OWNER_SHA and sha(old_plan)==ORIGINAL_PLAN_SHA and sha(current)==OWNER_SHA
    t=Writer()
    for emit in (entry,records,copy_bytes): emit(t)
    original_derived=t.text()
    derived=unique_block_parameters(original_derived)
    ssa_inverses=check_ssa_inverse(original_derived,derived)
    originals=functions(old_owner)
    write_original=functions(old_plan)["ac_write"]
    adaptations=[
        ("rp_read",originals["f1"],{"f1":"rp_read"}),
        ("rp_arena",originals["f10"],{"f10":"rp_arena","f1":"rp_read"}),
        ("rp_write",write_original,{"ac_write":"rp_write"}),
    ]
    helpers=[]; inverses=[]
    for name,raw,names in adaptations:
        renamed=raw
        for before,after in names.items():
            renamed=re.sub(rb"\b"+before.encode()+rb"\b",after.encode(),renamed)
        inverse=renamed
        for before,after in names.items():
            inverse=re.sub(rb"\b"+after.encode()+rb"\b",before.encode(),inverse)
        assert inverse==raw
        helpers.append(renamed)
        inverses.append(dict(function=name,full_inverse_equal=True,original_sha256=sha(raw),derived_sha256=sha(renamed),names=names))
    header=("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+EXPORT+")\nimport "+PROVIDER+"(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)\n").encode()
    source=header+derived+b"".join(helpers)
    assert len(functions(source))==7
    assert b"x86." not in source and b"effects(privilege" not in source
    abi=dict(
        schema="heptakernel.disk-init-exec-old-mm-retire-plan.v1",status="SOURCE_ONLY",
        export=EXPORT,profile="hepta.hia.program.disjoint.v1",
        roots=[dict(name="owners",bytes=INPUT_BYTES,access="read"),dict(name="plan",bytes=OUTPUT_BYTES,access="write")],
        provider=dict(name=PROVIDER,source="src/disk_init_current_mm_ownership_v1.hepta",sha256=OWNER_SHA,actual_calls=1,parameters=["readbuf","readbuf","readbuf"],register_words=6,phase=1),
        source_sha256=sha(source),source_bytes=len(source),functions=7,
        statuses={"0":"A complete private retirement plan is ready.","-22":"Root extent or provider schema failure.","-5":"Ownership or independent arena inconsistency.","-16":"Owner state is not pending bootstrap.","other":"Complete nonzero provider result forwarded unchanged."},
        shape_failure="No payload read or write. Valid-size rejection clears the complete output.",
        plan=dict(magic="HKXRT001",version=1,bytes=OUTPUT_BYTES,header=[0,256],records=[256,2496],capacity=70,stride=32,
                  fields=["kind","original_slot","physical_address","arena_index"],kinds={"1":"Original six-frame bootstrap claim","2":"Nonzero original anonymous-book entry"},
                  order="All six bootstrap frames, then nonzero anonymous slots in original slot order.",
                  pool_snapshot=[4096,16384],claim_snapshot=[16384,28672],state_snapshot=[28672,36864],
                  magic_written_last=True,unused_bytes_zero=True),
        header_fields={str(k):v for k,v in [(0,"magic"),(8,"version"),(16,"plan_bytes"),(24,"record_stride"),(32,"capacity"),(40,"retire_count"),(48,"anonymous_count"),(56,"preserved_current_frames"),(64,"old_generation"),(72,"proposed_generation"),(80,"pending_phase"),(88,"pool_snapshot_offset"),(96,"claim_snapshot_offset"),(104,"state_snapshot_offset"),(112,"records_offset"),(120,"owners_bytes"),(128,"pmm_used_bytes"),(136,"current_user_pd"),(144,"current_user_pt"),(160,"pml4"),(168,"pdpt"),(176,"kernel_pd")]},
        retained_helpers=inverses,authored_ssa_exact_inverses=ssa_inverses,
        authority="A plan is data, not an allocation lease, ownership transfer, revocation or permission to free.",
        invariants=["Complete original pending owner provider executes once over the same disjoint read loans.",
                    "Provider result is used directly and all loans end before emission.",
                    "The eight prospective frames are excluded by the provider's exact pending ownership invariant.",
                    "Original fixed boot paging pages are not PMM allocations and never enter this list.",
                    "Pool, boot-claim and current-state snapshots equal all complete provider inputs.",
                    "Only the output root is written; no PMM operation or hardware instruction occurs."],
        holds=["Only first-exec pending-bootstrap phase one is supported; committed and repeated-exec pending modes are refused.",
               "A terminal must retain exclusive authority, bind the complete snapshots, publish the new mapping and retire all old translations before any listed frame is released.",
               "No current-MM publication, hardware alias/TLB qualification, physical free, native subject or guest execution is established.",
               "Original sources, compiler allowlists, runtime defaults and qualification pins are unchanged."])
    return source,abi


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    raw,abi=compose()
    encoded=(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()
    if args.check:
        assert SOURCE.read_bytes()==raw and ABI.read_bytes()==encoded
    else:
        SOURCE.write_bytes(raw); ABI.write_bytes(encoded)
    print(json.dumps(dict(status="SOURCE_AUTHORED",source_bytes=len(raw),source_sha256=sha(raw),functions=7,exact_helper_inverses=3,provider_sha256=OWNER_SHA),sort_keys=True))


if __name__=="__main__":
    main()

