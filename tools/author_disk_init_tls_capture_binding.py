#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the data gate for an image-bound single-task SYSCALL TLS binding.

Standalone success validates bytes. Protected origin requires the separate
whole-image proof of the readonly config page and exact witness capture sites.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_tls_frame as frame
import author_disk_init_tls_owner as owner
SOURCE=ROOT/"src/disk_init_tls_capture_binding.hepta"
ABI=ROOT/"compatibility/disk-init-tls-capture-binding-abi.json"
EXPORT="native_disk_init_tls_capture_binding"
MAGIC=int.from_bytes(b"TLSCAP01","little")
CONFIG,WITNESS,BINDING=112,288,64
MASK,LIMIT=(1<<64)-1,frame.LIMIT
sha=lambda raw:hashlib.sha256(raw).hexdigest()


class Text(frame.Text):
    def read(self,root,at):
        return self.call("u64","cb_read",root,self.c(at,"usize") if isinstance(at,int) else at)
    def write(self,root,at,value):
        return self.call("u32","cb_write",root,self.c(at,"usize") if isinstance(at,int) else at,value)


def config_check(t):
    t.fn("cb_config_valid","config:readbuf",result="bool")
    checks=[t.eq(t.read("config",0),MAGIC),t.eq(t.read("config",8),1),
            t.eq(t.read("config",32),0)]
    for at in (16,24,40):
        checks.append(t.op("bool","compare.gt",t.read("config",at),t.c(0)))
    for at,align in ((48,4096),(56,16),(64,16),(72,16)):
        value=t.read("config",at)
        checks.extend((t.op("bool","compare.ge",value,t.c(0x100000)),
                       t.op("bool","compare.lt",value,t.c(0x200000)),
                       t.eq(t.op("u64","bit.and",value,t.c(align-1)),0)))
    size=t.op("u64","int.sub.wrap",t.read("config",72),t.read("config",64))
    checks.append(t.eq(size,262144))
    for at,value in ((80,0x40000000),(88,0x40001000),(96,0x40002000),(104,0x40003000)):
        checks.append(t.eq(t.read("config",at),value))
    t.ret(t.all(*checks));t.line("end")


def witness_check(t):
    t.fn("cb_witness_valid","config:readbuf,witness:readbuf",result="bool")
    checks=[t.eq(t.read("witness",0),1),t.eq(t.read("witness",88),0),
            t.eq(t.read("witness",120),0),
            t.same(t.read("config",48),t.read("witness",8)),
            t.same(t.read("config",56),t.read("witness",16))]
    for at,debt in ((56,160),(64,224)):
        expected=t.op("u64","int.sub.wrap",t.read("config",72),t.c(debt))
        checks.append(t.same(t.read("witness",at),expected))
    flags=t.read("witness",72)
    checks.extend((t.eq(t.op("u64","bit.and",flags,t.c(2)),2),
                   t.eq(t.op("u64","bit.and",flags,t.c(1536)),0)))
    for at in (40,48):
        checks.append(t.op("bool","compare.le",t.read("witness",at),t.c(65535)))
    for at in (24,32):
        checks.append(t.op("bool","compare.lt",t.read("witness",at),t.c(LIMIT)))
    cr0,cr4,efer=(t.read("witness",at) for at in (96,104,112))
    checks.extend((t.eq(t.op("u64","bit.and",cr0,t.c(0x80010001)),0x80010001),
                   t.eq(t.op("u64","bit.and",cr4,t.c(0x20)),0x20),
                   t.eq(t.op("u64","bit.and",cr4,t.c(0x31000)),0),
                   t.eq(t.op("u64","bit.and",efer,t.c(0xd01)),0xd01)))
    captured=t.slice("witness",128,160)
    checks.append(t.call("bool","cb_frame_valid",captured))
    rip,rsp=t.read(captured,120),t.read(captured,144)
    checks.extend((t.op("bool","compare.ge",rip,t.read("config",80)),
                   t.op("bool","compare.lt",rip,t.read("config",88)),
                   t.op("bool","compare.ge",rsp,t.read("config",96)),
                   t.op("bool","compare.le",rsp,t.read("config",104))))
    result=t.all(*checks);t.end(captured);t.ret(result);t.line("end")


def entry(t):
    t.fn(EXPORT,"config:readbuf,witness:readbuf,binding:mutbuf",effects="read,write,trap")
    t.shape((("config",CONFIG),("witness",WITNESS),("binding",BINDING)),"config(config,witness,binding)")
    t.line("block config(cc:readbuf,cw:readbuf,cb:mutbuf)")
    valid=t.call("bool","cb_config_valid","cc")
    t.line("  branch "+valid+" witness(cc,cw,cb) invalid()")
    t.line("block witness(wc:readbuf,ww:readbuf,wb:mutbuf)")
    valid=t.call("bool","cb_witness_valid","wc","ww")
    t.line("  branch "+valid+" generation(wc,ww,wb) stale()")
    t.line("block generation(gc:readbuf,gw:readbuf,gb:mutbuf)")
    generation=t.read("gw",80)
    room=t.op("bool","compare.lt",generation,t.c(MASK))
    t.line("  branch "+room+" publish(gc,gw,gb,"+generation+") exhausted()")
    t.line("block publish(pc:readbuf,pw:readbuf,pb:mutbuf,pg:u64)")
    values=[t.c(1),t.read("pc",16),t.read("pc",24),t.read("pc",32),
            t.read("pc",40),"pg",t.read("pc",56),t.c(0)]
    for index,value in enumerate(values):t.write("pb",index*8,value)
    t.ret(t.c(0))
    t.result("invalid",-22);t.result("stale",-116);t.result("exhausted",-75);t.line("end")


def compose():
    old_admit,_,_=frame.compose()
    old_owner,_=owner.compose()
    assert frame.ADMIT.read_bytes()==old_admit and owner.SOURCE.read_bytes()==old_owner
    t=Text()
    t.line("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf")
    t.line("exports("+EXPORT+")")
    entry(t);config_check(t);witness_check(t)
    raw=t.bytes()
    inputs={**frame.functions(old_admit),**frame.functions(old_owner)}
    selected={"tf_frame_valid":"cb_frame_valid","tf_read":"cb_read","tls_read":"cb_read",
              "tls_write":"cb_write"}
    derivations={}
    for old,new in (("tf_frame_valid","cb_frame_valid"),("tls_read","cb_read"),("tls_write","cb_write")):
        before=inputs[old];after=before
        for key,value in selected.items():after=re.sub(rb"\b"+key.encode()+rb"\b",value.encode(),after)
        raw+=after
        derivations[new]=dict(original_function=old,original_sha256=sha(before),
                             derived_sha256=sha(after),function_names_only=True)
    assert not any(token in raw for token in (b"x86.",b"buffer.address",b"borrow.address",b"mmio.",b"import "))
    spec=dict(schema="heptakernel.disk-init-tls-capture-binding-abi.v1",
        source=dict(path=str(SOURCE.relative_to(ROOT)),sha256=sha(raw)),
        export=dict(name=EXPORT,parameters=[6,6,7],result=1,effects=14,register_words=6,
                    root_bytes=[CONFIG,WITNESS,BINDING]),
        config=dict(bytes=CONFIG,magic=MAGIC,version=1,
            words=["magic","version","task_id","incarnation","cpu_zero","ownership_epoch",
                   "expected_cr3","expected_active_kernel_gs","syscall_stack_low","syscall_stack_top",
                   "user_text_low","user_text_high","user_stack_low","user_stack_top"],
            syscall_stack_bytes=262144,protected_config_origin_proved_by_function=False,
            required_image_origin="Exact loader-bound 4KiB readonly/NX supervisor page; no writable or user alias; CR0.WP"),
        witness=dict(bytes=WITNESS,header_bytes=128,frame_offset=128,frame_bytes=160,
            words=["version","actual_cr3","active_kernel_gs","inactive_user_gs","fs_base",
                   "fs_selector","gs_selector","raw_frame_address","callback_rsp","kernel_rflags",
                   "owned_tls_generation","reserved_zero","actual_cr0","actual_cr4","actual_efer","reserved_zero"],
            required_origin="Exact privileged reads and complete original raw-frame copy in protected IF0 callback",
            task_generation_origin="Exact load from the same protected TLS work root +40; existing owner rechecks it",
            frame_debt=160,callback_debt=224),
        binding=dict(bytes=64,original_owner_abi_unchanged=True,source="readonly config + protected current generation",
                     independent_owner_identity_check_remains_mandatory=True),
        retained_helpers=derivations,
        graph=dict(objects=7,abi_records=24,external_calls=10,original_native_gate_capacity=24),
        scope=dict(standalone_success_authenticates_origin=False,caller_mutable_config_is_authority=False,
            whole_image_proof_required=True,single_retained_task=True,single_cpu=True,
            interrupt_or_nmi_exclusion_proved=False,migration_supported=False,
            default_two_task_authority_modified=False,default_runtime_connected=False,
            current_six_object_frame_graph_unchanged=True,runtime_qualified=False,full_linux_acceptance="HOLD"))
    return raw,spec


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--check",action="store_true")
    args=parser.parse_args();raw,spec=compose()
    outputs={SOURCE:raw,ABI:(json.dumps(spec,sort_keys=True,indent=2)+"\n").encode()}
    for p,data in outputs.items():
        if args.check:assert p.read_bytes()==data,p
        else:
            assert not p.exists(),p;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    print(json.dumps(dict(status="CHECKED" if args.check else "AUTHORED",
        sources={str(p.relative_to(ROOT)):dict(bytes=len(data),sha256=sha(data)) for p,data in outputs.items()},
        native_calls=0,guest_executions=0),sort_keys=True))


if __name__=="__main__":main()
