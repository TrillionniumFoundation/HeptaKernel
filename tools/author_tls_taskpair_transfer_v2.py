#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a versioned retained-pair TLS restore transaction, not task origin."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_tls_frame as frame
import author_disk_init_tls_owner as owner
SOURCE=ROOT/"src/tls_taskpair_transfer_v2.hepta"
WRAPPER=ROOT/"src/tls_taskpair_restore_v2.hepta"
ABI=ROOT/"compatibility/tls-taskpair-transfer-v2-abi.json"
MASK,LIMIT=(1<<64)-1,frame.LIMIT
CONFIG,WITNESS,OWNER,STATE=128,128,1280,3584
CMAGIC=int.from_bytes(b"TLSXCFG2","little")
MAGIC=int.from_bytes(b"TLSXFR02","little")
EXPORTS=tuple("native_tls_taskpair_"+name+"_v2" for name in
 ("initialize","observe","prepare","snapshot_ready","fs_finish","gs_finish","activate"))
PHASES=dict(UNINITIALIZED=0,ACTIVE=1,CAPTURED=2,PREPARED=3,SNAPSHOT_READY=4,
 FS_APPLIED=5,TLS_READY_AWAITING_CR3=6,FAILED=9)
sha=lambda data:hashlib.sha256(data).hexdigest()
class Text(frame.Text):
 def read(self,root,at):return self.call("u64","tp_read",root,self.c(at,"usize") if isinstance(at,int) else at)
 def write(self,root,at,value):return self.call("u32","tp_write",root,self.c(at,"usize") if isinstance(at,int) else at,value)
 def whole(self,root):return self.op("readbuf","borrow.read",root)
 def cp(self,source,target,at):return self.call("u32","tp_copy_into",source,target,self.c(at,"usize"))
 def cfg(self,state,at):return self.read(state,128+at)
 def cmp(self,op,value,number):return self.op("bool","compare."+op,value,self.c(number))
 def bytes(self):
  # The frozen compiler requires function-wide SSA names and reachable blocks.
  # Normalize newly authored block parameters only; retained helper bodies bypass this.
  raw=super().bytes().decode();chunks=re.split(r"(?=^fn )",raw,flags=re.M);result=[chunks[0]]
  for function in chunks[1:]:
   lines=function.splitlines(keepends=True);header=lines[0];assert lines[-1]=="end\n"
   blocks={};current=None
   for line in lines[1:-1]:
    if line.startswith("block "):
     name=re.fullmatch(r"block ([A-Za-z0-9_]+)\(([^)]*)\)\n",line).group(1)
     assert name not in blocks;current=name;blocks[name]=[]
    assert current is not None;blocks[current].append(line)
   reachable={"start"};before=None
   while reachable!=before:
    before=set(reachable)
    for name in before:
     last=blocks[name][-1].strip()
     assert last.startswith(("branch ","jump ","ret(")),last
     if not last.startswith("ret("):
      reachable.update(re.findall(r"\b([A-Za-z0-9_]+)\(",last))
   assert reachable<=set(blocks)
   result.append(header)
   for name,body in blocks.items():
    if name not in reachable:continue
    if name=="start":result.extend(body);continue
    params=re.fullmatch(r"block [A-Za-z0-9_]+\(([^)]*)\)\n",body[0]).group(1)
    mapping={item.split(":")[0]:"b_"+name+"_"+item.split(":")[0] for item in params.split(",") if item}
    assert name not in mapping
    text="".join(body)
    if mapping:text=re.sub(r"\b(?:"+"|".join(map(re.escape,mapping))+r")\b",lambda match:mapping[match.group()],text)
    result.append(text)
   result.append("end\n")
  return "".join(result).encode()

 def plus(self,a,b,kind="u64"):return self.op(kind,"int.add.wrap",a,self.c(b,kind))
def bad_labels(t):
 for label,value in (("invalid",-22),("busy",-16),("stale",-116),("failed",-5),("overflow",-75)):
  t.result(label,value)
def guard(t,state,phase):
 view=t.whole(state);status=t.call("u64","tp_phase",view,t.c(phase));t.end(view);return status
def refuse_return(t):
 t.line("block refused(status:u64)");t.ret("status")
def fail_call(t,state,status,partial):
 t.ret(t.call("u64","tp_fail",state,status,t.c(partial)))
def memory_helpers():
 old=frame.ADMIT.read_bytes();owned=owner.SOURCE.read_bytes()
 def funcs(raw):return {m.group(1).decode():m.group(0) for m in re.finditer(rb"(?ms)^fn ([A-Za-z0-9_]+)\(.*?^end\n",raw)}
 f,o=funcs(old),funcs(owned)
 mapping={"tf_read":"tp_read","tf_write":"tp_write","tf_zero":"tp_zero","tf_equal":"tp_equal","tf_copy_into":"tp_copy_into","tf_tail_check":"tp_tail_check",
          "tls_binding_valid":"tp_binding_valid","tls_identity":"tp_identity","tls_read":"tp_read"}
 result=b"";rows=[]
 for name in ("tf_read","tf_write","tf_zero","tf_equal","tf_copy_into","tf_tail_check","tls_binding_valid","tls_identity"):
  before=(o if name.startswith("tls_") else f)[name];after=before
  for source,target in sorted(mapping.items(),key=lambda kv:-len(kv[0])):
   after=re.sub(rb"\b"+source.encode()+rb"\b",target.encode(),after)
  result+=after;rows.append(dict(original=name,renamed=mapping[name],source_sha256=sha(before),renamed_sha256=sha(after)))
 return result,rows

def config_and_phase(t):
 t.fn("tp_config_valid","config:readbuf",result="bool")
 checks=[t.eq(t.read("config",0),CMAGIC),t.eq(t.read("config",8),2),
         t.eq(t.read("config",112),32),t.eq(t.read("config",120),0)]
 for at in (16,40):
  v=t.read("config",at);checks.extend((t.cmp("gt",v,0),t.cmp("le",v,0x7fffffff)))
 checks.append(t.op("bool","compare.ne",t.read("config",16),t.read("config",40)))
 for at in (24,32,48,56):checks.append(t.cmp("gt",t.read("config",at),0))
 for at in (64,72):
  v=t.read("config",at);checks.extend((t.cmp("ge",v,4096),t.cmp("lt",v,64*1024*1024),
   t.eq(t.op("u64","bit.and",v,t.c(4095)),0)))
 checks.append(t.op("bool","compare.ne",t.read("config",64),t.read("config",72)))
 for at,minimum in ((80,1048576),(88,1048576+262144),(96,1048576+262144),(104,1048576+16384)):
  v=t.read("config",at);checks.extend((t.cmp("ge",v,minimum),t.cmp("le",v,64*1024*1024),
   t.eq(t.op("u64","bit.and",v,t.c(15)),0)))
 t.ret(t.all(*checks));t.line("end")
 t.fn("tp_phase","state:readbuf,wanted:u64")
 cfg=t.slice("state",128,128);config=t.call("bool","tp_config_valid",cfg);t.end(cfg)
 cur,target,phase=t.read("state",32),t.read("state",40),t.read("state",16)
 flags=[t.eq(t.read("state",0),MAGIC),t.eq(t.read("state",8),2),config,
        t.cmp("gt",t.read("state",24),0),t.cmp("lt",cur,2),t.cmp("lt",target,2)]
 t.line("  branch "+t.all(*flags)+" phase(state,wanted,"+phase+") stale()")
 t.line("block phase(ps:readbuf,pw:u64,pp:u64)")
 t.line("  branch "+t.eq("pp",9)+" failed() selected(ps,pw,pp)")
 t.line("block selected(ss:readbuf,sw:u64,sp:u64)")
 current,target=t.read("ss",32),t.read("ss",40)
 expected=t.op("u64","select",t.eq("sp",1),current,t.op("u64","int.sub.wrap",t.c(1),current))
 okay=t.all(t.same(target,expected),t.same("sp","sw"))
 t.line("  branch "+okay+" okay() busy()")
 t.result("okay",0);bad_labels(t);t.line("end")
 t.fn("tp_fail","state:mutbuf,status:u64,partial:u64",effects="read,write,trap")
 t.write("state",48,"status");t.write("state",56,"partial");t.write("state",16,t.c(9));t.ret("status");t.line("end")

def selected_config(t,state,slot,field):
 p=t.cfg(state,field);c=t.cfg(state,field+24)
 return t.op("u64","select",t.eq(slot,0),p,c)
def hardware_valid(t):
 t.fn("tp_hardware_valid","witness:readbuf,state:readbuf,slot:u64,activating:u64",result="bool")
 iszero=t.eq("slot",0);cr3=t.op("u64","select",iszero,t.cfg("state",64),t.cfg("state",72))
 checks=[t.eq(t.read("witness",0),1),t.eq(t.read("witness",8),0),
  t.same(t.read("witness",16),cr3),t.same(t.read("witness",24),t.cfg("state",80)),
  t.eq(t.read("witness",48),0),t.eq(t.read("witness",56),0),
  t.same(t.read("witness",72),t.cfg("state",96)),t.same(t.read("witness",80),t.cfg("state",104)),
  t.eq(t.read("witness",88),32),t.same(t.read("witness",120),"slot")]
 for at in (32,40):checks.append(t.cmp("lt",t.read("witness",at),LIMIT))
 for at,debt in ((96,160),(104,224)):
  want=t.op("u64","int.sub.wrap",t.cfg("state",88),t.c(debt))
  checks.append(t.same(t.read("witness",at),want))
 flags=t.read("witness",64)
 checks.extend((t.eq(t.op("u64","bit.and",flags,t.c(2)),2),t.eq(t.op("u64","bit.and",flags,t.c(1536)),0)))
 serial=t.read("witness",112);old=t.read("state",64)
 next_serial=t.op("bool","compare.gt",serial,old);same_serial=t.same(serial,old)
 checks.append(t.either(t.all(t.eq("activating",0),next_serial),t.all(t.eq("activating",1),same_serial)))
 t.ret(t.all(*checks));t.line("end")

def owner_valid(t):
 t.fn("tp_owner_valid","work:readbuf,state:readbuf,slot:u64",result="bool")
 binding=t.slice("work",0,64);owned=t.slice("work",272,320)
 status=t.call("u64","tp_identity",binding,owned);t.end(owned,binding)
 checks=[t.eq(status,0),t.eq(t.call("u64","tp_tail_check","work"),0),t.eq(t.read("work",24),0),t.same(t.read("work",48),t.cfg("state",80))]
 for at,field in ((8,16),(16,24),(32,32)):
  checks.append(t.same(t.read("work",at),selected_config(t,"state","slot",field)))
 phase,gen=t.read("work",280),t.read("work",320)
 idle=t.all(t.eq(phase,0),t.eq(gen,0));complete=t.all(t.eq(phase,2),t.cmp("gt",gen,0))
 checks.extend((t.either(idle,complete),t.eq(t.read("work",576),0)))
 for at in (336,344):checks.append(t.cmp("lt",t.read("work",at),LIMIT))
 for at in (352,360):checks.append(t.eq(t.read("work",at),0))
 t.ret(t.all(*checks));t.line("end")
 t.fn("tp_frozen_equal","outgoing:readbuf,incoming:readbuf,state:readbuf",result="bool")
 before=t.slice("state",1024,1280);after=t.slice("state",2304,1280)
 a=t.call("bool","tp_equal","outgoing",before);b=t.call("bool","tp_equal","incoming",after)
 t.end(after,before);t.ret(t.all(a,b));t.line("end")

def initialize(t):
 t.fn(EXPORTS[0],"config:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("config",CONFIG),("state",STATE)),"check(config,state)")
 t.line("block check(c:readbuf,s:mutbuf)")
 good=t.call("bool","tp_config_valid","c")
 t.line("  branch "+good+" empty(c,s) invalid()")
 t.line("block empty(c:readbuf,s:mutbuf)")
 view=t.whole("s");empty=t.call("bool","tp_zero",view);t.end(view)
 t.line("  branch "+empty+" publish(c,s) busy()")
 t.line("block publish(c:readbuf,s:mutbuf)")
 t.cp("c","s",128);t.write("s",8,t.c(2));t.write("s",24,t.c(1));t.write("s",16,t.c(1));t.write("s",0,t.c(MAGIC))
 t.ret(t.c(0));bad_labels(t);t.line("end")

def observe(t):
 t.fn(EXPORTS[1],"witness:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("witness",WITNESS),("state",STATE)),"check(witness,state)")
 t.line("block check(w:readbuf,s:mutbuf)")
 status=guard(t,"s",1);t.line("  branch "+t.eq(status,0)+" capacity(w,s) refused("+status+")")
 t.line("block capacity(w:readbuf,s:mutbuf)")
 view=t.whole("s");serial=t.read(view,24);t.end(view)
 t.line("  branch "+t.cmp("lt",serial,MASK)+" hardware(w,s) overflow()")
 t.line("block hardware(w:readbuf,s:mutbuf)")
 view=t.whole("s");cur=t.read(view,32);good=t.call("bool","tp_hardware_valid","w",view,cur,t.c(0));t.end(view)
 t.line("  branch "+good+" publish(w,s,"+cur+") stale()")
 t.line("block publish(w:readbuf,s:mutbuf,cur:u64)")
 t.cp("w","s",256);t.write("s",64,t.read("w",112));t.write("s",40,t.op("u64","int.sub.wrap",t.c(1),"cur"))
 t.write("s",48,t.c((-115)&MASK));t.write("s",56,t.c(0));t.write("s",16,t.c(2));t.ret(t.c(0))
 bad_labels(t);refuse_return(t);t.line("end")

def prepare(t):
 t.fn(EXPORTS[2],"outgoing:readbuf,incoming:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("outgoing",OWNER),("incoming",OWNER),("state",STATE)),"check(outgoing,incoming,state)")
 t.line("block check(o:readbuf,i:readbuf,s:mutbuf)")
 status=guard(t,"s",2);t.line("  branch "+t.eq(status,0)+" owners(o,i,s) refused("+status+")")
 t.line("block owners(o:readbuf,i:readbuf,s:mutbuf)")
 view=t.whole("s");cur,target=t.read(view,32),t.read(view,40)
 good=t.call("bool","tp_owner_valid","o",view,cur);other=t.call("bool","tp_owner_valid","i",view,target)
 checks=[good,other]
 for src,dst in ((336,288),(344,296),(352,304),(360,312)):
  checks.append(t.same(t.read("o",src),t.read(view,dst)))
 t.end(view)
 t.line("  branch "+t.all(*checks)+" publish(o,i,s) stale()")
 t.line("block publish(o:readbuf,i:readbuf,s:mutbuf)")
 t.cp("o","s",1024);t.cp("i","s",2304)
 for k in range(4):t.write("s",384+8*k,t.read("o",336+8*k))
 for at in range(416,832,8):t.write("s",at,t.c(0))
 for at in (80,88,96):t.write("s",at,t.c((-115)&MASK))
 t.write("s",48,t.c((-115)&MASK));t.write("s",56,t.c(0));t.write("s",16,t.c(3));t.ret(t.c(0))
 bad_labels(t);refuse_return(t);t.line("end")

def frozen_guard(t,phase):
 status=guard(t,"s",phase)
 t.line("  branch "+t.eq(status,0)+" frozen(o,i,s) refused("+status+")")
 t.line("block frozen(o:readbuf,i:readbuf,s:mutbuf)")
 view=t.whole("s");same=t.call("bool","tp_frozen_equal","o","i",view);t.end(view)
 t.line("  branch "+same+" result(o,i,s) changed(s)")
def snapshot_ready(t):
 t.fn(EXPORTS[3],"outgoing:readbuf,incoming:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("outgoing",OWNER),("incoming",OWNER),("state",STATE)),"check(outgoing,incoming,state)")
 t.line("block check(o:readbuf,i:readbuf,s:mutbuf)")
 frozen_guard(t,3)
 t.line("block result(o:readbuf,i:readbuf,s:mutbuf)")
 view=t.whole("s");result=t.read(view,96);t.end(view)
 t.line("  branch "+t.eq(result,0)+" snapshot(s) failed_result(s,"+result+")")
 t.line("block snapshot(s:mutbuf)")
 view=t.whole("s");seen=t.slice(view,672,32);expected=t.slice(view,384,32)
 same=t.call("bool","tp_equal",seen,expected);t.end(expected,seen,view)
 t.line("  branch "+same+" publish(s) changed(s)")
 t.line("block publish(s:mutbuf)")
 t.write("s",16,t.c(4));t.ret(t.c(0))
 t.line("block changed(s:mutbuf)");fail_call(t,"s",t.c((-116)&MASK),0)
 t.line("block failed_result(s:mutbuf,r:u64)");fail_call(t,"s","r",0)
 bad_labels(t);refuse_return(t);t.line("end")

def receipt_valid(t):
 t.fn("tp_receipt_valid","state:readbuf,gs:u64",result="bool")
 isgs=t.eq("gs",1)
 address=t.op("usize","select",isgs,t.c(544,"usize"),t.c(416,"usize"))
 desired=t.op("u64","select",isgs,t.read("state",2304+344),t.read("state",2304+336))
 before=[t.read("state",384+8*k) for k in range(4)]
 after=[t.op("u64","select",isgs,before[0],desired),
        t.op("u64","select",isgs,desired,before[1]),t.c(0),t.c(0)]
 expected=[t.c(1),t.c(2),t.op("u64","select",isgs,t.c(4097),t.c(4098)),
    t.op("u64","select",isgs,t.c(0xc0000102),t.c(0xc0000100)),desired,
    *before,t.cfg("state",80),*after,t.cfg("state",80),t.c(0)]
 view=t.op("readbuf","borrow.read_range","state",address,t.c(128,"usize"))
 checks=[t.same(t.read(view,k*8),value) for k,value in enumerate(expected)]
 t.end(view);t.ret(t.all(*checks));t.line("end")

def finish_stage(t,gs):
 export=EXPORTS[5 if gs else 4];phase=5 if gs else 4
 t.fn(export,"outgoing:readbuf,incoming:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("outgoing",OWNER),("incoming",OWNER),("state",STATE)),"check(outgoing,incoming,state)")
 t.line("block check(o:readbuf,i:readbuf,s:mutbuf)")
 frozen_guard(t,phase)
 t.line("block result(o:readbuf,i:readbuf,s:mutbuf)")
 view=t.whole("s");result=t.read(view,88 if gs else 80);t.end(view)
 t.line("  branch "+t.eq(result,0)+" receipt(s) failed_result(s,"+result+")")
 t.line("block receipt(s:mutbuf)")
 view=t.whole("s");good=t.call("bool","tp_receipt_valid",view,t.c(int(gs)));t.end(view)
 t.line("  branch "+good+" publish(s) changed(s)")
 t.line("block publish(s:mutbuf)")
 if not gs:
  view=t.whole("s");target=t.read(view,2304+336);t.end(view)
  t.write("s",384,target)
 t.write("s",56,t.c(1));t.write("s",16,t.c(6 if gs else 5));t.ret(t.c(0))
 t.line("block changed(s:mutbuf)");fail_call(t,"s",t.c((-116)&MASK),1)
 t.line("block failed_result(s:mutbuf,r:u64)");fail_call(t,"s","r",1)
 bad_labels(t);refuse_return(t);t.line("end")

def activate(t):
 t.fn(EXPORTS[6],"incoming:readbuf,witness:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("incoming",OWNER),("witness",WITNESS),("state",STATE)),"check(incoming,witness,state)")
 t.line("block check(i:readbuf,w:readbuf,s:mutbuf)")
 status=guard(t,"s",6);t.line("  branch "+t.eq(status,0)+" match(i,w,s) refused("+status+")")
 t.line("block match(i:readbuf,w:readbuf,s:mutbuf)")
 view=t.whole("s");stored=t.slice(view,2304,1280);same=t.call("bool","tp_equal","i",stored);t.end(stored)
 target=t.read(view,40);good=t.call("bool","tp_hardware_valid","w",view,target,t.c(1))
 checks=[same,good]
 for src,dst in ((336,32),(344,40),(352,48),(360,56)):checks.append(t.same(t.read("i",src),t.read("w",dst)))
 serial=t.read(view,24);checks.append(t.cmp("lt",serial,MASK))
 t.end(view)
 t.line("  branch "+t.all(*checks)+" publish(w,s,"+target+","+serial+") changed(s)")
 t.line("block publish(w:readbuf,s:mutbuf,target:u64,serial:u64)")
 t.cp("w","s",704);t.write("s",24,t.plus("serial",1));t.write("s",32,"target")
 t.write("s",48,t.c(0));t.write("s",56,t.c(0));t.write("s",16,t.c(1));t.ret(t.c(0))
 t.line("block changed(s:mutbuf)");fail_call(t,"s",t.c((-116)&MASK),1)
 bad_labels(t);refuse_return(t);t.line("end")

def compose():
 old_admit,old_caller,_=frame.compose()
 old_owner,_=owner.compose()
 assert frame.ADMIT.read_bytes()==old_admit and frame.SOURCE.read_bytes()==old_caller and owner.SOURCE.read_bytes()==old_owner
 helpers,derivations=memory_helpers()
 t=Text();t.line("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf")
 t.line("exports("+",".join(EXPORTS)+")")
 config_and_phase(t);hardware_valid(t);owner_valid(t);receipt_valid(t)
 initialize(t);observe(t);prepare(t);snapshot_ready(t);finish_stage(t,False);finish_stage(t,True);activate(t)
 source=t.bytes()+helpers
 assert not any(token in source for token in (b"x86.",b"buffer.address",b"borrow.address",b"mmio.",b"import "))
 spec=dict(schema="heptakernel.tls-taskpair-transfer-v2-abi.v1",version=2,
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),profile="hepta.hia.program.disjoint.v1",
  sizes=dict(config=CONFIG,witness=WITNESS,owner_work=OWNER,state=STATE),exports=list(EXPORTS),phases=PHASES,
  config_magic=CMAGIC,state_magic=MAGIC,retained_helpers=derivations,
  config_words=["magic","version2","task0_id","task0_incarnation","task0_ownership_epoch","task1_id","task1_incarnation","task1_ownership_epoch",
   "task0_cr3","task1_cr3","active_kernel_gs","syscall_stack_top","irq_stack_top","fault_stack_top","tr_selector32","reserved0"],
  witness_words=["version1","cpu0","actual_cr3","actual_active_kernel_gs","actual_fs","actual_inactive_user_gs","actual_fs_selector",
   "actual_gs_selector","kernel_rflags","actual_tss_rsp0","actual_tss_ist1","actual_tr","actual_raw_frame","actual_callback_rsp",
   "authority_capture_serial","logical_authority_selected_slot"],
  state=dict(magic=0,version=8,phase=16,transfer_serial=24,current_slot=32,target_slot=40,last_status=48,
   partial_write_possible=56,last_authority_serial=64,fs_result=80,gs_result=88,snapshot_result=96,
   config=[128,128],witness_before=[256,128],expected=[384,32],fs_receipt=[416,128],gs_receipt=[544,128],
   fresh_snapshot=[672,32],witness_after=[704,128],frozen_outgoing=[1024,1280],frozen_incoming=[2304,1280]),
  generation_rule="Per-task generation/incarnation/ownership epoch unchanged by restore and full-byte frozen; independent nonwrapping transfer serial advances only after both TLS receipts and actual destination-root witness.",
  receipt_rule="Full-u64 current return zero plus every one of 16 original receipt words; no surviving old APPLIED receipt authorizes nonzero return.",
  failure_rule="Any post-attempt uncertainty is FAILED and nonreturnable. No activation, cache rewrite, retry, rollback or recovery API.",
  scope=dict(ordinary_success_authenticates_origin=False,protected_image_origin_required=True,
   old_default_zero_tls_authority_changed=False,old_tls_owner_changed=False,selector_values=[0],
   cooperative_retained_pair=True,single_cpu=True,nmi_or_nested_exclusion_proved=False,
   scheduler_or_migration_qualified=False,hardware_restore_qualified=False,default_runtime_connected=False,
   runtime_qualified=False,full_linux_acceptance="HOLD"))
 return source,spec
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true")
 a=p.parse_args();source,spec=compose()
 outputs={SOURCE:source,ABI:(json.dumps(spec,indent=2,sort_keys=True)+"\n").encode()}
 for path,raw in outputs.items():
  if a.check:assert path.read_bytes()==raw,path
  else:
   assert not path.exists(),path;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
 print(json.dumps(dict(status="CHECKED" if a.check else "AUTHORED",
  files={str(p.relative_to(ROOT)):dict(bytes=len(raw),sha256=sha(raw)) for p,raw in outputs.items()},
  host_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
