#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author versioned TLS routing and return gates for the default callback.

The data gate does not establish pointer or protected-config provenance. Those
obligations belong to exact linked-image capture and page-permission proofs.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_tls_frame as frame
import author_disk_init_tls_set as owned
import author_disk_init_tls_owner as owner
import author_disk_init_tls_capture_binding as capture
import author_tls_taskpair_transfer_v2 as generation
ADMIT=ROOT/"src/disk_init_tls_callback_admit_v3.hepta"
SOURCE=ROOT/"src/disk_init_tls_callback_v3.hepta"
ABI=ROOT/"compatibility/disk-init-tls-callback-v3-abi.json"
CONFIG,STATE,FRAME,RUNTIME=112,4096,160,512
CFG,BIND,WIT,WORK,FROZEN,POST,RUN_BEFORE=128,256,320,640,1920,3200,3488
MAGIC=int.from_bytes(b"TLSCBD03","little")
CONFIG_MAGIC=int.from_bytes(b"TLSCFG03","little")
MASK,LIMIT=(1<<64)-1,frame.LIMIT
PHASES=dict(READY=1,ROUTING=2,RETURN_PENDING=3,FINISH_PENDING=4,TERMINAL=5,INITIALIZING=6,FAILED=9)
ADMIT_EXPORTS=tuple("native_tls_callback_"+name+"_v3" for name in
 ("initialize_prepare","initialize_finish","enter","route_finish","return_prepare","return_finish"))
EXPORTS=tuple("native_disk_init_tls_callback_"+name+"_v3" for name in ("initialize","route","finish"))
sha=lambda raw:hashlib.sha256(raw).hexdigest()

class Text(generation.Text):
 def read(self,root,at):return self.call("u64","dc_read",root,self.c(at,"usize") if isinstance(at,int) else at)
 def write(self,root,at,value):return self.call("u32","dc_write",root,self.c(at,"usize") if isinstance(at,int) else at,value)
 def fail(self,root,value):self.ret(self.call("u64","dc_fail",root,self.c(value&MASK) if isinstance(value,int) else value))
 def copy(self,source,target,offset):return self.call("u32","dc_copy_into",source,target,self.c(offset,"usize"))
 def readonly(self,root):return self.op("readbuf","borrow.read",root)
 def copy_region(self,root,source,target,size):
  src=self.slice(root,source,size);dst=self.slice(root,target,size,True)
  self.copy(src,dst,0);self.end(dst,src)

def errors(t):
 for name,value in (("invalid",-22),("stale",-116),("busy",-16),("failed",-5),("terminal",-108),("exhausted",-75)):t.result(name,value)

def config_check(t):
 t.fn("dc_config_valid","config:readbuf",result="bool")
 checks=[t.eq(t.read("config",0),CONFIG_MAGIC),t.eq(t.read("config",8),3),t.eq(t.read("config",32),0)]
 for at in (16,24,40):checks.append(t.op("bool","compare.gt",t.read("config",at),t.c(0)))
 for at,align in ((48,4096),(56,16),(64,16),(72,16)):
  value=t.read("config",at)
  checks.extend((t.op("bool","compare.ge",value,t.c(0x100000)),t.op("bool","compare.lt",value,t.c(0x5df000)),t.eq(t.op("u64","bit.and",value,t.c(align-1)),0)))
 checks.append(t.eq(t.op("u64","int.sub.wrap",t.read("config",72),t.read("config",64)),262144))
 for at,value in ((80,0x40000000),(88,0x40001000),(96,0x40002000),(104,0x40003000)):checks.append(t.eq(t.read("config",at),value))
 t.ret(t.all(*checks));t.line("end")

def state_check(t):
 t.fn("dc_state_valid","state:readbuf",result="bool")
 config=t.slice("state",CFG,CONFIG);okay=t.call("bool","dc_config_valid",config);t.end(config)
 checks=[okay,t.eq(t.read("state",0),MAGIC),t.eq(t.read("state",8),3)]
 for at,size in ((80,16),(104,24),(240,16),(608,32),(4000,96)):
  view=t.slice("state",at,size);checks.append(t.call("bool","dc_zero",view));t.end(view)
 t.ret(t.all(*checks));t.line("end")
 t.fn("dc_phase_status","state:readbuf,expected:u64")
 p=t.read("state",16);match=t.same(p,"expected")
 t.line("  branch "+match+" okay() other("+p+")")
 t.line("block other(op:u64)");t.line("  branch "+t.eq("op",9)+" failed() live(op)")
 t.line("block live(lp:u64)");t.line("  branch "+t.eq("lp",5)+" terminal() pending(lp)")
 t.line("block pending(pp:u64)")
 known=t.all(t.op("bool","compare.ge","pp",t.c(1)),t.op("bool","compare.le","pp",t.c(6)))
 t.line("  branch "+known+" busy() invalid()")
 t.result("okay",0);errors(t);t.line("end")
 t.fn("dc_fail","state:mutbuf,status:u64",effects="read,write,trap")
 t.write("state",32,"status");t.write("state",16,t.c(9));t.ret("status");t.line("end")

def owner_check(t):
 t.fn("dc_owner_status","state:readbuf")
 config,work=t.slice("state",CFG,CONFIG),t.slice("state",WORK,1280)
 binding,record=t.slice(work,0,64),t.slice(work,272,320)
 status=t.call("u64","dc_identity",binding,record)
 checks=[t.eq(status,0),t.eq(t.read(binding,24),0)]
 for source,target in ((16,8),(24,16),(32,24),(40,32),(56,48)):checks.append(t.same(t.read(config,source),t.read(binding,target)))
 phase,last=t.read(record,8),t.read(record,304)
 snapshots=[t.read(record,at) for at in (64,72,80,88)]
 t.end(record,binding)
 tail=t.call("u64","dc_tail_check",work)
 t.end(work,config)
 t.line("  branch "+t.all(*checks)+" phase("+phase+","+last+","+tail+","+",".join(snapshots)+") stale()")
 t.line("block phase(pp:u64,pl:u64,pt:u64,pf:u64,pg:u64,pfs:u64,pgs:u64)")
 t.line("  branch "+t.eq("pp",3)+" failed() pending(pp,pl,pt,pf,pg,pfs,pgs)")
 t.line("block pending(qp:u64,ql:u64,qt:u64,qf:u64,qg:u64,qfs:u64,qgs:u64)")
 t.line("  branch "+t.eq("qp",1)+" busy() settled(qp,ql,qt,qf,qg,qfs,qgs)")
 t.line("block settled(sp:u64,sl:u64,st:u64,sf:u64,sg:u64,sfs:u64,sgs:u64)")
 okay=t.all(t.either(t.eq("sp",0),t.eq("sp",2)),t.eq("sl",0),t.eq("st",0),
  t.op("bool","compare.lt","sf",t.c(LIMIT)),t.op("bool","compare.lt","sg",t.c(LIMIT)),
  t.op("bool","compare.le","sfs",t.c(65535)),t.op("bool","compare.le","sgs",t.c(65535)))
 t.line("  branch "+okay+" okay() invalid()")
 t.result("okay",0);errors(t);t.line("end")
 t.fn("dc_snapshot_matches","witness:readbuf,work:readbuf",result="bool")
 checks=[t.same(t.read("witness",a),t.read("work",b)) for a,b in ((32,336),(24,344),(40,352),(48,360),(80,40))]
 t.ret(t.all(*checks));t.line("end")
 t.fn("dc_frame_return_only","before:readbuf,after:readbuf",result="bool")
 checks=[t.same(t.read("before",at),t.read("after",at)) for at in range(0,160,8) if at!=112]
 t.ret(t.all(*checks));t.line("end")

def seed_binding(t,config,state,generation):
 values=[t.c(1),t.read(config,16),t.read(config,24),t.read(config,32),t.read(config,40),generation,t.read(config,56),t.c(0)]
 for i,value in enumerate(values):t.write(state,BIND+8*i,value)

def initialize_prepare(t):
 t.fn(ADMIT_EXPORTS[0],"config:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("config",CONFIG),("state",STATE)),"config(config,state)")
 t.line("block config(cc:readbuf,cs:mutbuf)")
 t.line("  branch "+t.call("bool","dc_config_valid","cc")+" empty(cc,cs) invalid()")
 t.line("block empty(ec:readbuf,es:mutbuf)")
 view=t.readonly("es");zero=t.call("bool","dc_zero",view);t.end(view)
 t.line("  branch "+zero+" publish(ec,es) busy()")
 t.line("block publish(pc:readbuf,ps:mutbuf)")
 t.copy("pc","ps",CFG);seed_binding(t,"pc","ps",t.c(0))
 t.copy_region("ps",BIND,WORK,64)
 t.write("ps",0,t.c(MAGIC));t.write("ps",8,t.c(3))
 for at in (32,40,48,72,96):t.write("ps",at,t.c((-115)&MASK))
 t.write("ps",16,t.c(6));t.ret(t.c(0));errors(t);t.line("end")

def initialize_finish(t):
 t.fn(ADMIT_EXPORTS[1],"config:readbuf,state:mutbuf,returned:u64",effects="read,write,trap")
 t.shape((("config",CONFIG),("state",STATE)),"check(config,state,returned)")
 t.line("block check(cc:readbuf,cs:mutbuf,cr:u64)")
 state=t.readonly("cs");valid=t.call("bool","dc_state_valid",state);phase=t.eq(t.read(state,16),6)
 saved=t.slice(state,CFG,CONFIG)
 okay=t.all(valid,t.call("bool","dc_equal","cc",saved),phase)
 t.end(saved,state);t.line("  branch "+okay+" result(cs,cr) stale()")
 t.line("block result(rs:mutbuf,rr:u64)")
 t.write("rs",96,"rr");t.line("  branch "+t.eq("rr",0)+" owner(rs) refused(rs,rr)")
 t.line("block owner(os:mutbuf)")
 view=t.readonly("os");status=t.call("u64","dc_owner_status",view)
 okay=t.all(t.eq(status,0),t.eq(t.read(view,WORK+40),0),t.eq(t.read(view,WORK+280),0),t.eq(t.read(view,WORK+920),0))
 t.end(view);t.line("  branch "+okay+" publish(os) protocol(os)")
 t.line("block publish(ps:mutbuf)");t.write("ps",32,t.c(0));t.write("ps",16,t.c(1));t.ret(t.c(0))
 t.line("block refused(fs:mutbuf,fr:u64)");t.fail("fs","fr")
 t.line("block protocol(ps:mutbuf)");t.fail("ps",-71)
 errors(t);t.line("end")

def enter(t):
 t.fn(ADMIT_EXPORTS[2],"frame:readbuf,config:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("frame",FRAME),("config",CONFIG),("state",STATE)),"state(frame,config,state)")
 t.line("block state(sf:readbuf,sc:readbuf,ss:mutbuf)")
 view=t.readonly("ss");valid=t.call("bool","dc_state_valid",view)
 phase=t.call("u64","dc_phase_status",view,t.c(1));saved=t.slice(view,CFG,CONFIG)
 equal=t.call("bool","dc_equal","sc",saved);t.end(saved,view)
 t.line("  branch "+t.all(valid,equal)+" phase(sf,sc,ss,"+phase+") invalid()")
 t.line("block phase(pf:readbuf,pc:readbuf,ps:mutbuf,pr:u64)")
 t.line("  branch "+t.eq("pr",0)+" ready(pf,pc,ps) refused(pr)")
 t.line("block ready(rf:readbuf,rc:readbuf,rs:mutbuf)")
 view=t.readonly("rs");ready=t.call("bool","dc_ready_fields",view);t.end(view)
 t.line("  branch "+ready+" witness(rf,rc,rs) invalid()")
 t.line("block witness(wf:readbuf,wc:readbuf,ws:mutbuf)")
 witness=t.slice("ws",WIT,288);witness_ok=t.call("bool","dc_witness_valid","wc",witness)
 captured=t.slice(witness,128,160)
 valid=t.all(witness_ok,t.call("bool","dc_equal","wf",captured));t.end(captured)
 work=t.slice("ws",WORK,1280);snapshot=t.call("bool","dc_snapshot_matches",witness,work)
 t.end(work,witness)
 t.line("  branch "+t.all(valid,snapshot)+" owner(wf,wc,ws) stale()")
 t.line("block owner(ofr:readbuf,oc:readbuf,os:mutbuf)")
 view=t.readonly("os");status=t.call("u64","dc_owner_status",view)
 serial,generation=t.read(view,24),t.read(view,WORK+40);t.end(view)
 t.line("  branch "+t.eq(status,0)+" room(ofr,oc,os,"+serial+","+generation+") refused("+status+")")
 t.line("block room(rf:readbuf,rc:readbuf,rs:mutbuf,ri:u64,rg:u64)")
 room=t.all(t.op("bool","compare.lt","ri",t.c(MASK)),t.op("bool","compare.lt","rg",t.c(MASK)))
 t.line("  branch "+room+" publish(rf,rc,rs,ri,rg) exhausted()")
 t.line("block publish(vf:readbuf,vc:readbuf,vs:mutbuf,vi:u64,vg:u64)")
 seed_binding(t,"vc","vs","vg");t.copy_region("vs",WORK,FROZEN,1280)
 view=t.readonly("vs");address=t.read(view,WIT+56);t.end(view)
 t.write("vs",24,t.op("u64","int.add.wrap","vi",t.c(1)))
 t.write("vs",56,address);t.write("vs",64,"vg")
 for at in (32,40,48,72):t.write("vs",at,t.c((-115)&MASK))
 t.write("vs",16,t.c(2));t.ret(t.c(0))
 t.line("block refused(rs:u64)");t.ret("rs");errors(t);t.line("end")

def route_finish(t):
 t.fn(ADMIT_EXPORTS[3],"frame:readbuf,state:mutbuf,returned:u64",effects="read,write,trap")
 t.shape((("frame",FRAME),("state",STATE)),"check(frame,state,returned)")
 t.line("block check(cf:readbuf,cs:mutbuf,cr:u64)")
 view=t.readonly("cs");valid=t.call("bool","dc_state_valid",view)
 phase=t.call("u64","dc_phase_status",view,t.c(2));t.end(view)
 t.line("  branch "+valid+" phase(cf,cs,cr,"+phase+") invalid()")
 t.line("block phase(pf:readbuf,ps:mutbuf,pr:u64,pp:u64)")
 t.line("  branch "+t.eq("pp",0)+" record(pf,ps,pr) refused(pp)")
 t.line("block record(rf:readbuf,rs:mutbuf,rr:u64)")
 t.write("rs",40,"rr");t.line("  branch "+t.eq("rr",0)+" handled(rf,rs) other(rf,rs,rr)")
 t.line("block other(ofr:readbuf,os:mutbuf,orr:u64)")
 t.line("  branch "+t.eq("orr",1)+" delegated(ofr,os) provider_failure(os,orr)")
 t.line("block handled(hf:readbuf,hs:mutbuf)")
 captured=t.slice("hs",WIT+128,FRAME);binding=t.slice("hs",BIND,64);work=t.slice("hs",WORK,1280)
 valid=t.all(t.call("bool","dc_frame_return_only",captured,"hf"),
  t.call("bool","dc_is_set",captured),t.eq(t.call("u64","dc_completed_check",captured,binding,work),0),
  t.same(t.read("hf",112),t.read(work,1272)))
 t.end(work,binding,captured)
 t.line("  branch "+valid+" publish(hs,"+t.c(0)+") protocol(hs)")
 t.line("block delegated(df:readbuf,ds:mutbuf)")
 captured=t.slice("ds",WIT+128,FRAME);work=t.slice("ds",WORK,1280);before=t.slice("ds",FROZEN,1280)
 selected=t.call("bool","dc_is_set",captured)
 valid=t.all(t.op("bool","bool.not",selected),t.call("bool","dc_equal","df",captured),t.call("bool","dc_equal",work,before))
 t.end(before,work,captured)
 t.line("  branch "+valid+" publish(ds,"+t.c(1)+") protocol(ds)")
 t.line("block publish(vs:mutbuf,vr:u64)")
 t.copy_region("vs",WORK,FROZEN,1280);t.write("vs",32,t.c(0));t.write("vs",16,t.c(3))
 t.line("  branch "+t.eq("vr",0)+" handled_return(vs) delegated_return(vs)")
 t.line("block handled_return(hs:mutbuf)");t.write("hs",48,t.c(0));t.ret(t.c(0))
 t.line("block delegated_return(ds:mutbuf)");t.write("ds",48,t.c((-115)&MASK));t.ret(t.c(1))
 t.line("block provider_failure(fs:mutbuf,fr:u64)");t.fail("fs","fr")
 t.line("block protocol(ps:mutbuf)");t.fail("ps",-71)
 t.line("block refused(rs:u64)");t.ret("rs");errors(t);t.line("end")

def return_prepare(t):
 t.fn(ADMIT_EXPORTS[4],"frame:readbuf,runtime:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("frame",FRAME),("runtime",RUNTIME),("state",STATE)),"check(frame,runtime,state)")
 t.line("block check(cf:readbuf,cr:readbuf,cs:mutbuf)")
 view=t.readonly("cs");valid=t.call("bool","dc_state_valid",view)
 phase=t.call("u64","dc_phase_status",view,t.c(3));t.end(view)
 t.line("  branch "+valid+" phase(cf,cr,cs,"+phase+") invalid()")
 t.line("block phase(pf:readbuf,pr:readbuf,ps:mutbuf,pp:u64)")
 t.line("  branch "+t.eq("pp",0)+" status(pf,pr,ps) refused(pp)")
 t.line("block status(sf:readbuf,sr:readbuf,ss:mutbuf)")
 view=t.readonly("ss");route,bridge=t.read(view,40),t.read(view,48);t.end(view)
 valid=t.all(t.either(t.eq(route,0),t.eq(route,1)),t.either(t.eq(bridge,0),t.eq(bridge,16)),
  t.either(t.eq(route,1),t.eq(bridge,0)))
 t.line("  branch "+valid+" witnesses(sf,sr,ss) protocol(ss)")
 t.line("block witnesses(wf:readbuf,wr:readbuf,ws:mutbuf)")
 config=t.slice("ws",CFG,CONFIG);post=t.slice("ws",POST,288)
 witnessed=t.call("bool","dc_witness_valid",config,post)
 work=t.slice("ws",WORK,1280);snapshot=t.call("bool","dc_snapshot_matches",post,work)
 postframe=t.slice(post,128,FRAME);prior=t.slice("ws",WIT+128,FRAME);frozen=t.slice("ws",FROZEN,1280)
 valid=t.all(witnessed,snapshot,t.call("bool","dc_equal","wf",postframe),
  t.call("bool","dc_frame_return_only",prior,"wf"),t.call("bool","dc_equal",work,frozen))
 t.end(frozen,work,prior,postframe,post,config)
 t.line("  branch "+valid+" owner(wf,wr,ws) stale_failure(ws)")
 t.line("block owner(ofr:readbuf,orr:readbuf,os:mutbuf)")
 view=t.readonly("os");status=t.call("u64","dc_owner_status",view)
 address=t.read(view,56);rsp=t.read(view,POST+64)
 handled=t.eq(t.read(view,40),0);result=t.same(t.read("ofr",112),t.read(view,WORK+1272))
 route_ok=t.either(t.op("bool","bool.not",handled),result)
 seen=t.all(t.eq(t.read("orr",16),12),t.same(t.read("orr",192),address),t.same(t.read("orr",184),rsp))
 t.end(view)
 t.line("  branch "+t.all(t.eq(status,0),route_ok,seen)+" publish(orr,os) stale_failure(os)")
 t.line("block publish(pr:readbuf,ps:mutbuf)")
 t.copy("pr","ps",RUN_BEFORE);t.write("ps",72,t.c((-115)&MASK));t.write("ps",32,t.c((-115)&MASK))
 t.write("ps",16,t.c(4));t.ret(t.c(0))
 t.line("block protocol(ps:mutbuf)");t.fail("ps",-71)
 t.line("block stale_failure(ss:mutbuf)");t.fail("ss",-116)
 t.line("block refused(rs:u64)");t.ret("rs");errors(t);t.line("end")

def runtime_check(t):
 t.fn("dc_runtime_word","before:readbuf,frame:readbuf,at:usize,address:u64")
 def at_is(value):return t.same("at",t.c(value,"usize"))
 t.line("  branch "+at_is(16)+" phase() count(before,frame,at,address)")
 t.line("block count(cb:readbuf,cf:readbuf,ca:usize,cp:u64)")
 t.line("  branch "+t.same("ca",t.c(40,"usize"))+" increment(cb) result(cb,cf,ca,cp)")
 t.line("block result(rb:readbuf,rf:readbuf,ra:usize,rp:u64)")
 t.line("  branch "+t.same("ra",t.c(112,"usize"))+" frame_result(rf) address(rb,ra,rp)")
 t.line("block address(ab:readbuf,aa:usize,ap:u64)")
 t.line("  branch "+t.same("aa",t.c(200,"usize"))+" frame_address(ap) unchanged(ab,aa)")
 t.line("block phase()");t.ret(t.c(11))
 t.line("block increment(ib:readbuf)");t.ret(t.op("u64","int.add.wrap",t.read("ib",40),t.c(1)))
 t.line("block frame_result(ff:readbuf)");t.ret(t.read("ff",112))
 t.line("block frame_address(fp:u64)");t.ret("fp")
 t.line("block unchanged(ub:readbuf,ua:usize)");t.ret(t.read("ub","ua"));t.line("end")
 t.fn("dc_runtime_complete","frame:readbuf,runtime:readbuf,state:readbuf",result="bool")
 t.line("  branch "+t.eq(t.read("state",48),16)+" terminal(frame,runtime,state) normal(frame,runtime,state)")
 t.line("block terminal(tf:readbuf,tr:readbuf,ts:readbuf)")
 before=t.slice("ts",RUN_BEFORE,RUNTIME);equal=t.call("bool","dc_equal","tr",before);t.end(before);t.ret(equal)
 t.line("block normal(nf:readbuf,nr:readbuf,ns:readbuf)")
 t.line("  jump loop(nf,nr,ns,"+t.c(0,"usize")+")")
 t.line("block loop(lf:readbuf,lr:readbuf,ls:readbuf,li:usize)")
 t.line("  branch "+t.op("bool","compare.lt","li",t.c(RUNTIME,"usize"))+" word(lf,lr,ls,li) yes()")
 t.line("block word(wf:readbuf,wr:readbuf,ws:readbuf,wi:usize)")
 address=t.read("ws",56);before=t.slice("ws",RUN_BEFORE,RUNTIME)
 expected=t.call("u64","dc_runtime_word",before,"wf","wi",address);t.end(before)
 equal=t.same(expected,t.read("wr","wi"));next_at=t.op("usize","int.add.wrap","wi",t.c(8,"usize"))
 t.line("  branch "+equal+" loop(wf,wr,ws,"+next_at+") no()")
 t.line("block yes()");t.ret(t.c(True,"bool"))
 t.line("block no()");t.ret(t.c(False,"bool"));t.line("end")

def return_finish(t):
 t.fn(ADMIT_EXPORTS[5],"frame:readbuf,runtime:readbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("frame",FRAME),("runtime",RUNTIME),("state",STATE)),"check(frame,runtime,state)")
 t.line("block check(cf:readbuf,cr:readbuf,cs:mutbuf)")
 view=t.readonly("cs");valid=t.call("bool","dc_state_valid",view)
 phase=t.call("u64","dc_phase_status",view,t.c(4));t.end(view)
 t.line("  branch "+valid+" phase(cf,cr,cs,"+phase+") invalid()")
 t.line("block phase(pf:readbuf,pr:readbuf,ps:mutbuf,pp:u64)")
 t.line("  branch "+t.eq("pp",0)+" status(pf,pr,ps) refused(pp)")
 t.line("block status(sf:readbuf,sr:readbuf,ss:mutbuf)")
 view=t.readonly("ss");returned,bridge=t.read(view,72),t.read(view,48)
 valid=t.all(t.either(t.eq(bridge,0),t.eq(bridge,16)),t.same(returned,bridge))
 t.end(view);t.line("  branch "+valid+" contents(sf,sr,ss) protocol(ss)")
 t.line("block contents(vf:readbuf,vr:readbuf,vs:mutbuf)")
 view=t.readonly("vs");runtime_ok=t.call("bool","dc_runtime_complete","vf","vr",view);returned=t.read(view,72)
 work=t.slice(view,WORK,1280);frozen=t.slice(view,FROZEN,1280);captured=t.slice(view,POST+128,FRAME)
 valid=t.all(t.call("bool","dc_equal",work,frozen),t.call("bool","dc_equal","vf",captured),runtime_ok)
 t.end(captured,frozen,work,view)
 t.line("  branch "+valid+" publish(vs,"+returned+") stale_failure(vs)")
 t.line("block publish(ps:mutbuf,pr:u64)")
 t.write("ps",32,"pr");t.line("  branch "+t.eq("pr",0)+" ready(ps) terminal_publish(ps)")
 t.line("block ready(rs:mutbuf)");t.write("rs",16,t.c(1));t.ret(t.c(0))
 t.line("block terminal_publish(ts:mutbuf)");t.write("ts",16,t.c(5));t.ret(t.c(16))
 t.line("block protocol(ps:mutbuf)");t.fail("ps",-71)
 t.line("block stale_failure(ss:mutbuf)");t.fail("ss",-116)
 t.line("block refused(rs:u64)");t.ret("rs");errors(t);t.line("end")

def ready_check(t):
 t.fn("dc_ready_fields","state:readbuf",result="bool")
 head=t.all(t.eq(t.read("state",32),0),t.eq(t.read("state",96),0))
 t.line("  branch "+head+" serial(state) no()")
 t.line("block serial(ss:readbuf)")
 t.line("  branch "+t.eq(t.read("ss",24),0)+" initial(ss) previous(ss)")
 t.line("block initial(isr:readbuf)")
 checks=[t.eq(t.read("isr",at),(-115)&MASK) for at in (40,48,72)]
 checks.extend(t.eq(t.read("isr",at),0) for at in (56,64,WORK+40))
 frozen=t.slice("isr",FROZEN,1280);checks.append(t.call("bool","dc_zero",frozen));t.end(frozen)
 t.ret(t.all(*checks))
 t.line("block previous(ps:readbuf)")
 head=t.all(t.either(t.eq(t.read("ps",40),0),t.eq(t.read("ps",40),1)),t.eq(t.read("ps",48),0),t.eq(t.read("ps",72),0))
 work=t.slice("ps",WORK,1280);frozen=t.slice("ps",FROZEN,1280)
 valid=t.all(head,t.call("bool","dc_equal",work,frozen))
 t.end(frozen,work);t.ret(valid)
 t.line("block no()");t.ret(t.c(False,"bool"));t.line("end")

def coordinator():
 t=Text();t.line("hia-asm.v1 hepta.hia.program.tlscall.v1 selfhost_elf")
 t.line("exports("+",".join(EXPORTS)+")")
 imports=[(ADMIT_EXPORTS[0],"readbuf,mutbuf","read,write,trap"),
  (ADMIT_EXPORTS[1],"readbuf,mutbuf,u64","read,write,trap"),
  (ADMIT_EXPORTS[2],"readbuf,readbuf,mutbuf","read,write,trap"),
  (ADMIT_EXPORTS[3],"readbuf,mutbuf,u64","read,write,trap"),
  (ADMIT_EXPORTS[4],"readbuf,readbuf,mutbuf","read,write,trap"),
  (ADMIT_EXPORTS[5],"readbuf,readbuf,mutbuf","read,write,trap"),
  ("native_disk_init_callback_dispatch","readbuf,mutbuf,u64,u64","read,write,trap")]
 for name,params,effects in imports:t.line(f"import {name}({params}) -> (u64) effects({effects})")
 t.fn(EXPORTS[0],"config:readbuf,state:mutbuf",effects="privilege,read,write,trap")
 t.shape((("config",CONFIG),("state",STATE)),"prepare(config,state)")
 t.line("block prepare(pc:readbuf,ps:mutbuf)")
 result=t.call("u64",ADMIT_EXPORTS[0],"pc","ps")
 t.line("  branch "+t.eq(result,0)+" initialize(pc,ps) refused("+result+")")
 t.line("block initialize(ic:readbuf,isr:mutbuf)")
 work=t.slice("isr",WORK,1024,True);result=t.call("u64",owned.EXPORTS[0],work);t.end(work)
 t.ret(t.call("u64",ADMIT_EXPORTS[1],"ic","isr",result))
 t.line("block refused(rs:u64)");t.ret("rs");t.result("invalid",-22);t.line("end")
 t.fn(EXPORTS[1],"frame:mutbuf,config:readbuf,state:mutbuf",effects="privilege,atomic,read,write,trap")
 t.shape((("frame",FRAME),("config",CONFIG),("state",STATE)),"enter(frame,config,state)")
 t.line("block enter(ef:mutbuf,ec:readbuf,es:mutbuf)")
 view=t.readonly("ef");result=t.call("u64",ADMIT_EXPORTS[2],view,"ec","es");t.end(view)
 t.line("  branch "+t.eq(result,0)+" route(ef,es) refused("+result+")")
 t.line("block route(rf:mutbuf,rs:mutbuf)")
 binding=t.slice("rs",BIND,64);work=t.slice("rs",WORK,1280,True)
 result=t.call("u64",frame.EXPORT,"rf",binding,work);t.end(work,binding)
 view=t.readonly("rf");done=t.call("u64",ADMIT_EXPORTS[3],view,"rs",result);t.end(view);t.ret(done)
 t.line("block refused(rs:u64)");t.ret("rs");t.result("invalid",-22);t.line("end")
 t.fn(EXPORTS[2],"frame:readbuf,runtime:mutbuf,state:mutbuf",effects="read,write,trap")
 t.shape((("frame",FRAME),("runtime",RUNTIME),("state",STATE)),"prepare(frame,runtime,state)")
 t.line("block prepare(pf:readbuf,pr:mutbuf,ps:mutbuf)")
 view=t.readonly("pr");result=t.call("u64",ADMIT_EXPORTS[4],"pf",view,"ps");t.end(view)
 t.line("  branch "+t.eq(result,0)+" dispatch(pf,pr,ps) refused("+result+")")
 t.line("block dispatch(df:readbuf,dr:mutbuf,ds:mutbuf)")
 view=t.readonly("ds");address,status=t.read(view,56),t.read(view,48);t.end(view)
 result=t.call("u64","native_disk_init_callback_dispatch","df","dr",address,status)
 t.write("ds",72,result)
 view=t.readonly("dr");done=t.call("u64",ADMIT_EXPORTS[5],"df",view,"ds");t.end(view);t.ret(done)
 t.line("block refused(rs:u64)");t.ret("rs");t.result("invalid",-22);t.line("end")
 return t.bytes()

def compose():
 old_admit,old_coordinator,old_spec=frame.compose()
 old_capture,capture_spec=capture.compose();old_owner,_=owner.compose()
 assert frame.ADMIT.read_bytes()==old_admit and frame.SOURCE.read_bytes()==old_coordinator
 assert capture.SOURCE.read_bytes()==old_capture and owner.SOURCE.read_bytes()==old_owner
 t=Text();t.line("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf")
 t.line("exports("+",".join(ADMIT_EXPORTS)+")")
 for generate in (initialize_prepare,initialize_finish,enter,route_finish,return_prepare,return_finish,
                  config_check,state_check,owner_check,runtime_check,ready_check):generate(t)
 data=t.bytes();derivations={}
 functions=frame.functions(old_admit)
 names=("tf_read","tf_write","tf_zero","tf_binding_valid","tf_identity","tf_equal","tf_copy_into",
        "tf_frame_valid","tf_is_set","tf_tail_check","tf_finish_check")
 mapping={name:name.replace("tf_","dc_",1) for name in names}
 mapping["tf_finish_check"]="dc_completed_check"
 def rename(raw,mapping):
  for before,after in mapping.items():raw=re.sub(rb"\b"+before.encode()+rb"\b",after.encode(),raw)
  return raw
 for name in names:
  before=functions[name];changed=before;phase_transition=False
  if name=="tf_finish_check":
   token=b'const() {"value":1}\n'
   index=changed.index(token)
   assert b'const() {"value":1256}\n' in changed[max(0,index-180):index]
   changed=changed[:index]+changed[index:].replace(token,b'const() {"value":2}\n',1)
   phase_transition=True
  changed=rename(changed,mapping);data+=changed
  derivations[mapping[name]]=dict(original_function=name,original_sha256=sha(before),
   derived_sha256=sha(changed),function_names_only=not phase_transition,
   completed_frame_phase_1_to_2_only=phase_transition)
 old_witness=frame.functions(old_capture)["cb_witness_valid"]
 new_witness=rename(old_witness,{"cb_witness_valid":"dc_witness_valid","cb_read":"dc_read","cb_frame_valid":"dc_frame_valid"})
 data+=new_witness
 derivations["dc_witness_valid"]=dict(original_function="cb_witness_valid",original_sha256=sha(old_witness),
  derived_sha256=sha(new_witness),function_names_only=True)
 extra=coordinator();old_lines=old_coordinator.splitlines(keepends=True)
 original_exports=re.fullmatch(rb"exports\(([^)]*)\)\n",old_lines[1]).group(1).decode().split(",")
 old_lines[1]=("exports("+",".join((*original_exports,*EXPORTS))+")\n").encode()
 at=next(i for i,line in enumerate(old_lines) if line.startswith(b"fn "))
 new_imports=b"".join(line for line in extra.splitlines(keepends=True) if line.startswith(b"import "))
 new_functions=b"".join(frame.functions(extra).values())
 caller=b"".join(old_lines[:at])+new_imports+b"".join(old_lines[at:])+new_functions
 for name in ("tf_read","tf_write"):caller+=rename(functions[name],mapping)
 original_functions=frame.functions(old_coordinator);derived_functions=frame.functions(caller)
 assert all(derived_functions[name]==body for name,body in original_functions.items())
 assert not any(token in data for token in (b"import ",b"x86.",b"buffer.address",b"borrow.address",b"mmio."))
 assert not any(token in caller for token in (b"x86.",b"buffer.address",b"borrow.address",b"mmio."))
 params=[[6,7],[6,7,1],[6,6,7],[6,7,1],[6,6,7],[6,6,7]]
 spec=dict(schema="heptakernel.disk-init-tls-callback-v3-abi.v1",
  admission=dict(path=str(ADMIT.relative_to(ROOT)),sha256=sha(data),profile="hepta.hia.program.disjoint.v1",
   exports=[dict(name=name,parameters=p,result=1,effects=14) for name,p in zip(ADMIT_EXPORTS,params,strict=True)]),
  coordinator=dict(path=str(SOURCE.relative_to(ROOT)),sha256=sha(caller),profile="hepta.hia.program.tlscall.v1",
   exports=[dict(name=name,parameters=p,result=1,effects=e) for name,p,e in zip(EXPORTS,([6,7],[7,6,7],[6,7,7]),(30,62,14),strict=True)]),
  root_bytes=dict(config=CONFIG,sidecar=STATE,frame=FRAME,runtime=RUNTIME),
  sidecar=dict(header=[0,128],frozen_config=[CFG,CONFIG],binding=[BIND,64],
   entry_witness=[WIT,288],original_frame_work=[WORK,1280],frozen_frame_work=[FROZEN,1280],
   return_witness=[POST,288],before_runtime=[RUN_BEFORE,RUNTIME],
   reserved_regions=[[80,16],[104,24],[240,16],[608,32],[4000,96]],
   fields=dict(magic=0,version=8,phase=16,entry_serial=24,last_status=32,
    route_full_return=40,bridge_full_return=48,actual_frame_address=56,
    entry_generation=64,dispatch_full_return=72,initialize_full_return=96),
   magic=MAGIC,version=3,phases=PHASES,serial_wrap_allowed=False,
   before_runtime_copy_requires_disjoint_roots=True,complete_work_frozen_before_and_after_route=True),
  config=dict(bytes=CONFIG,magic=CONFIG_MAGIC,version=3,
   word_order=capture_spec["config"]["words"],resident_address_range=[0x100000,0x5df000],
   syscall_stack_bytes=262144,protected_origin_established_by_data_gate=False,
   required_origin="Exact immutable loader-bound supervisor config, no writable or user alias, CR0.WP; image proof separately required"),
  rules=dict(all_syscalls_require_current_cr3_kernel_gs_frame_and_ready_owner=True,
   complete_entry_and_return_hardware_witnesses=True,non_tls_does_not_bypass_owner=True,
   supported_tls_syscall_low32=158,supported_tls_options_low32=[4097,4098],
   full_route_return_values=[0,1],full_bridge_return_values=[0,16],
   low32_aliases_rejected_before_original_dispatch=True,terminal_phase_blocks_reentry=True,
   pending_failed_refused=True,actual_initializer_route_dispatch_full_returns_retained=True,
   route_refusal_keeps_all_provider_writes=True,return_refusal_keeps_all_provider_writes=True,
   ordinary_finish_runtime_write_set=[[16,8],[40,8],[112,8],[200,8]],
   terminal_dispatch_runtime_unchanged=True,only_frame_rax_may_change=True,
   no_reset_recovery_rollback=True),
  derivations=derivations,retained_frame_contract=old_spec["graph"],
  retained_coordinator=dict(source=str(frame.SOURCE.relative_to(ROOT)),sha256=sha(old_coordinator),
   original_functions={name:sha(body) for name,body in original_functions.items()},
   all_function_bodies_unchanged=True,original_object_replaced_by_expanded_candidate=True,
   nested_privileged_imports_added=False),
  graph=dict(objects=9,abi_records=42,external_calls=18,gate_object_capacity=24,gate_abi_record_capacity=1024),
  scope=dict(one_bsp=True,exclusive_nonreentrant=True,interrupts_disabled_during_callback=True,
   nmi_migration_smp_or_async_recovery_qualified=False,taskpair_scheduler_connected=False,
   original_zero_tls_taskpair_unchanged=True,default_101_runtime_selected=False,
   production_runtime_qualified=False,full_linux_acceptance="HOLD"))
 return data,caller,spec

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true");a=p.parse_args()
 data,caller,spec=compose();raw=(json.dumps(spec,indent=2,sort_keys=True)+"\n").encode()
 for path,expected in ((ADMIT,data),(SOURCE,caller),(ABI,raw)):
  if a.check:assert path.read_bytes()==expected,str(path)
  else:path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(expected)
 print(json.dumps(dict(status="CHECKED" if a.check else "AUTHORED",
  admission_bytes=len(data),coordinator_bytes=len(caller),abi_bytes=len(raw),
  admission_sha256=sha(data),coordinator_sha256=sha(caller)),sort_keys=True))
if __name__=="__main__":main()
