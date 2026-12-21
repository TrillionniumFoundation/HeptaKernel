#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model for the v3 callback; no hardware authority is inferred."""
from __future__ import annotations
import struct
import test_disk_init_tls_frame_host as frames
import test_disk_init_tls_owner as owners
MASK=(1<<64)-1
LIMIT=(1<<47)-4096
CONFIG,STATE,FRAME,RUNTIME=112,4096,160,512
CFG,BIND,WIT,WORK,FROZEN,POST,RUN_BEFORE=128,256,320,640,1920,3200,3488
MAGIC=int.from_bytes(b"TLSCBD03","little")
CONFIG_MAGIC=int.from_bytes(b"TLSCFG03","little")
SNAPSHOT=(0x40004080,0x40005080,0,0)
ACTIVE_GS=0x4a0000
word=frames.word
def code(value):return value&MASK
def put(raw,at,value):struct.pack_into("<Q",raw,at,value&MASK)
def words(*values):return struct.pack("<"+"Q"*len(values),*values)
def config_valid(raw):
 c=struct.unpack("<14Q",raw)
 return (c[:2]==(CONFIG_MAGIC,3) and c[4]==0 and all(c[i]>0 for i in (2,3,5))
  and all(0x100000<=c[i]<0x5df000 and c[i]&(align-1)==0 for i,align in ((6,4096),(7,16),(8,16),(9,16)))
  and (c[9]-c[8])&MASK==262144 and c[10:]==(0x40000000,0x40001000,0x40002000,0x40003000))
def state_valid(state):
 return (word(state,0)==MAGIC and word(state,8)==3 and config_valid(state[CFG:CFG+CONFIG])
  and all(state[a:a+n]==bytes(n) for a,n in ((80,16),(104,24),(240,16),(608,32),(4000,96))))
def phase_status(state,expected):
 p=word(state,16)
 if p==expected:return 0
 return code(-5 if p==9 else -108 if p==5 else -16 if 1<=p<=6 else -22)
def fail(state,status):
 result=bytearray(state);put(result,32,status);put(result,16,9);return code(status),bytes(result)
def binding(config,generation):
 c=struct.unpack("<14Q",config)
 return words(1,c[2],c[3],c[4],c[5],generation,c[7],0)
def owner_status(state):
 config=state[CFG:CFG+CONFIG];work=state[WORK:WORK+1280];bound=work[:64]
 if frames.owner_identity(bound,work) or word(bound,24)!=0:return code(-116)
 if any(word(config,a)!=word(bound,b) for a,b in ((16,8),(24,16),(32,24),(40,32),(56,48))):return code(-116)
 phase=word(work,280)
 if phase==3:return code(-5)
 if phase==1:return code(-16)
 if (phase not in (0,2) or word(work,576)!=0 or frames.tail_status(work)!=0
  or any(word(work,a)>=LIMIT for a in (336,344))
  or any(word(work,a)>65535 for a in (352,360))):return code(-22)
 return 0
def witness_valid(config,witness):
 c=struct.unpack("<14Q",config);w=struct.unpack("<16Q",witness[:128]);f=witness[128:288]
 return (w[0]==1 and w[11]==w[15]==0 and w[1]==c[6] and w[2]==c[7]
  and w[7]==(c[9]-160)&MASK and w[8]==(c[9]-224)&MASK
  and w[9]&2==2 and w[9]&1536==0 and w[5]<=65535 and w[6]<=65535
  and w[3]<LIMIT and w[4]<LIMIT and w[12]&0x80010001==0x80010001
  and w[13]&0x20==0x20 and w[13]&0x31000==0 and w[14]&0xd01==0xd01
  and frames.frame_valid(f) and c[10]<=word(f,120)<c[11] and c[12]<=word(f,144)<=c[13])
def snapshot_matches(witness,work):
 return all(word(witness,a)==word(work,b) for a,b in ((32,336),(24,344),(40,352),(48,360),(80,40)))
def return_only(before,after):return before[:112]==after[:112] and before[120:160]==after[120:160]
def ready_fields(state):
 if word(state,32)!=0 or word(state,96)!=0:return False
 if word(state,24)==0:
  return (all(word(state,a)==code(-115) for a in (40,48,72))
   and all(word(state,a)==0 for a in (56,64,WORK+40)) and state[FROZEN:FROZEN+1280]==bytes(1280))
 return (word(state,40) in (0,1) and word(state,48)==word(state,72)==0
  and state[WORK:WORK+1280]==state[FROZEN:FROZEN+1280])
def completed_check(frame,bound,work):
 if word(work,1256)!=2:return code(-116)
 changed=bytearray(work);put(changed,1256,1)
 result,_=frames.finish_model((frame,bound,bytes(changed)),(160,64,1280))
 return result

def expected_owned(operation,before):
 result=bytearray(before);result[80:112]=words(*SNAPSHOT);bound=bytes(result[:64])
 if operation=="initialize":
  status,after=owners.prediction("initialize",[bound,bytes(result[80:112]),bytes(result[272:592])],owners.SIZES["initialize"])
  result[272:592]=after[2]
 else:
  request=owners.unpack(result[64:80],2)
  if request[0]&0xffffffff not in owners.OPTIONS:status=1
  else:
   result[112:272]=owners.words(*owners.plan(*request,SNAPSHOT));material=bytes(result[64:272])
   status,after=owners.prediction("begin",[bound,material,bytes(result[272:592])],owners.SIZES["begin"])
   result[272:592]=after[2]
   if status==0:
    result[40:48]=result[320:328];current=bytes(result[:64])
    status,_=owners.prediction("validate",[current,material,bytes(result[272:592])],owners.SIZES["validate"])
    assert status==0
    desired=request[1];returned=code(-116) if desired==42 else 1<<32 if desired==43 else 0
    if returned==0:
     fixed=owners.replace_word(current,6,ACTIVE_GS);receipt=owners.receipt(fixed,material)
     if desired==44:receipt=owners.replace_word(receipt,0,2)
     result[592:720]=receipt
    result[720:784]=current;result[784:912]=result[592:720];result[912:920]=words(returned)
    status,after=owners.prediction("complete",[bytes(result[720:920]),material,bytes(result[272:592])],owners.SIZES["complete"])
    result[272:592]=after[2]
 result[920:928]=words(status)
 return status,bytes(result)

def initialize_prepare(config,state):
 if not config_valid(config):return code(-22),state
 if state!=bytes(STATE):return code(-16),state
 out=bytearray(state);out[CFG:CFG+CONFIG]=config;bound=binding(config,0)
 out[BIND:BIND+64]=bound;out[WORK:WORK+64]=bound
 put(out,0,MAGIC);put(out,8,3)
 for at in (32,40,48,72,96):put(out,at,code(-115))
 put(out,16,6);return 0,bytes(out)
def initialize_finish(config,state,returned):
 if not state_valid(state) or config!=state[CFG:CFG+CONFIG] or word(state,16)!=6:return code(-116),state
 out=bytearray(state);put(out,96,returned);out=bytes(out)
 if returned:return fail(out,returned)
 if owner_status(out) or any(word(out,WORK+a)!=0 for a in (40,280,920)):return fail(out,code(-71))
 out=bytearray(out);put(out,32,0);put(out,16,1);return 0,bytes(out)
def enter(frame,config,state):
 if not state_valid(state) or config!=state[CFG:CFG+CONFIG]:return code(-22),state
 status=phase_status(state,1)
 if status:return status,state
 if not ready_fields(state):return code(-22),state
 witness=state[WIT:WIT+288];work=state[WORK:WORK+1280]
 if not witness_valid(config,witness) or frame!=witness[128:] or not snapshot_matches(witness,work):return code(-116),state
 status=owner_status(state)
 if status:return status,state
 serial,generation=word(state,24),word(work,40)
 if serial==MASK or generation==MASK:return code(-75),state
 out=bytearray(state);out[BIND:BIND+64]=binding(config,generation);out[FROZEN:FROZEN+1280]=work
 for at,value in ((24,serial+1),(56,word(witness,56)),(64,generation)):put(out,at,value)
 for at in (32,40,48,72):put(out,at,code(-115))
 put(out,16,2);return 0,bytes(out)

def route_finish(frame,state,returned):
 if not state_valid(state):return code(-22),state
 status=phase_status(state,2)
 if status:return status,state
 out=bytearray(state);put(out,40,returned);state=bytes(out)
 prior=state[WIT+128:WIT+288];work=state[WORK:WORK+1280]
 if returned==0:
  valid=(return_only(prior,frame) and frames.selected(prior)
   and completed_check(prior,state[BIND:BIND+64],work)==0 and word(frame,112)==word(work,1272))
  if not valid:return fail(state,code(-71))
 elif returned==1:
  if frames.selected(prior) or frame!=prior or work!=state[FROZEN:FROZEN+1280]:return fail(state,code(-71))
 else:return fail(state,returned)
 out=bytearray(state);out[FROZEN:FROZEN+1280]=work
 put(out,32,0);put(out,16,3);put(out,48,0 if returned==0 else code(-115))
 return returned,bytes(out)
def return_prepare(frame,runtime,state):
 if not state_valid(state):return code(-22),state
 status=phase_status(state,3)
 if status:return status,state
 route,bridge=word(state,40),word(state,48)
 if route not in (0,1) or bridge not in (0,16) or (route==0 and bridge!=0):return fail(state,code(-71))
 config=state[CFG:CFG+CONFIG];post=state[POST:POST+288];prior=state[WIT+128:WIT+288];work=state[WORK:WORK+1280]
 if (not witness_valid(config,post) or not snapshot_matches(post,work) or frame!=post[128:]
  or not return_only(prior,frame) or work!=state[FROZEN:FROZEN+1280]):return fail(state,code(-116))
 if (owner_status(state) or (route==0 and word(frame,112)!=word(work,1272))
  or word(runtime,16)!=12 or word(runtime,192)!=word(state,56) or word(runtime,184)!=word(post,64)):return fail(state,code(-116))
 out=bytearray(state);out[RUN_BEFORE:RUN_BEFORE+RUNTIME]=runtime
 put(out,72,code(-115));put(out,32,code(-115));put(out,16,4);return 0,bytes(out)
def expected_runtime(frame,state):
 before=bytearray(state[RUN_BEFORE:RUN_BEFORE+RUNTIME])
 if word(state,48)==0:
  for at,value in ((16,11),(40,(word(before,40)+1)&MASK),(112,word(frame,112)),(200,word(state,56))):put(before,at,value)
 return bytes(before)
def return_finish(frame,runtime,state):
 if not state_valid(state):return code(-22),state
 status=phase_status(state,4)
 if status:return status,state
 returned,bridge=word(state,72),word(state,48)
 if bridge not in (0,16) or returned!=bridge:return fail(state,code(-71))
 if (state[WORK:WORK+1280]!=state[FROZEN:FROZEN+1280] or frame!=state[POST+128:POST+288]
  or runtime!=expected_runtime(frame,state)):return fail(state,code(-116))
 out=bytearray(state);put(out,32,returned);put(out,16,1 if returned==0 else 5)
 return returned,bytes(out)

def prediction(operation,roots,lengths,scalar=0):
 frame_full,aux_full,state_full=map(bytes,roots);f,a,s=frame_full[:160],aux_full,state_full[:4096]
 lengths=tuple(lengths);expected_aux=512 if operation in ("return_prepare","return_finish","finish") else 112
 shape=(lengths[2]==4096 and (operation=="route_finish" or lengths[1]==expected_aux)
  and (operation in ("initialize_prepare","initialize_finish","initialize") or lengths[0]==160))
 if not shape:return code(-22),tuple(roots)
 a=a[:expected_aux]
 if operation=="initialize_prepare":status,s=initialize_prepare(a,s)
 elif operation=="initialize_finish":status,s=initialize_finish(a,s,scalar)
 elif operation=="enter":status,s=enter(f,a,s)
 elif operation=="route_finish":status,s=route_finish(f,s,scalar)
 elif operation=="return_prepare":status,s=return_prepare(f,a,s)
 elif operation=="return_finish":status,s=return_finish(f,a,s)
 elif operation=="initialize":
  status,s=initialize_prepare(a,s)
  if status==0:
   returned,owned=expected_owned("initialize",s[WORK:WORK+1024])
   temp=bytearray(s);temp[WORK:WORK+1024]=owned;s=bytes(temp)
   status,s=initialize_finish(a,s,returned)
 elif operation=="route":
  status,s=enter(f,a,s)
  if status==0:
   bound,work=s[BIND:BIND+64],s[WORK:WORK+1280]
   returned,prepared=frames.prepare_model((f,bound,work),(160,64,1280))
   if returned==0:
    f,bound,work=prepared
    result,owned=expected_owned("set",work[:1024]);work=bytearray(owned+work[1024:]);put(work,1272,result)
    returned,prepared=frames.finish_model((f,bound,bytes(work)),(160,64,1280))
   f,_,work=prepared;temp=bytearray(s);temp[WORK:WORK+1280]=work;s=bytes(temp)
   status,s=route_finish(f,s,returned)
 elif operation=="finish":
  status,s=return_prepare(f,a,s)
  if status==0:
   a=expected_runtime(f,s);returned=word(s,48);temp=bytearray(s);put(temp,72,returned);s=bytes(temp)
   status,s=return_finish(f,a,s)
 else:raise AssertionError(operation)
 return status,(f+frame_full[160:],a+aux_full[len(a):],s+state_full[4096:])

def config(task=11,incarnation=23,epoch=31):
 return words(CONFIG_MAGIC,3,task,incarnation,0,epoch,0x480000,ACTIVE_GS,0x430000,0x470000,
  0x40000000,0x40001000,0x40002000,0x40003000)
def frame(number=158,option=0x1002,desired=4096):
 result=bytearray(160)
 for at,value in ((32,514),(72,option),(80,desired),(96,0x40000100),(112,number),
  (120,0x40000100),(128,67),(136,514),(144,0x40002ff0),(152,59)):put(result,at,value)
 return bytes(result)
def witness(config,frame,state):
 c=struct.unpack("<14Q",config);work=state[WORK:WORK+1280]
 return words(1,c[6],c[7],word(work,344),word(work,336),word(work,352),word(work,360),
  c[9]-160,c[9]-224,2,word(work,40),0,0x80010001,0x20,0xd01,0)+frame
