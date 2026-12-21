# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte oracle for the ordinary TLS pair-transfer v2 protocol.

Witnesses and provider records here are synthetic data. They authenticate no CPU,
MSR, frame, ownership origin, or privileged operation.
"""
import hashlib,struct
MASK=(1<<64)-1
LIMIT=(1<<47)-4096
CONFIG,WITNESS,OWNER,STATE=128,128,1280,3584
CMAGIC=int.from_bytes(b"TLSXCFG2","little")
MAGIC=int.from_bytes(b"TLSXFR02","little")
FRAME_MAGIC=int.from_bytes(b"TLSFRM01","little")
OPERATIONS=("initialize","observe","prepare","snapshot_ready","fs_finish","gs_finish","activate")
def word(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def words(raw):return list(struct.unpack("<"+"Q"*(len(raw)//8),raw))
def put(raw,at,value):
 result=bytearray(raw);struct.pack_into("<Q",result,at,value&MASK);return bytes(result)
def replace(raw,at,data):return raw[:at]+data+raw[at+len(data):]
def packed(*values):return struct.pack("<"+"Q"*len(values),*(v&MASK for v in values))
def alter(roots,index,at,value):
 result=list(roots);result[index]=put(result[index],at,value);return tuple(result)
def indices(operation,slot):
 if operation=="initialize":return (0,4)
 if operation=="observe":return (1,4)
 if operation=="activate":return (3-slot,1,4)
 return (2+slot,3-slot,4)
def sizes(operation):
 return (CONFIG,STATE) if operation=="initialize" else (WITNESS,STATE) if operation=="observe" else (OWNER,WITNESS,STATE) if operation=="activate" else (OWNER,OWNER,STATE)
def config_valid(raw):
 c=words(raw[:128])
 return (c[0]==CMAGIC and c[1]==2 and c[14]==32 and c[15]==0
  and 0<c[2]<=0x7fffffff and 0<c[5]<=0x7fffffff and c[2]!=c[5]
  and all(c[i]>0 for i in (3,4,6,7))
  and all(4096<=c[i]<64*1024*1024 and not c[i]%4096 for i in (8,9)) and c[8]!=c[9]
  and all(minimum<=c[i]<=64*1024*1024 and not c[i]%16
   for i,minimum in ((10,1048576),(11,1310720),(12,1310720),(13,1064960))))
def phase_status(state,wanted):
 if not (word(state,0)==MAGIC and word(state,8)==2 and config_valid(state[128:256])
         and word(state,24)>0 and word(state,32)<2 and word(state,40)<2):return -116&MASK
 phase=word(state,16)
 if phase==9:return -5&MASK
 target=word(state,32) if phase==1 else 1-word(state,32)
 return 0 if phase==wanted and word(state,40)==target else -16&MASK
def hardware_valid(raw,state,slot,activating):
 w=words(raw[:128]);c=words(state[128:256]);last=word(state,64)
 return (w[0]==1 and w[1]==0 and w[2]==c[8+slot] and w[3]==c[10]
  and w[4]<LIMIT and w[5]<LIMIT and w[6]==w[7]==0 and w[8]&2==2 and w[8]&1536==0
  and w[9]==c[12] and w[10]==c[13] and w[11]==32 and w[12]==c[11]-160
  and w[13]==c[11]-224 and w[15]==slot and (w[14]==last if activating else w[14]>last))
def tail_valid(work):
 if word(work,1248)==0:return work[1024:1280]==bytes(256)
 return (word(work,1248)==FRAME_MAGIC and word(work,1256)==2
  and word(work,1264) in (0,2) and word(work,1272) in (0,MASK))
def owner_valid(work,state,slot):
 b=words(work[:64]);o=words(work[272:592]);c=words(state[128:256])
 return (b[0]==1 and b[7]==0 and all(b[i]>0 for i in (1,2,4))
  and o[0]==1 and o[39]==0 and o[10]<=65535 and o[11]<=65535
  and all(b[x]==o[y] for x,y in ((1,2),(2,3),(3,4),(4,5),(5,6),(6,7)))
  and b[3]==0 and b[6]==c[10] and b[1:3]==c[2+3*slot:4+3*slot] and b[4]==c[4+3*slot]
  and ((o[1]==0 and o[6]==0) or (o[1]==2 and o[6]>0)) and o[38]==0
  and o[8]<LIMIT and o[9]<LIMIT and o[10]==o[11]==0 and tail_valid(work))
def expected_receipt(state,gs):
 before=words(state[384:416]);incoming=state[2304:3584]
 desired=word(incoming,344 if gs else 336);after=list(before);after[int(gs)]=desired
 active=word(state,208)
 return packed(1,2,4097 if gs else 4098,0xc0000102 if gs else 0xc0000100,desired,
               *before,active,*after,active,0)
def prediction(operation,before,lengths,slot=0):
 assert operation in OPERATIONS and slot in (0,1)
 if tuple(lengths)!=sizes(operation):return -22&MASK,before
 config,witness,owner0,owner1,state=before
 outgoing,incoming=(owner0,owner1) if slot==0 else (owner1,owner0)
 def done(result,value=state):
  rows=list(before);rows[4]=value;return result&MASK,tuple(rows)
 def failed(result,partial):
  value=put(put(put(state,48,result),56,partial),16,9)
  return done(result,value)
 if operation=="initialize":
  if not config_valid(config):return done(-22)
  if state[:STATE]!=bytes(STATE):return done(-16)
  value=replace(state,128,config[:128])
  for at,n in ((8,2),(24,1),(16,1),(0,MAGIC)):value=put(value,at,n)
  return done(0,value)
 wanted=dict(observe=1,prepare=2,snapshot_ready=3,fs_finish=4,gs_finish=5,activate=6)[operation]
 status=phase_status(state,wanted)
 if status:return done(status)
 if operation=="observe":
  if word(state,24)==MASK:return done(-75)
  current=word(state,32)
  if not hardware_valid(witness,state,current,False):return done(-116)
  value=replace(state,256,witness[:128])
  for at,n in ((64,word(witness,112)),(40,1-current),(48,-115),(56,0),(16,2)):value=put(value,at,n)
  return done(0,value)
 if operation=="prepare":
  current,target=word(state,32),word(state,40)
  if not (owner_valid(outgoing,state,current) and owner_valid(incoming,state,target)
          and outgoing[336:368]==state[288:320]):return done(-116)
  value=replace(replace(state,1024,outgoing[:1280]),2304,incoming[:1280])
  value=replace(replace(value,384,outgoing[336:368]),416,bytes(416))
  for at,n in ((80,-115),(88,-115),(96,-115),(48,-115),(56,0),(16,3)):value=put(value,at,n)
  return done(0,value)
 if operation=="activate":
  target=word(state,40);serial=word(state,24)
  if not (incoming[:1280]==state[2304:3584] and hardware_valid(witness,state,target,True)
          and incoming[336:368]==witness[32:64] and serial<MASK):return failed(-116,1)
  value=replace(state,704,witness[:128])
  for at,n in ((24,serial+1),(32,target),(48,0),(56,0),(16,1)):value=put(value,at,n)
  return done(0,value)
 partial=int(operation!="snapshot_ready")
 if outgoing[:1280]!=state[1024:2304] or incoming[:1280]!=state[2304:3584]:return failed(-116,partial)
 returned=word(state,dict(snapshot_ready=96,fs_finish=80,gs_finish=88)[operation])
 if returned:return failed(returned,partial)
 if operation=="snapshot_ready":
  if state[672:704]!=state[384:416]:return failed(-116,0)
  return done(0,put(state,16,4))
 gs=operation=="gs_finish";at=544 if gs else 416
 if state[at:at+128]!=expected_receipt(state,gs):return failed(-116,1)
 value=state if gs else put(state,384,word(incoming,336))
 return done(0,put(put(value,56,1),16,6 if gs else 5))

def fixture(seed,label="base",bases=((0x40005000,0x40006000),(0x40007000,0x40008000)),generations=(3,5)):
 filler=lambda tag,size:hashlib.shake_256(seed+label.encode()+tag).digest(size)
 config=packed(CMAGIC,2,11,101,301,22,202,402,0x101000,0x111000,0x180000,0x240000,0x280000,0x290000,32,0)+filler(b"cfg",32)
 owners=[]
 for slot in range(2):
  identity=(1,11 if slot==0 else 22,101 if slot==0 else 202,0,301 if slot==0 else 402,
            generations[slot],0x180000,0)
  raw=filler(bytes([slot]),1312);raw=replace(raw,0,packed(*identity))
  raw=replace(raw,272,bytes(320));raw=replace(raw,1024,bytes(256))
  for at,n in ((272,1),(280,2 if generations[slot] else 0),(288,identity[1]),(296,identity[2]),
   (304,0),(312,identity[4]),(320,identity[5]),(328,identity[6]),(336,bases[slot][0]),
   (344,bases[slot][1]),(352,0),(360,0),(576,0),(584,0)):raw=put(raw,at,n)
  owners.append(raw)
 witness=packed(1,0,0x101000,0x180000,*bases[0],0,0,2,0x280000,0x290000,32,0x240000-160,0x240000-224,1,0)+filler(b"wit",32)
 return config,witness,*owners,bytes(STATE)+filler(b"state",32)
def witness_for(before,slot,serial):
 cfg=words(before[0][:128]);own=before[2+slot]
 return packed(1,0,cfg[8+slot],cfg[10],*words(own[336:368]),2,cfg[12],cfg[13],32,
               cfg[11]-160,cfg[11]-224,serial,slot)+before[1][128:]
def injected(before,operation,slot):
 rows=list(before);state=rows[4]
 if operation=="snapshot_ready":
  state=replace(put(state,96,0),672,state[384:416])
 elif operation in ("fs_finish","gs_finish"):
  gs=operation=="gs_finish";state=replace(put(state,88 if gs else 80,0),544 if gs else 416,expected_receipt(state,gs))
 elif operation=="activate":rows[1]=witness_for(before,1-slot,word(state,64))
 else:raise AssertionError(operation)
 rows[4]=state;return tuple(rows)
def changes(before,after):
 assert tuple(map(len,before))==tuple(map(len,after))
 return [[i,at,new[at:at+8].hex()] for i,(old,new) in enumerate(zip(before,after,strict=True))
         for at in range(0,len(old),8) if old[at:at+8]!=new[at:at+8]]
def apply_changes(before,updates):
 rows=list(before)
 for index,at,raw in updates:
  data=bytes.fromhex(raw);assert len(data)==8 and at%8==0 and 0<=at<=len(rows[index])-8
  rows[index]=replace(rows[index],at,data)
 return tuple(rows)

def cases(seed):
 rows=[];saved={};fixtures={}
 def add(name,operation,before,lengths=None,slot=0,previous=None):
  lengths=sizes(operation) if lengths is None else tuple(lengths)
  updates=[] if previous is None else changes(saved[previous],before)
  case=dict(name=name,operation=operation,before=tuple(before),lengths=lengths,slot=slot,
            previous=previous,fixture_updates=updates)
  assert name not in saved
  status,after=prediction(operation,tuple(before),lengths,slot)
  rows.append(case);saved[name]=after;return status,after
 def mut(before,index,at,value):return alter(before,index,at,value)
 # Successful same-allocation pair round trips. No provider is executed here.
 series=[("nonzero",((0x40005000,0x40006000),(0x40007000,0x40008000)),(3,5)),
  ("zero",((0,0),(0x40007000,0x40008000)),(0,5)),
  ("same-base",((0x40005000,0x40006000),(0x40005000,0x40006000)),(9,7)),
  ("largest",((LIMIT-1,1),(1,LIMIT-1)),(MASK-1,MASK-1))]
 for label,bases,generations in series:
  base=fixture(seed,label,bases,generations);name=label+"-initialize"
  status,current=add(name,"initialize",base);assert status==0;previous=name
  if label=="nonzero":fixtures["initialize"]=base
  for transfer in range(4):
   slot=transfer%2
   current=list(current);current[1]=witness_for(tuple(current),slot,transfer+1);current=tuple(current)
   for operation in OPERATIONS[1:]:
    if operation in ("snapshot_ready","fs_finish","gs_finish","activate"):current=injected(current,operation,slot)
    if label=="nonzero" and transfer==0:fixtures[operation]=current
    name=f"{label}-{transfer}-{operation}";status,current=add(name,operation,current,slot=slot,previous=previous)
    assert status==0,(name,status);previous=name
   assert word(current[4],24)==transfer+2
   assert current[2:4]==base[2:4]
  for operation in ("prepare","snapshot_ready","fs_finish","gs_finish","activate"):
   add(f"{label}-wrong-active-stage-{operation}",operation,current,slot=0)
 # Root-length guards for every export and every argument.
 for operation,base in fixtures.items():
  for argument,size in enumerate(sizes(operation)):
   for length in (0,size-1,size+1):
    lengths=list(sizes(operation));lengths[argument]=length
    add(f"shape-{operation}-{argument}-{length}",operation,base,lengths)
 # Configuration, protected-entry witness and state header refusal controls.
 for at in range(0,128,8):
  for value in dict.fromkeys((0,word(fixtures["initialize"][0],at)^1,MASK)):
   add(f"config-{at}-{value}","initialize",mut(fixtures["initialize"],0,at,value))
 for operation in ("observe","activate"):
  for at in range(0,128,8):
   for value in dict.fromkeys((0,word(fixtures[operation][1],at)^1,MASK)):
    add(f"witness-{operation}-{at}-{value}",operation,mut(fixtures[operation],1,at,value))
 for operation in OPERATIONS[1:]:
  for at,values in ((0,(0,MAGIC^1)),(8,(0,1)),(16,(0,1,9)),(24,(0,)),
                     (32,(2,MASK)),(40,(2,MASK))):
   for value in values:add(f"state-{operation}-{at}-{value}",operation,mut(fixtures[operation],4,at,value))
 add("observe-serial-exhausted","observe",mut(fixtures["observe"],4,24,MASK))
 add("activate-serial-exhausted","activate",mut(fixtures["activate"],4,24,MASK))
 # Owner binding, incarnation, CPU, epoch, generation, cache and old-tail checks.
 for index in (2,3):
  for at in (0,8,16,24,32,40,48,56,272,280,288,296,304,312,320,328,336,344,352,360,576,584):
   for value in dict.fromkeys((0,word(fixtures["prepare"][index],at)^1,MASK)):
    add(f"owner-{index}-{at}-{value}","prepare",mut(fixtures["prepare"],index,at,value))
  for phase in (1,3,4):
   add(f"owner-pending-failed-{index}-{phase}","prepare",mut(fixtures["prepare"],index,280,phase))
  for at in range(1024,1280,8):
   add(f"old-tail-{index}-{at}","prepare",mut(fixtures["prepare"],index,at,1))
  current=fixtures["prepare"]
  for at,n in ((1248,FRAME_MAGIC),(1256,2),(1264,2),(1272,0)):current=mut(current,index,at,n)
  add(f"settled-old-frame-tail-{index}","prepare",current)
 # Every word of both whole retained roots must remain frozen across attempts.
 for operation in ("snapshot_ready","fs_finish","gs_finish","activate"):
  for index in ((3,) if operation=="activate" else (2,3)):
   for at in range(0,1280,8):
    base=fixtures[operation]
    add(f"frozen-{operation}-{index}-{at}",operation,mut(base,index,at,word(base[index],at)^1))
 # Full current return identity and every receipt word; no old APPLIED reuse.
 for operation,offset in (("snapshot_ready",96),("fs_finish",80),("gs_finish",88)):
  for returned in (1,1<<32,(1<<32)|1,MASK,-5&MASK,-116&MASK):
   name=f"return-{operation}-{returned}"
   status,failed=add(name,operation,mut(fixtures[operation],4,offset,returned))
   assert status==returned and word(failed[4],16)==9
   for next_op in ("observe","prepare","fs_finish","gs_finish","activate"):
    status,_=add(name+"-reject-"+next_op,next_op,failed)
    assert status==(-5&MASK)
 for operation,baseoffset,count in (("snapshot_ready",672,4),("fs_finish",416,16),("gs_finish",544,16)):
  for k in range(count):
   at=baseoffset+8*k;base=fixtures[operation]
   status,failed=add(f"provider-record-{operation}-{k}",operation,mut(base,4,at,word(base[4],at)^1))
   assert status==(-116&MASK) and word(failed[4],16)==9
 # A successful FS write does not authorize CR3/task activation before GS.
 for operation in ("prepare","snapshot_ready","fs_finish","gs_finish"):
  add("activation-before-"+operation,"activate",fixtures[operation])
 assert len({row["name"] for row in rows})==len(rows)
 return rows
