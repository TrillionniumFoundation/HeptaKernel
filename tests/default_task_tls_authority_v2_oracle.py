# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model for TLS-aware default authority and return admission.

All records in ordinary host controls are synthetic. An accepted byte model
does not authenticate a task, a CR3, a kernel descriptor or any hardware origin.
"""
import hashlib
import default_task_authority_oracle as old
import tls_taskpair_transfer_v2_oracle as transfer
MASK=old.MASK
MAGIC=int.from_bytes(b"DTATLS02","little")
OPERATIONS=tuple(old.SIZES)
SIZES=dict(old.SIZES,capture=(160,1520,1408),selected_frame=(1408,3584))
INDEX=dict(init=(0,1,3),capture=(6,2,3),dispatch=(3,4),cleanup_finish=(7,3),
           wake=(3,4),selected_frame=(3,5),legacy_finish=(6,3))
word,packed,put,replace=transfer.word,transfer.packed,transfer.put,transfer.replace
def project(a):
 return put(put(a,0,old.AUTHORITY_MAGIC),8,1)
def authority_valid(a):
 return (len(a)==1408 and word(a,0)==MAGIC and word(a,8)==2 and old.authority_valid(project(a)))
def config_matches(c,a):
 return (len(c)==128 and transfer.config_valid(c)
  and all(word(c,left)==word(a,right) for left,right in
   ((16,80),(24,88),(40,96),(48,104),(64,112),(72,120),(80,1304),(88,1320),(96,1336),(104,1352),(112,1368))))
def hardware_valid(raw,h,a):
 if len(h)!=1520:return False
 slot=word(a,24);c=h[1392:1520];owner=h[112:1392]
 if not config_matches(c,a):return False
 synthetic=replace(bytes(3584),128,c)
 if not transfer.owner_valid(owner,synthetic,slot):return False
 if owner[336:368]!=packed(word(h,64),word(h,56),word(h,96),word(h,104)):return False
 wanted=(1,1,word(a,240+slot*64),word(a,1336),word(a,1352),32,word(a,1304))
 if tuple(word(h,i*8) for i in range(7))!=wanted:return False
 return (word(h,72)==word(a,1320)-160 and word(h,80)==word(a,1320)-224
  and word(h,88)&1536==0 and word(h,88)&2==2 and word(h,96)==word(h,104)==0
  and old.frame_valid(raw,word(a,128+slot*8),syscall=True))
def prediction(operation,before,lengths=None,bridge=0):
 assert operation in OPERATIONS
 sizes=SIZES[operation];lengths=tuple(sizes if lengths is None else lengths)
 assert len(before)==len(sizes)==len(lengths)
 assert all(len(raw)>=max(n,size) for raw,n,size in zip(before,lengths,sizes,strict=True))
 if lengths!=sizes:return -22&MASK,tuple(before)
 rows=list(before);at=old.AUTHORITY_INDEX[operation];a=rows[at][:1408]
 if operation=="init":
  result,after,_=old.predict("init",before,lengths)
  if result:return result,after
  out=list(after);out[at]=put(put(out[at],0,MAGIC),8,2);return result,tuple(out)
 if not authority_valid(a):return -5&MASK,tuple(before)
 selected,phase=word(a,24),word(a,56)
 if operation=="capture":
  if selected>=2 or phase!=selected:return -5&MASK,tuple(before)
  if word(a,16)==MASK:return -75&MASK,tuple(before)
  if not hardware_valid(rows[0][:160],rows[1][:1520],a):return -5&MASK,tuple(before)
  new=put(put(replace(a,320+selected*160,rows[0][:160]),16,word(a,16)+1),56,6)
  rows[at]=new+rows[at][1408:];return 0,tuple(rows)
 if operation=="selected_frame":
  state=rows[1][:3584]
  okay=(transfer.phase_status(state,1)==0 and config_matches(state[128:256],a)
        and word(state,32)==selected and word(state,64)<=word(a,16))
  return ((word(a,1280)+320+selected*160) if okay and selected<2 and phase==selected else -11&MASK),tuple(rows)
 rows[at]=project(rows[at]);result,after,_=old.predict(operation,tuple(rows),lengths,bridge=bridge)
 out=list(after);out[at]=put(put(out[at],0,MAGIC),8,2);return result,tuple(out)
def whole(operation,roots,lengths=None,bridge=0):
 indexes=INDEX[operation];args=tuple(roots[i] for i in indexes)
 result,after=prediction(operation,args,lengths,bridge)
 out=list(roots)
 for index,raw in zip(indexes,after,strict=True):out[index]=raw
 return result,tuple(out)
def fixture(seed,label="base",slot=0,bases=((0x40005040,0x40006060),(0x40005080,0x40006100)),generations=(3,5)):
 fill=lambda tag,n:hashlib.shake_256(seed+label.encode()+tag.encode()).digest(n)
 c=packed(old.CONFIG_MAGIC,1,11,101,22,202,0x101000,0x111000,
  old.STACK_TOP,old.STACK_TOP,old.CODE,old.CODE,old.DATA,old.STATUS,old.CODE,old.CODE+4096)
 b=packed(0x120000,0x300000,0x320000,0x180000,0x200000,0x240000,
  0x240000,0x280000,0x280000,0x284000,0x290000,32,0x2a0000,0x2a0000,1,0)
 c+=b
 frame=bytearray(160)
 for at,value in ((120,old.CODE),(128,67),(136,514),(144,old.STACK_TOP),(152,59)):
  old.put(frame,at,value)
 frames=bytes(frame)*2;a=put(put(old.initialize(c,frames),0,MAGIC),8,2)
 if slot:
  a=put(put(put(put(a,24,1),56,1),232,2),296,1)
 original=list(transfer.fixture(seed,label,bases,generations))
 tc=put(original[0],104,0x284000)
 original[0]=tc;status,initialized=transfer.prediction("initialize",tuple(original),(128,3584));assert not status
 state=put(put(initialized[4],32,slot),40,slot)
 owner=original[2+slot][:1280]
 raw=put(put(put(bytes(frame),32,514),96,old.CODE),112,24)
 h=packed(1,1,word(c,48+slot*8),word(b,56),word(b,72),32,word(b,24),
  word(owner,344),word(owner,336),word(b,40)-160,word(b,40)-224,2,0,0)+owner+tc[:128]
 assert authority_valid(a) and hardware_valid(raw,h,a)
 return (c+fill("config",32),frames+fill("frames",32),h+fill("hw",32),a+fill("authority",32),
  fill("page",4128),state,raw+fill("raw",32),fill("cleanup",64))
def cases(seed):
 rows=[];saved={}
 def add(name,operation,before,lengths=None,bridge=0,previous=None):
  lengths=tuple(SIZES[operation] if lengths is None else lengths)
  assert name not in saved
  updates=[] if previous is None else transfer.changes(saved[previous],before)
  rows.append(dict(name=name,operation=operation,before=tuple(before),lengths=lengths,bridge=bridge,
   previous=previous,fixture_updates=updates))
  result,after=whole(operation,before,lengths,bridge);saved[name]=after;return result,after
 for slot in (0,1):
  f=fixture(seed,f"slot-{slot}",slot)
  add(f"slot-{slot}-selected","selected_frame",f)
  result,captured=add(f"slot-{slot}-capture","capture",f);assert not result
  add(f"slot-{slot}-capture-again","capture",captured,previous=f"slot-{slot}-capture")
  add(f"slot-{slot}-return-before-dispatch","selected_frame",captured)
  result,yielded=add(f"slot-{slot}-yield","dispatch",captured,previous=f"slot-{slot}-capture");assert not result
  add(f"slot-{slot}-return-before-restore","selected_frame",yielded,previous=f"slot-{slot}-yield")
  # Supplied ACTIVE bytes only; no hardware switch or origin credit.
  x=list(yielded);x[5]=put(put(put(x[5],32,1-slot),40,1-slot),64,word(x[3],16))
  add(f"slot-{slot}-synthetic-return-after-active","selected_frame",tuple(x),previous=f"slot-{slot}-return-before-restore")
  for nr in (39,186,110,158,60,61,231,0xffffffff00000018):
   x=list(f);x[6]=put(x[6],112,nr);name=f"slot-{slot}-nr-{nr}"
   _,cap=add(name+"-capture","capture",tuple(x))
   _,disp=add(name+"-dispatch","dispatch",cap,previous=name+"-capture")
   add(name+"-selected","selected_frame",disp)
   if nr==158:
    x=list(disp);x[6]=put(x[6],112,0)
    status,done=add(name+"-legacy","legacy_finish",tuple(x),previous=name+"-dispatch");assert not status
    add(name+"-legacy-selected","selected_frame",done,previous=name+"-legacy")
    for at in range(0,160,8):
     if at==112:continue
     bad=list(disp);bad[6]=put(bad[6],at,word(bad[6],at)^1)
     add(f"{name}-drift-{at}","legacy_finish",tuple(bad))
  for at in range(0,112,8):
   x=list(f);x[2]=put(x[2],at,word(x[2],at)^1)
   add(f"slot-{slot}-hardware-{at}","capture",tuple(x))
  for at in (0,8,16,24,32,40,48,56,272,280,288,296,304,312,320,328,336,344,352,360,576,584,1248,1256,1264,1272):
   x=list(f);x[2]=put(x[2],112+at,word(x[2],112+at)^1)
   add(f"slot-{slot}-owner-{at}","capture",tuple(x))
  for phase in (1,3):
   x=list(f);x[2]=put(x[2],112+280,phase);add(f"slot-{slot}-pending-owner-{phase}","capture",tuple(x))
  for at in range(0,128,8):
   x=list(f);x[2]=put(x[2],1392+at,word(x[2],1392+at)^1)
   add(f"slot-{slot}-transfer-config-{at}","capture",tuple(x))
  for phase in (0,2,3,4,5,6,9):
   x=list(f);x[5]=put(x[5],16,phase)
   add(f"slot-{slot}-return-transfer-phase-{phase}","selected_frame",tuple(x))
  for at in (0,8,24,32,40,64,128,136,144,152,168,176,192,200,208,216,224,232,240,248):
   x=list(f);x[5]=put(x[5],at,word(x[5],at)^1)
   add(f"slot-{slot}-return-transfer-word-{at}","selected_frame",tuple(x))
  for at,value in ((0,old.AUTHORITY_MAGIC),(8,1),(16,MASK)):
   x=list(f);x[3]=put(x[3],at,value)
   add(f"slot-{slot}-authority-{at}","capture",tuple(x))
 base=fixture(seed,"shapes")
 for operation,sizes in SIZES.items():
  for argument,size in enumerate(sizes):
   for n in (0,size-1,size+1):
    lengths=list(sizes);lengths[argument]=n
    add(f"shape-{operation}-{argument}-{n}",operation,base,lengths)
 init=list(base);init[3]=bytes(1408)+init[3][1408:]
 status,created=add("initialize","init",tuple(init));assert not status
 add("initialize-again","init",created,previous="initialize")
 for at in range(0,256,8):
  bad=list(init);bad[0]=put(bad[0],at,word(bad[0],at)^1);add(f"init-config-{at}","init",tuple(bad))
 return rows
