# SPDX-License-Identifier: GPL-2.0-only
"""Independent restore-caller model with explicit data-only provider behavior."""
import hashlib
import tls_taskpair_transfer_v2_oracle as transfer
MASK=transfer.MASK
OPERATIONS=("initialize","observe","restore","activate")
EXPORTS=("native_tls_taskpair_initialize_v2","native_tls_taskpair_observe_v2","native_tls_taskpair_restore_v2","native_tls_taskpair_activate_v2")
SNAPSHOT=(0x40005000,0x40006000,0,0)
ACTIVE_GS=0x180000
word,put,packed,replace=transfer.word,transfer.put,transfer.packed,transfer.replace
indices=lambda operation,slot:transfer.indices("prepare" if operation=="restore" else operation,slot)
sizes=lambda operation:transfer.sizes("prepare" if operation=="restore" else operation)
apply_changes=transfer.apply_changes
def prediction(operation,before,lengths,slot=0):
 if operation!="restore":return transfer.prediction(operation,before,lengths,slot)
 if tuple(lengths)!=sizes(operation):return -22&MASK,before
 status,current=transfer.prediction("prepare",before,sizes("restore"),slot)
 if status:return status,current
 rows=list(current);rows[4]=replace(put(rows[4],96,0),672,packed(*SNAPSHOT));current=tuple(rows)
 status,current=transfer.prediction("snapshot_ready",current,sizes("restore"),slot)
 if status:return status,current
 for gs in (False,True):
  rows=list(current);state=rows[4];desired=word(state,2304+(344 if gs else 336))
  returned=-116&MASK if desired==42 else 1<<32 if desired==43 else 0
  if returned==0:
   receipt=transfer.expected_receipt(state,gs)
   if desired==44:receipt=put(receipt,0,2)
   state=replace(state,544 if gs else 416,receipt)
  rows[4]=put(state,88 if gs else 80,returned);current=tuple(rows)
  status,current=transfer.prediction("gs_finish" if gs else "fs_finish",current,sizes("restore"),slot)
  if status:return status,current
 return 0,current
def cases(seed):
 rows=[];saved={}
 def add(name,operation,before,lengths=None,slot=0,previous=None):
  lengths=sizes(operation) if lengths is None else tuple(lengths)
  updates=[] if previous is None else transfer.changes(saved[previous],before)
  assert name not in saved
  rows.append(dict(name=name,operation=operation,before=tuple(before),lengths=lengths,slot=slot,
   previous=previous,fixture_updates=updates))
  result,after=prediction(operation,tuple(before),lengths,slot);saved[name]=after;return result,after
 captured=None
 for i,fs in enumerate((0,1,42,43,44,SNAPSHOT[0],transfer.LIMIT-1)):
  for j,gs in enumerate((0,1,42,43,44,SNAPSHOT[1],transfer.LIMIT-1)):
   label=f"pair-{i}-{j}";before=transfer.fixture(seed,label,bases=(SNAPSHOT[:2],(fs,gs)))
   status,ready=add(label+"-initialize","initialize",before);assert status==0
   status,seen=add(label+"-observe","observe",ready,previous=label+"-initialize");assert status==0
   if i==0 and j==0:captured=seen
   status,restored=add(label+"-restore","restore",seen,previous=label+"-observe")
   expected=0 if fs not in (42,43,44) and gs not in (42,43,44) else ((1<<32) if (fs==43 or fs not in (42,43,44) and gs==43) else -116&MASK)
   assert status==expected
   add(label+"-restore-reentry","restore",restored,previous=label+"-restore")
   add(label+"-observe-before-activation","observe",restored)
   if not status:
    data=list(restored);data[1]=transfer.witness_for(restored,1,word(restored[4],64));data=tuple(data)
    status,_=add(label+"-activate-synthetic","activate",data,previous=label+"-restore");assert status==0
 assert captured is not None
 for argument,size in enumerate(sizes("restore")):
  for length in (0,size-1,size+1):
   shape=list(sizes("restore"));shape[argument]=length;add(f"shape-{argument}-{length}","restore",captured,shape)
 for at,values in ((0,(0,)),(8,(1,)),(16,(0,1,3,4,5,6,9)),(32,(2,)),(40,(0,2))):
  for value in values:add(f"state-{at}-{value}","restore",transfer.alter(captured,4,at,value))
 for index in (2,3):
  for at in (8,16,24,32,40,48,280,288,296,304,312,320,328,336,344,352,360,576,584,1248,1256):
   add(f"owner-{index}-{at}","restore",transfer.alter(captured,index,at,word(captured[index],at)^1))
  for phase in (1,3):add(f"unsettled-{index}-{phase}","restore",transfer.alter(captured,index,280,phase))
 # Entry cache matches the witness but the fresh original snapshot double differs.
 for at in (336,344):
  changed=transfer.alter(captured,2,at,word(captured[2],at)^0x1000)
  changed=transfer.alter(changed,4,288+(at-336),word(changed[2],at))
  status,failed=add(f"fresh-snapshot-drift-{at}","restore",changed)
  assert status==(-116&MASK) and word(failed[4],56)==0 and word(failed[4],16)==9
 # Exact old APPLIED bytes may exist before preparation; current preparation clears them.
 for at in (416,544):
  changed=list(captured);changed[4]=replace(changed[4],at,packed(1,2,4098,0xc0000100,123,*SNAPSHOT,ACTIVE_GS,123,SNAPSHOT[1],0,0,ACTIVE_GS,0))
  add(f"prior-receipt-{at}","restore",tuple(changed))
 assert len({r["name"] for r in rows})==len(rows)
 return rows
