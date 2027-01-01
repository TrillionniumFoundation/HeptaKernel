#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent whole-record oracle for the HPET/CPU transaction.

Imports only the independent provider integer models, never any author,
compiler, HIA parser, build support or native implementation.
"""
from __future__ import annotations
import struct
import hpet_clock_domain_v1_oracle as clock
import task_cpu_intervals_v1_oracle as cpu
MAX=(1<<64)-1
SIZES={"step":(64,112,448)}
PARAMETERS={"step":("readbuf","readbuf","mutbuf")}
SCRATCH=bytes((37+19*i)&255 for i in range(320))
pack=cpu.pack
words=cpu.words
changed=cpu.changed

def packet(sample,state,phase=None,revision=None):
 w=words(state)
 return sample+pack([1,w[2],w[3],w[4] if revision is None else revision,w[5] if phase is None else phase,0])

def base(*,now=165,phase=0,target=1,revision=9):
 state=cpu.owner(phase=phase,revision=revision)
 sample=clock.sample(now,0,1000000,count=9)
 domain=clock.domain(sample,words(state)[12])
 return domain,packet(sample,state,target),state+SCRATCH

def predict(name,roots,declared=None,*,control_role=None,forced_success_status=0):
 assert name=="step" and len(roots)==3
 roots=tuple(roots);declared=tuple(map(len,roots)) if declared is None else tuple(declared)
 if declared!=SIZES[name]:return 1,roots
 assert tuple(map(len,roots))==SIZES[name]
 domain,request,before=roots
 work=bytearray(before)
 status,clock_after=clock.predict("sample",(domain,request[:64],before[128:256]))
 work[128:256]=clock_after[2]
 if status:return status,(domain,request,bytes(work))
 if control_role=="clock":
  assert 0<forced_success_status<=MAX
  return forced_success_status,(domain,request,bytes(work))
 work[320:448]=before[:128]
 q=words(request[64:]);clock_value=words(work[200:232])
 update=pack(q[:4]+clock_value[:2]+q[4:])
 work[256:320]=update
 status,cpu_after=cpu.predict("update",(update,bytes(work[320:448])))
 work[320:448]=cpu_after[1]
 if status:return status,(domain,request,bytes(work))
 if control_role=="cpu":
  assert 0<forced_success_status<=MAX
  return forced_success_status,(domain,request,bytes(work))
 work[:128]=work[320:448]
 return 0,(domain,request,bytes(work))

def cases():
 result=[]
 def add(label,roots,declared=None):
  declared=SIZES['step'] if declared is None else tuple(declared)
  status,after=predict('step',roots,declared)
  if status:assert after[2][:128]==roots[2][:128]
  assert after[:2]==tuple(roots[:2])
  result.append(dict(label=label,entry='step',roots=tuple(roots),declared=declared,status=status))
 add('basic-kernel-user',base())
 for i,size in enumerate(SIZES['step']):
  for wrong in (0,1,size-1,size+1,(1<<32)+size,MAX):
   declared=list(SIZES['step']);declared[i]=wrong
   add(f'shape-{i}-{wrong}',base(),declared)
 # Adapt original CPU cases using a one-nanosecond numerical HPET period.
 # The original CPU request is generated independently and only its time and
 # clock fields are transported through the immutable clock provider here.
 for case in cpu.cases():
  if case['entry']!='update' or tuple(case['declared'])!=cpu.SIZES['update']:continue
  request,state=case['roots'];q=words(request)
  sample=clock.sample(q[5],0,1000000,count=MAX)
  domain=clock.domain(sample,q[4] or 1)
  transported=sample+pack(q[:4]+q[6:])
  add('cpu-'+case['label'],(domain,transported,state+SCRATCH))
 # Clock failures and floor/overflow boundaries precede CPU validation.
 for case in clock.cases():
  if case['entry']!='sample' or tuple(case['declared'])!=clock.SIZES['sample']:continue
  domain,sample,_=case['roots']
  clock_id=words(domain)[2] or 1
  state=cpu.owner(phase=0,epoch=0,last=0,buckets=(0,0,0,0),revision=1,clock=clock_id)
  add('clock-'+case['label'],(domain,packet(sample,state,1),state+SCRATCH))
 domain,request,work=base()
 add('invalid-domain-before-invalid-CPU',(bytes(64),request,bytes(128)+SCRATCH))
 add('invalid-sample-before-invalid-packet',(domain,bytes(64)+bytes(48),work))
 add('invalid-version-after-successful-conversion',(domain,changed(request,8,0),work))
 add('invalid-reserved-after-successful-conversion',(domain,changed(request,13,1<<32),work))
 assert len({row['label'] for row in result})==len(result)
 assert {0,1,4,5,6,7,8,9,10,11,12}<={row['status'] for row in result}
 return result

def histories():
 plans=[]
 def plan(name,period,state,events,epoch=(1<<63)+317):
  initial_sample=clock.sample(epoch,epoch,period,count=1)
  domain=clock.domain(initial_sample,words(state)[12])
  initial=dict(domain=domain,packet=packet(initial_sample,state),workspace=state+SCRATCH)
  retained=dict(initial);steps=[];previous=None
  for label,cycles,count,phase,kind in events:
   sample=clock.sample(epoch+cycles,epoch,period,count=count)
   if kind=='previous':
    assert previous is not None
    incoming=previous
   else:
    incoming=packet(sample,retained['workspace'][:128],phase)
    if kind=='stale':incoming=changed(incoming,11,words(incoming)[11]-1)
   updates={'packet':incoming};retained.update(updates)
   used=('domain','packet','workspace')
   code,after=predict('step',tuple(retained[key] for key in used))
   if label.startswith('refuse-'):assert code!=0,(label,code)
   else:assert code==0,(label,code)
   for key,raw in zip(used,after):retained[key]=raw
   steps.append((label,'step',used,updates));previous=incoming
  plans.append(dict(name=name,initial=initial,steps=steps,final_roots={k:retained[k] for k in ('domain','workspace')}))
 state=cpu.owner(phase=0,epoch=0,last=0,buckets=(0,0,0,0),revision=1)
 plan('fractional-floor-real-retained-owner',333333,state,[
  ('enter-user-equal-ns',1,2,1,'fresh'),('same-sample-fresh-revision',1,2,1,'fresh'),
  ('refuse-same-packet-stale-revision',1,2,1,'previous'),
  ('enter-user-irq',5,8,3,'fresh'),('older-cycle-and-count-same-floor',4,3,3,'fresh'),
  ('return-user',6,9,1,'fresh'),('refuse-backwards-ns',0,1,1,'fresh'),
  ('enter-kernel',9,10,0,'fresh'),('leave-cpu',12,11,4,'fresh'),
  ('resume-kernel',15,12,0,'fresh'),('exit',18,13,5,'fresh'),
  ('refuse-after-exit',19,14,0,'fresh')])
 state=cpu.owner(phase=0,epoch=0,last=MAX-1,buckets=(0,MAX-1,0,0),revision=MAX-1,clock=MAX)
 plan('upper-bound-supplied-state',1000000,state,[
  ('last-revision-to-maximum',MAX,MAX,0,'fresh'),
  ('refuse-exhausted-revision',MAX,MAX,0,'fresh')],epoch=0)
 return plans

def controls():
 result=[]
 for name,role,status in (
  ('clock-high-zero','clock',1<<32),('clock-high-seven','clock',(1<<32)+7),
  ('cpu-high-zero','cpu',1<<32),('cpu-high-stale','cpu',(1<<32)+8)):
  roots=base();code,after=predict('step',roots,control_role=role,forced_success_status=status)
  assert code==status and after[2][:128]==roots[2][:128]
  assert after[2][128:256]!=roots[2][128:256]
  if role=='cpu':assert after[2][320:448]!=roots[2][:128]
  result.append(dict(name=name,control_role=role,forced_success_status=status,roots=roots,declared=SIZES['step']))
 return result

if __name__=='__main__':
 import json
 print(json.dumps(dict(status='ORACLE_PASS',cases=len(cases()),histories=len(histories()),controls=len(controls()),native_calls=0)))
