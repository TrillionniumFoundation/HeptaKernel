#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model for the bounded directory copyout transaction.

No new HIA author, source walker, native library or guest supplies expected
bytes. Existing independent directory/field/usercopy interval models provide
provider behavior. Physical memory here is only a dictionary of byte strings;
model checks are not privileged execution or exact Linux fault-footprint proof.
The recorded stores describe logical byte values, not the privileged terminal's
masked 32-bit access footprint; complete surrounding page values are preserved.
"""
from __future__ import annotations
import struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('copyout reference requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests')]
import ext2_dir_owned_enumeration_reference as enumeration
import ext2_dir_owned_field_plan_reference as fields
import test_disk_init_usercopy_plan as usercopy

MASK=(1<<64)-1
RAW_BYTES,SYSTEM_BYTES,OWNER_BYTES=160,122880,1336192
SAVED,ADAPTER,PROCESS=79136,79264,79280
REQUEST,PLAN,STAGE=79448,79512,66016
FIELD_PLAN,CONTROL,RAW_SNAPSHOT=80000,80320,80448
CONTROL_BYTES,FIELD_PLAN_BYTES=128,320
MAGIC=int.from_bytes(b'DIRCPY01','little')
COMPLETE,NEED_PROBE,NEED_REPLAY,STOP=0,1,2,3
WAIT_PROBE,COPYING,WAIT_REPLAY,DONE,FATAL=1,2,3,4,5
BEGIN,COPY='native_ext2_dir_owned_count_budget_begin','native_ext2_dir_owned_count_budget_copy'
CONTROL_FIELDS=dict(magic=0,version=8,phase=16,sequence=24,completed_bytes=32,completed_records=40,
 record_index=48,last_record_start=56,linux_result=64,fatal_reason=72,field_index=80,
 last_operation=88,copy_fault=96,record_start=104)
RAW_NAMES=('r15','r14','r13','r12','r11','r10','r9','r8','rbp','rdi','rsi','rdx','rcx','rbx','rax','rip','cs','flags','rsp','ss')
SAVED_NAMES=('rax','rbx','rbp','rdi','rsi','rdx','r8','r9','r10','r12','r13','r14','r15','rcx','r11','rsp')
FIELD_NAMES=('previous_d_off','d_ino','d_reclen','d_type','name_NUL','name_body')
get,put=enumeration.get,enumeration.put

def unsigned(value):return value&MASK

def effective_budget(raw_count):
 signed=struct.unpack("<i",struct.pack("<I",raw_count&0xffffffff))[0]
 return max(0,min(4096,signed))

def words(*values):return struct.pack('<'+'Q'*len(values),*(unsigned(value) for value in values))

def control_get(system,name):return get(system,CONTROL+CONTROL_FIELDS[name])

def control_put(system,**values):
 for name,value in values.items():put(system,CONTROL+CONTROL_FIELDS[name],value)

def raw_frame(number=217,descriptor=0,address=0x40004080,count=4096,changes=None):
 registers={name:((i+1)*0x1020304050607081)&MASK for i,name in enumerate(RAW_NAMES)}
 registers.update(rax=number,rdi=descriptor,rsi=address,rdx=count,rip=0x40000180,rsp=0x40002ff0,cs=0x43,ss=0x3b,flags=0x202)
 registers.update(rcx=registers['rip'],r11=registers['flags']);registers.update(changes or {})
 return words(*(registers[name] for name in RAW_NAMES))

def saved_frame(raw):
 registers=dict(zip(RAW_NAMES,struct.unpack('<20Q',raw),strict=True))
 return words(*(registers[name] for name in SAVED_NAMES))

def admitted_frame(raw):
 if len(raw)!=RAW_BYTES:return False
 r=dict(zip(RAW_NAMES,struct.unpack('<20Q',raw),strict=True))
 return (r['cs']==0x43 and r['ss']==0x3b and 4096<=r['rip']<1<<47 and 4096<=r['rsp']<1<<47
  and r['flags']&514==514 and r['flags']&2428887==r['flags'] and r['rcx']==r['rip'] and r['r11']==r['flags'])

def control_phase(system):
 raw=system[CONTROL:CONTROL+CONTROL_BYTES]
 if raw==bytes(CONTROL_BYTES):return 'FRESH'
 if (len(raw)!=CONTROL_BYTES or get(raw)!=MAGIC or get(raw,8)!=1 or get(raw,24)==0
  or get(raw,16) not in (WAIT_PROBE,COPYING,WAIT_REPLAY,DONE,FATAL) or any(raw[112:128])):return 'INVALID'
 return get(raw,16)

def begin(raw,system,owner):
 """Return (action, complete raw, complete system, complete directory owner)."""
 def refused(code):return unsigned(code),raw,system,owner
 if (len(raw),len(system),len(owner))!=(RAW_BYTES,SYSTEM_BYTES,OWNER_BYTES):return refused(-22)
 if get(raw,112)&0xffffffff!=217:return refused(-22)
 if any(system[PROCESS:PROCESS+32]):return refused(-16)
 phase=control_phase(system)
 if phase=='INVALID':return refused(-22)
 if phase not in ('FRESH',DONE):return refused(-16)
 enum_phase=enumeration.protocol(owner)
 if enum_phase=='INVALID':return refused(-22)
 if enum_phase not in ('FRESH',enumeration.DONE):return refused(-16)
 sequence=0 if enum_phase=='FRESH' else enumeration.pget(owner,'sequence')
 if phase==DONE and (enum_phase!=enumeration.DONE or control_get(system,'sequence')!=sequence):return refused(-22)
 if sequence==MASK:return refused(-75)
 if not admitted_frame(raw):return refused(-22)
 captured=saved_frame(raw);after_system,after_owner=bytearray(system),bytearray(owner)
 after_system[SAVED:SAVED+128]=captured;after_system[CONTROL:CONTROL+CONTROL_BYTES]=bytes(CONTROL_BYTES)
 control_put(after_system,magic=MAGIC,version=1,phase=WAIT_PROBE,sequence=sequence+1)
 after_system[RAW_SNAPSHOT:RAW_SNAPSHOT+RAW_BYTES]=raw;after_owner[:128]=captured;put(after_owner,0,217);put(after_owner,40,effective_budget(get(raw,88)))
 return NEED_PROBE,raw,bytes(after_system),bytes(after_owner)

def pattern(address,size,salt=0):
 """Same address-derived fixture values, independently specified, including guards."""
 return bytes(((p*37)^(p>>7)^(p>>13)^salt)&255 for p in range(address,address+size))

def physical_pages(owners,salt=0):
 state=usercopy.owner_model(owners);assert state is not None
 pages=sorted(set(state['initial'])|{page for page in state['anonymous'] if page})
 return {page:pattern(page,4096,salt) for page in pages}

def apply_plan(plan,stage,memory,*,copy_bytes=None):
 """Apply only independently admitted plan bytes to complete physical pages."""
 magic,version,direction,address,count,prefix,segments,generation=struct.unpack_from('<8Q',plan)
 assert magic==int.from_bytes(b'HKUCP001','little') and version==1 and direction==1
 assert 0<=prefix<=count<=4096 and segments<=2
 amount=prefix if copy_bytes is None else copy_bytes
 assert 0<=amount<=prefix
 result={page:bytearray(payload) for page,payload in memory.items()};stores=[];written=0
 for index in range(segments):
  virtual,physical,offset,length,source,kind,slot,expected=struct.unpack_from('<8Q',plan,64+index*64)
  assert physical%4096==0 and physical in result and len(result[physical])==4096
  assert source==written and offset+length<=4096 and length>0
  n=min(length,max(0,amount-source))
  if n:
   result[physical][offset:offset+n]=stage[source:source+n]
   stores.append(dict(virtual=virtual+offset,physical=physical+offset,bytes=n,payload=stage[source:source+n]))
  written+=length
 assert written==prefix
 return {page:bytes(payload) for page,payload in result.items()},stores

def plan_request(address,length):return words(int.from_bytes(b'HKUCQ001','little'),1,1,address,length,0,0,0)

def read_virtual(owners,memory,address,length):
 """Read a fully admitted region through the independent to-user interval model."""
 reply=usercopy.model(plan_request(address,length),owners,bytes(192))
 if reply['status'] or reply['prefix']!=length:raise ValueError('Region is not fully writable in the fixture')
 return b''.join(memory[physical][offset:offset+amount] for virtual,physical,offset,amount,source,kind,index,flags in reply['segments'])

def _backup_binding(owner,system):
 index=enumeration.pget(owner,'ofd_index');selected,cursor,generation=enumeration.selected(owner)
 if index==MASK:
  return selected==MASK and enumeration.pget(owner,'original_cursor')==enumeration.pget(owner,'original_generation')==0
 if not 0<=index<8 or selected!=index:return False
 descriptor=get(owner,24)&0xffffffff
 if descriptor>=8:return False
 backup=system[enumeration.BACKUP:enumeration.BACKUP+enumeration.AUTHORITY_BYTES]
 if get(backup,enumeration.fd.STATE-enumeration.AUTHORITY+descriptor*32+8)!=index+1:return False
 at=enumeration.fd.STATE+384+index*48-enumeration.AUTHORITY
 return (get(backup,at)==enumeration.pget(owner,'original_generation')
  and get(backup,at+16)==enumeration.pget(owner,'original_cursor'))

def _authority(owner,system,cursor,transition):
 if not _backup_binding(owner,system):return False
 old=enumeration.pget(owner,'original_cursor');generation=enumeration.pget(owner,'original_generation')
 changed=transition and cursor!=old
 if changed and generation==MASK:return False
 expected=bytearray(system[enumeration.BACKUP:enumeration.BACKUP+enumeration.AUTHORITY_BYTES])
 if transition:
  index=enumeration.pget(owner,'ofd_index');next_generation=generation+int(changed)
  for at in (enumeration.fd.STATE+384+index*48,enumeration.fd.MIRROR+384+index*48,enumeration.fd.ROWS+index*64+8):
   put(expected,at-enumeration.AUTHORITY,next_generation)
  for at in (enumeration.fd.STATE+384+index*48+16,enumeration.fd.MIRROR+384+index*48+16):put(expected,at-enumeration.AUTHORITY,cursor)
 return owner[enumeration.AUTHORITY:enumeration.AUTHORITY+enumeration.AUTHORITY_BYTES]==expected

def candidate(owner):
 """Independent admission of the complete published candidate, without an author."""
 index=enumeration.pget(owner,'ofd_index');total=enumeration.pget(owner,'candidate_result')
 count=enumeration.pget(owner,'emitted_record_count');first=enumeration.pget(owner,'first_live_cursor')
 if not(0<=index<8 and 0<total<=4096 and 1<=count<=64):return None
 row=enumeration.fd.ROWS+index*64;size=get(owner,row+32)
 old=enumeration.pget(owner,'original_cursor');cursor=enumeration.pget(owner,'candidate_cursor')
 generation=enumeration.pget(owner,'original_generation');changed=cursor!=old
 if not(get(owner,row)==2 and 1024<=size<=1048576 and size%1024==0 and enumeration.selected(owner)[0]==index
  and get(owner)==217 and get(owner,40)==enumeration.pget(owner,'raw_original_count')
  and total<=(get(owner,40)&0xffffffff) and count==get(owner,enumeration.COORD+96)
  and count<=get(owner,enumeration.COORD+80)<=64 and old<size and first<size
  and cursor==get(owner,enumeration.COORD+8)==get(owner,enumeration.COORD+104)
  and (not changed or generation<MASK) and enumeration.pget(owner,'candidate_generation')==generation+int(changed)):return None
 at=old
 while at<size:
  if at+8>size:return None
  start=enumeration.COORD+128+at;inode,length=struct.unpack_from('<IH',owner,start)
  if length<12 or length%4 or at+length>size:return None
  if inode:break
  at+=length
 if at>=size or at!=first:return None
 request=bytearray(320);put(request,0,0,total,count,first,0,0,0,0)
 stage=owner[enumeration.STAGE:enumeration.STAGE+4096];slots=owner[enumeration.SLOTS:enumeration.SLOTS+264192]
 status,plan=fields.oracle(stage,slots,bytes(request))
 if status:return None
 records=[];position=0
 for i in range(count):
  inode,cookie,length,dtype,reserved=struct.unpack_from('<QQIIQ',slots,i*4128)
  reclen=(length+27)//8*8
  if cookie>size:return None
  records.append(dict(position=position,reclen=reclen,length=length,cookie=cookie,inode=inode,dtype=dtype,
   name=slots[i*4128+32:i*4128+32+length]));position+=reclen
 if position!=total or records[-1]['cookie']!=cursor:return None
 return records

def _binding(raw,system,owner):
 if raw!=system[RAW_SNAPSHOT:RAW_SNAPSHOT+160] or saved_frame(raw)!=system[SAVED:SAVED+128]:return False
 wanted=bytearray(saved_frame(raw));put(wanted,0,217);put(wanted,40,effective_budget(get(raw,88)))
 if owner[:128]!=wanted or owner[:128]!=owner[enumeration.PROTOCOL+192:enumeration.PROTOCOL+320]:return False
 phase=enumeration.protocol(owner)
 return phase not in ('INVALID','FRESH') and enumeration.pget(owner,'sequence')==control_get(system,'sequence')

def _pending(owner,system):
 total=enumeration.pget(owner,'candidate_result');count=enumeration.pget(owner,'emitted_record_count')
 k,n,index,last,fault,field,start=(control_get(system,name) for name in
  ('completed_bytes','completed_records','record_index','last_record_start','copy_fault','field_index','record_start'))
 if not(0<total<=4096 and 1<=count<=64 and k<=total and n<=count and index==n and fault in (0,1)
  and k%8==0 and last%8==0 and control_get(system,'linux_result')==control_get(system,'fatal_reason')==0):return False
 if n==0:
  if k or last:return False
 elif not(last<k and 24<=k-last<=280):return False
 if fault==0:
  if not(k==total and n==count and field==6 and start==last):return False
 elif not(k<total and n<count and field<=5 and start==k):return False
 return enumeration.pget(owner,'completed_bytes')==k and enumeration.pget(owner,'copy_fault')==fault

def _committed(owner,system):
 k=control_get(system,'completed_bytes');n=control_get(system,'completed_records');last=control_get(system,'last_record_start')
 cursor=enumeration.pget(owner,'replay_cursor')
 if not(enumeration.pget(owner,'fatal_reason')==0 and enumeration.pget(owner,'linux_result')==unsigned(k if k else -14)
  and enumeration.pget(owner,'replay_result')==unsigned(k if k else -22)
  and enumeration.pget(owner,'expected_cursor')==cursor and enumeration.pget(owner,'raw_original_count')==get(owner,40)
  and _authority(owner,system,cursor,True)):return False
 position=0;previous=0
 for i in range(n):
  if position+24>k:return False
  length=struct.unpack_from('<H',owner,enumeration.STAGE+position+16)[0]
  if length<24 or length>280 or length%8 or position+length>k:return False
  previous=position;position+=length
 if position!=k or (n and previous!=last):return False
 return cursor==(get(owner,enumeration.SLOTS+(n-1)*4128+8) if n else enumeration.pget(owner,'first_live_cursor'))

def _override(overrides,record,field,provider):
 matched=[row for row in overrides if row['record']==record and row['field']==field and row['provider']==provider]
 assert len(matched)<=1
 if matched:
  assert matched[0].get('injected_control') is True and matched[0].get('label')
  return matched[0]
 return None

def _short_plan(plan,prefix):
 """Explicit injected plan-prefix control; never a natural stable-mapping claim."""
 result=bytearray(plan[:64])+bytearray(128);original=get(plan,40)
 assert 0<=prefix<=original
 packed=[]
 for i in range(get(plan,48)):
  row=list(struct.unpack_from('<8Q',plan,64+64*i))
  amount=min(row[3],max(0,prefix-row[4]))
  if amount:row[3]=amount;packed.append(row)
 put(result,40,prefix,len(packed))
 for i,row in enumerate(packed):put(result,64+64*i,*row)
 return bytes(result)

def _transfer(system,memory,address,payload,scalar,record,field,overrides):
 """Return classification, pages, event list, diagnostic, fatal reason."""
 assert 0<len(payload)<=4096
 system[STAGE:STAGE+len(payload)]=payload
 request=plan_request(address,len(payload));system[REQUEST:REQUEST+64]=request
 prior=bytes(system[PLAN:PLAN+192]);reply=usercopy.model(request,bytes(system[:65600]),prior)
 injected=_override(overrides,record,field,'planner');label=None
 if injected:
  label=injected['label']
  if 'status' in injected:reply=dict(status=unsigned(injected['status']),output=prior)
  elif 'prefix' in injected:
   assert reply['status']==0;reply=dict(reply,output=_short_plan(reply['output'],injected['prefix']),prefix=injected['prefix'])
  else:raise ValueError('Unknown explicit planner control')
 system[PLAN:PLAN+192]=reply['output'];status=reply['status'];control_put(system,last_operation=status)
 events=[dict(operation='planner',record=record,field=field,address=address,count=len(payload),status=status,
              plan=reply['output'],injected_control=label)]
 if status==unsigned(-14):return 'FAULT',memory,events,status,0
 if status:return 'FATAL',memory,events,status,3
 prefix=get(reply['output'],40)
 if prefix>len(payload):return 'FATAL',memory,events,prefix,5
 if prefix==0 or scalar and prefix<len(payload):return 'FAULT',memory,events,0,0
 terminal=_override(overrides,record,field,'terminal');terminal_label=terminal['label'] if terminal else None
 if terminal and terminal.get('refusal') is not None:
  returned=unsigned(terminal['refusal']);after=memory;stores=[]
 else:
  after,stores=apply_plan(reply['output'],bytes(system[STAGE:STAGE+4096]),memory)
  returned=prefix if terminal is None else unsigned(terminal['return_after_copy'])
 control_put(system,last_operation=returned)
 events.append(dict(operation='terminal',record=record,field=field,address=address,count=len(payload),planned_prefix=prefix,
  returned=returned,stores=stores,injected_control=terminal_label))
 if returned>4096:return 'FATAL',after,events,returned,4
 if returned!=prefix:return 'FATAL',after,events,returned,5
 return ('OK' if prefix==len(payload) else 'FAULT'),after,events,returned,0


def copy(raw,system,owner,memory,*,overrides=()):
 """Return action/raw/system/owner/physical-pages/ordered operation observations.

Overrides are explicitly labelled artificial provider controls. They are not
arguments accepted by production HIA and do not describe naturally reachable
faults under the stable mapping premise.
"""
 def refused(status):return unsigned(status),raw,system,owner,dict(memory),[]
 if (len(raw),len(system),len(owner))!=(RAW_BYTES,SYSTEM_BYTES,OWNER_BYTES):return refused(-22)
 if any(system[PROCESS:PROCESS+32]):return refused(-16)
 phase=control_phase(system)
 if phase=='INVALID' or phase=='FRESH':return refused(-22)
 if phase not in (WAIT_PROBE,WAIT_REPLAY):return refused(-16)
 if not _binding(raw,system,owner):return refused(-22)
 enum_phase=enumeration.protocol(owner);s=bytearray(system);o=bytearray(owner);pages=dict(memory);events=[]
 def result(action):return action,raw,bytes(s),bytes(o),pages,events
 def fatal(reason,status):
  control_put(s,phase=FATAL,linux_result=-5,fatal_reason=reason,last_operation=status)
  return result(STOP)
 def publish(value):
  s[ADAPTER:ADAPTER+16]=words(1,value)
  injected=_override(overrides,control_get(s,'completed_records'),'publication','adapter')
  status=unsigned(injected['status']) if injected else 0
  events.append(dict(operation='publication',result=unsigned(value),adapter_status=status,
   injected_control=injected['label'] if injected else None))
  if status:return fatal(7,status)
  published=bytearray(raw);put(published,112,value);control_put(s,phase=DONE,linux_result=value)
  return COMPLETE,bytes(published),bytes(s),bytes(o),pages,events
 def finish_copy(fault):
  completed=control_get(s,'completed_bytes');control_put(s,phase=WAIT_REPLAY,copy_fault=int(fault))
  enumeration.pput(o,completed_bytes=completed,copy_fault=int(fault))
  return result(NEED_REPLAY)
 if enum_phase==enumeration.FATAL:return fatal(1,enumeration.pget(owner,'linux_result'))
 if phase==WAIT_REPLAY:
  if enum_phase!=enumeration.DONE:return refused(-16)
  if not _pending(owner,system) or not _committed(owner,system):return fatal(6,-5)
  completed=control_get(s,'completed_bytes')
  if not completed:return publish(-14)
  base=get(raw,80);last=control_get(s,'last_record_start')
  if base>=1<<47 or base+last+16>1<<47:return publish(-14)
  control_put(s,phase=COPYING)
  classification,pages,observed,status,reason=_transfer(s,pages,base+last+8,
   words(enumeration.pget(owner,'replay_cursor')),True,control_get(s,'completed_records')-1,'final_d_off',overrides)
  events.extend(observed)
  if classification=='FATAL':return fatal(reason,status)
  return publish(completed if classification=='OK' else -14)
 if any(control_get(system,name) for name in CONTROL_FIELDS if name not in ('magic','version','phase','sequence')):return refused(-22)
 if enum_phase==enumeration.DONE:
  candidate_result=enumeration.pget(owner,'candidate_result')
  if candidate_result and candidate_result<1<<63:return refused(-22)
  index=enumeration.pget(owner,'ofd_index')
  cursor,generation=enumeration.at_index(owner,index)
  if (enumeration.pget(owner,'linux_result')!=candidate_result
   or any(enumeration.pget(owner,name) for name in ('completed_bytes','copy_fault','expected_cursor','replay_result',
    'replay_cursor','fatal_reason','emitted_record_count','first_live_cursor'))
   or enumeration.pget(owner,'raw_original_count')!=get(owner,40)
   or (cursor,generation)!=(enumeration.pget(owner,'candidate_cursor'),enumeration.pget(owner,'candidate_generation'))
   or not _authority(owner,system,cursor,index!=MASK)):return refused(-22)
  return publish(candidate_result)
 if enum_phase!=enumeration.READY:return refused(-16)
 records=candidate(owner)
 if (records is None or any(enumeration.pget(owner,name) for name in ('completed_bytes','copy_fault','expected_cursor',
  'replay_result','replay_cursor','linux_result','fatal_reason')) or not _authority(owner,system,enumeration.pget(owner,'original_cursor'),False)
  or enumeration.selected(owner)[1:]!=(enumeration.pget(owner,'original_cursor'),enumeration.pget(owner,'original_generation'))):return refused(-22)
 control_put(s,phase=COPYING)
 for index,record in enumerate(records):
  completed=control_get(s,'completed_bytes');control_put(s,record_index=index,record_start=completed,field_index=0)
  request=bytearray(s[FIELD_PLAN:FIELD_PLAN+320]);put(request,0,index,enumeration.pget(owner,'candidate_result'),len(records),
   enumeration.pget(owner,'first_live_cursor'),get(raw,80),0,0,0)
  code,plan=fields.oracle(owner[enumeration.STAGE:enumeration.STAGE+4096],owner[enumeration.SLOTS:enumeration.SLOTS+264192],bytes(request))
  injected=_override(overrides,index,'field_plan','field_plan')
  if injected:code,plan=unsigned(injected['status']),bytes(request)
  s[FIELD_PLAN:FIELD_PLAN+320]=plan;control_put(s,last_operation=code)
  events.append(dict(operation='field_plan',record=index,status=code,plan=plan,injected_control=injected['label'] if injected else None))
  if code==unsigned(-14):return finish_copy(True)
  if code:return fatal(2,code)
  assert get(plan,64)==completed and get(plan,72)==record['reclen'] and get(plan,80)==record['length']
  for field_index,name in enumerate(FIELD_NAMES):
   control_put(s,field_index=field_index)
   address,length,kind,value=struct.unpack_from('<4Q',plan,128+32*field_index)
   if kind==0 and length<=8:payload=words(value)[:length]
   elif kind==1 and value+length<=4096:payload=owner[enumeration.STAGE+value:enumeration.STAGE+value+length]
   else:return fatal(2,-22)
   classification,pages,observed,status,reason=_transfer(s,pages,address,payload,field_index!=5,index,name,overrides)
   events.extend(observed)
   if classification=='FATAL':return fatal(reason,status)
   if classification=='FAULT':return finish_copy(True)
  control_put(s,completed_bytes=completed+record['reclen'],completed_records=index+1,record_index=index+1,
   last_record_start=completed,field_index=6)
 return finish_copy(False)

def owner_fixture(*,seed=17,anonymous_pages=0,readonly_anonymous=()):
 """Independent admitted frame pool starts beyond the disk image and FD owner."""
 rows=[(0x1801000+i*16*4096,8*4096,1,1) for i in range(16)]
 fixture=usercopy.coordinator.fixture(rows,seed=seed);context=bytearray(fixture['context'])
 put(context,128,get(context,64)+40960);put(context,144,get(context,64)+53312)
 initialized=usercopy.coordinator.model(fixture['pool']['work'],fixture['claim']['work'],bytes(context),'init')
 assert initialized['status']==0
 owners=usercopy.pack(initialized['context'],fixture['pool']['work'],fixture['claim']['work'])
 if anonymous_pages:
  owners=usercopy.transition(owners,usercopy.policy.admit(length=anonymous_pages*4096))
 for index in readonly_anonymous:
  owners=usercopy.transition(owners,usercopy.policy.admit(10,usercopy.ANON+index*4096,4096,prot=1))
 state=usercopy.owner_model(owners);assert state is not None
 assert all(0x1801000<=page<0x4000000 for page in tuple(state['initial'])+tuple(page for page in state['anonymous'] if page))
 return owners

def system_fixture(owners,*,salt=71):
 assert len(owners)==65600 and usercopy.owner_model(owners) is not None
 system=bytearray(enumeration.system(salt));system[:65600]=owners
 system[PROCESS:PROCESS+32]=bytes(32);system[CONTROL:CONTROL+128]=bytes(128)
 return bytes(system)

def initial_directory_owner(*,bindings=(),salt=173):
 return enumeration.with_protocol_zero(enumeration.fd.context(enumeration.fd.canonical(bindings),salt=salt))

def cases():
 """Inputs for actual future guest fixtures, never precomputed opened authority.

Each setup tuple is (entry: 0 init / 1 open / 2 dispatch, nr, fd, argument,
count). A guest must perform those actual original-owner calls. Frames are
supplied sequentially on the same retained allocations; only raw160 changes
between complete transactions. This generator executes no HIA or guest.
 The count4097 case uses an internal 4096-byte budget and reaches field planning.
 Full raw/saved counts remain bound; this is a bounded stage profile, not a
 whole-call equivalence claim for every large directory and count.
"""
 payload=enumeration.fd.coordinator.tombstone_payload();edge=0x40008000;base=0x40004080
 default=((0,0,0,0,0),(1,0,2,524288,0));dup=default+((2,32,0,0,0),)
 def spec(name,frames,*,data=payload,setup=default,classification='stable-mapping-fixture',coverage=()):
  return dict(name=name,payload=data,frames=list(frames),setup=list(setup),classification=classification,coverage=list(coverage))
 yield spec('complete-tombstone-batch',[raw_frame()],coverage=('six-field-order','full-result','trailing-tombstone','final-d-off'))
 yield spec('padding-only-unmapped',[raw_frame(address=edge-21,count=24)],coverage=('unmapped-padding-not-a-field',))
 yield spec('first-NUL-fault-before-body',[raw_frame(address=edge-20,count=24),raw_frame(address=base,count=24)],
  coverage=('NUL-before-body','zero-complete-records','first-live-commit','continuation'))
 yield spec('first-scalar-short-prefix',[raw_frame(address=edge-13,count=24)],coverage=('scalar-prefix-no-terminal','zero-user-stores'))
 yield spec('second-record-ino-fault',[raw_frame(address=edge-24)],coverage=('one-complete-record','partial-next-actor'))
 yield spec('second-record-NUL-fault',[raw_frame(address=edge-49)],coverage=('later-NUL-before-body','partial-second-header'))
 yield spec('third-record-NUL-fault',[raw_frame(address=edge-76)],coverage=('two-complete-records','filesystem-cookie-not-reclen'))
 yield spec('mapped-cross-page-fields',[raw_frame(address=0x40005000-13)],coverage=('two-owned-pages','full-scalar-plan'))
 yield spec('readonly-code-first-field',[raw_frame(address=0x40000080)],coverage=('zero-writable-prefix','no-terminal'))
 yield spec('bad-fd-before-invalid-pointer',[raw_frame(descriptor=7,address=MASK,count=MASK),raw_frame(count=24)],
  coverage=('EBADF-precedes-pointer-and-count','preserved-cursor'))
 yield spec('count-boundaries-before-pointer',[raw_frame(address=MASK,count=0),raw_frame(address=MASK,count=4097),raw_frame(count=24)],
  coverage=('zero-budget-no-copy','leading-tombstone-commit','large-positive-budget-reaches-field-plan'))
 yield spec('EOF-before-invalid-pointer',[raw_frame(),raw_frame(address=MASK,count=0),raw_frame(address=MASK,count=4096)],
  coverage=('EOF-no-user-access','unchanged-EOF-generation'))
 yield spec('shared-dup-cursor',[raw_frame(descriptor=0,count=24),raw_frame(descriptor=1,address=base+128,count=32),
  raw_frame(descriptor=0,address=base+256,count=24),raw_frame(descriptor=1,address=MASK,count=0)],setup=dup,
  coverage=('actual-dup-setup','shared-cursor','retained-authority','phase-reuse'))
 yield spec('high32-syscall-fd-count',[raw_frame(number=(0xfeed<<32)|217,descriptor=0x1234<<32,count=(0xa55a<<32)|24),
  raw_frame(number=(1<<63)|(1<<32)|217,descriptor=(0xbeef<<32)|1,address=base+128,count=(0x55aa<<32)|32)],setup=dup,
  coverage=('low32-selector','full64-saved-binding','low32-descriptor','low32-count'))
 embedded=enumeration.fd.coordinator.model.one_block(1024,[(0,b'',0),(11,b'a\0b',1),(2,b'\xff\xfe',2),(0,b'tail',0)])
 yield spec('embedded-NUL-and-nonutf8',[raw_frame()],data=embedded,coverage=('explicit-name-length','embedded-NUL','nonutf8'))
 invalid=enumeration.fd.coordinator.model.one_block(1024,[(0,b'',0),(11,b'/',1),(0,b'tail',0)])
 yield spec('invalid-first-name-before-pointer',[raw_frame(address=MASK,count=0)],data=invalid,coverage=('name-before-capacity','negative-result-no-copy'))
 later=enumeration.fd.coordinator.model.one_block(1024,[(0,b'',0),(11,b'valid',1),(11,b'/',1),(0,b'tail',0)])
 yield spec('later-invalid-name-and-continuation',[raw_frame(),raw_frame(address=MASK)],data=later,
  coverage=('resident-complete-prefix','next-negative-no-copy'))
 deleted=enumeration.fd.coordinator.model.one_block(1024,[(0,b'',0)])
 yield spec('tombstone-only-EOF',[raw_frame(address=MASK,count=0)],data=deleted,coverage=('EOF-tombstone-commit','no-copy'))
 refusals=[raw_frame(number=217|(1<<30)),raw_frame(changes={'cs':0x33}),raw_frame(changes={'ss':0x2b}),
  raw_frame(changes={'flags':2,'r11':2}),raw_frame(changes={'rip':4095,'rcx':4095}),raw_frame(changes={'rsp':4095}),raw_frame(count=24)]
 yield spec('entry-refusals-then-valid',refusals,classification='explicit-entry-refusal-controls',
  coverage=('x32-selector-significant','CS','SS','RFLAGS','RIP','RSP','all-roots-preserved-on-refusal'))

def injected_control_cases():
 """Oracle controls only; separate provider mutation is needed to execute them.

A <=255-byte name spans at most two pages. Once its preceding scalar fields
and trailing NUL have succeeded under stable page permissions, a natural body
prefix fault is not manufactured here. A last-record d_off field also cannot
lose a previously admitted mapping under the stable exclusive profile.
"""
 base=dict(name='control',payload=enumeration.fd.coordinator.tombstone_payload(),frames=[raw_frame(count=24)],
  setup=[(0,0,0,0,0),(1,0,2,524288,0)],classification='injected-provider-control',coverage=[])
 controls=[
  ('name-body-short-prefix',dict(record=0,field='name_body',provider='planner',prefix=0)),
  ('final-store-EFAULT',dict(record=0,field='final_d_off',provider='planner',status=-14)),
  ('final-scalar-short-prefix',dict(record=0,field='final_d_off',provider='planner',prefix=4)),
  ('internal-copy-planner-EIO',dict(record=0,field='d_reclen',provider='planner',status=-5)),
  ('internal-terminal-EBUSY',dict(record=0,field='d_type',provider='terminal',refusal=-16)),
  ('internal-terminal-EFAULT-is-fatal',dict(record=0,field='d_type',provider='terminal',refusal=-14)),
  ('internal-terminal-count-after-copy',dict(record=0,field='d_ino',provider='terminal',return_after_copy=7)),
  ('internal-final-planner-EINVAL',dict(record=0,field='final_d_off',provider='planner',status=-22)),
  ('internal-final-terminal-EIO',dict(record=0,field='final_d_off',provider='terminal',refusal=-5)),
  ('internal-field-planner-EIO',dict(record=0,field='field_plan',provider='field_plan',status=-5)),
  ('internal-final-adapter',dict(record=1,field='publication',provider='adapter',status=1))]
 for name,override in controls:
  row=dict(base,name=name);row['overrides']=[dict(override,injected_control=True,label=name)];yield row
 long=enumeration.fd.coordinator.model.one_block(1024,[(0,b'',0),(11,b'abcdefgh',1),(0,b'tail',0)])
 row=dict(base,name='name-body-nonempty-prefix',payload=long,frames=[raw_frame(count=32)])
 row['overrides']=[dict(record=0,field='name_body',provider='planner',prefix=3,injected_control=True,label=row['name'])];yield row
 row=dict(base,name='internal-after-complete-prefix',frames=[raw_frame()])
 row['overrides']=[dict(record=1,field='d_reclen',provider='planner',status=-5,injected_control=True,label=row['name'])];yield row


def scenario(spec,*,owners=None):
 """Pure model composition; no guest/native execution is credited to this trace."""
 owners=owner_fixture() if owners is None else owners
 system=system_fixture(owners);owner=initial_directory_owner(bindings=spec.get('bindings',()))
 memory=physical_pages(owners);initial_pages=dict(memory);payload=spec['payload'];image=enumeration.fd.coordinator.with_payload(payload)
 trace=[];operations=[];transactions=[]
 for entry,nr,descriptor,argument,count in spec['setup']:
  owner=enumeration.fd.request(owner,nr,descriptor,argument,count)
  exported=(enumeration.fd.INIT,enumeration.fd.OPEN,enumeration.fd.DISPATCH)[entry]
  code,owner,stage=enumeration.fd.oracle(exported,image,owner,system[STAGE:STAGE+4096],linear_return=len(payload),linear_payload=payload)
  changed=bytearray(system);changed[STAGE:STAGE+4096]=stage;system=bytes(changed)
  trace.append(dict(entry=exported,action=code,oracle_only=True))
 for index,frame in enumerate(spec['frames']):
  raw=frame;before=(raw,system,owner,dict(memory));action,raw,system,owner=begin(raw,system,owner)
  trace.append(dict(entry=BEGIN,action=action,transaction=index,oracle_only=True))
  if action!=NEED_PROBE:
   assert (raw,system,owner,memory)==before
   transactions.append(dict(action=action,published=False,raw_result=get(raw,112),cursor=get(owner,enumeration.fd.STATE+384+16),events=[]))
   continue
  code,owner,system=enumeration.probe(image,owner,system,linear_return=len(payload),linear_payload=payload)
  trace.append(dict(entry=enumeration.PROBE,action=code,transaction=index,oracle_only=True))
  action,raw,system,owner,memory,events=copy(raw,system,owner,memory,overrides=spec.get('overrides',()))
  trace.append(dict(entry=COPY,action=action,transaction=index,oracle_only=True));observed=list(events)
  if action==NEED_REPLAY:
   code,owner,system=enumeration.replay(image,owner,system,linear_return=len(payload),linear_payload=payload)
   trace.append(dict(entry=enumeration.REPLAY,action=code,transaction=index,oracle_only=True))
   action,raw,system,owner,memory,events=copy(raw,system,owner,memory,overrides=spec.get('overrides',()))
   trace.append(dict(entry=COPY,action=action,transaction=index,oracle_only=True));observed.extend(events)
  operations.extend(observed)
  transactions.append(dict(action=action,published=action==COMPLETE,raw_result=get(raw,112),
   cursor=get(owner,enumeration.fd.STATE+384+16),generation=get(owner,enumeration.fd.STATE+384),
   completed_bytes=control_get(system,'completed_bytes'),completed_records=control_get(system,'completed_records'),
   copy_fault=control_get(system,'copy_fault'),fatal_reason=control_get(system,'fatal_reason'),events=observed))
  if action==STOP:break
 return dict(name=spec['name'],raw=raw,system=system,owner=owner,pages=memory,initial_pages=initial_pages,
  transactions=transactions,operations=operations,trace=trace,oracle_only=True,native_calls=0,guest_executions=0)

def source_paths():
 modules=(enumeration,enumeration.fd,enumeration.fd.coordinator,enumeration.fd.coordinator.linear,
  enumeration.fd.coordinator.model,fields,usercopy,usercopy.coordinator,usercopy.ownership,usercopy.policy)
 return sorted({Path(__file__).resolve(),*(Path(module.__file__).resolve() for module in modules)})

def _replay_stores(initial,operations):
 pages={key:bytearray(value) for key,value in initial.items()}
 for operation in operations:
  for store in operation.get('stores',()):
   address=store['physical'];page=address//4096*4096;offset=address-page
   assert page in pages and 0<store['bytes']<=4096-offset and len(store['payload'])==store['bytes']
   pages[page][offset:offset+store['bytes']]=store['payload']
 return {page:bytes(raw) for page,raw in pages.items()}

def protocol_checks(owners):
 """Isolated preserving and diagnostic controls, with no native call claims."""
 payload=enumeration.fd.coordinator.tombstone_payload();image=enumeration.fd.coordinator.with_payload(payload)
 owner=initial_directory_owner();system=system_fixture(owners);pages=physical_pages(owners)
 for exported,nr,descriptor,argument,count in ((enumeration.fd.INIT,0,0,0,0),(enumeration.fd.OPEN,0,2,524288,0)):
  owner=enumeration.fd.request(owner,nr,descriptor,argument,count)
  _,owner,stage=enumeration.fd.oracle(exported,image,owner,system[STAGE:STAGE+4096],linear_return=len(payload),linear_payload=payload)
  changed=bytearray(system);changed[STAGE:STAGE+4096]=stage;system=bytes(changed)
 initial_owner,initial_system=owner,system;raw=raw_frame()
 status,raw,system,owner=begin(raw,system,owner);assert status==NEED_PROBE
 status,owner,system=enumeration.probe(image,owner,system,linear_return=len(payload),linear_payload=payload);assert status==1
 ready=(raw,system,owner);checks=[]
 def preserving(name,entry,inputs,wanted):
  result=begin(*inputs) if entry==BEGIN else copy(*inputs,pages)[:4]
  assert result[0]==unsigned(wanted) and result[1:]==inputs,name
  checks.append(dict(name=name,action=unsigned(wanted),all_roots_preserved=True,oracle_only=True))
 preserving('begin-reentry-READY',BEGIN,ready,-16)
 for at,label in ((72,'raw-fd'),(80,'raw-pointer'),(88,'raw-count'),(112,'raw-syscall')):
  changed=bytearray(raw);changed[at]^=1
  preserving('READY-changed-'+label,COPY,(bytes(changed),system,owner),-22)
 for at,label,value in ((CONTROL+16,'wrong-control-phase',COPYING),(CONTROL+112,'reserved-control',1),
                       (SAVED+24,'saved-fd',get(system,SAVED+24)^1),(CONTROL+32,'nonzero-initial-progress',1)):
  changed=bytearray(system);put(changed,at,value)
  preserving('READY-'+label,COPY,(raw,bytes(changed),owner),-16 if label=='wrong-control-phase' else -22)
 changed=bytearray(owner);changed[40]^=1
 preserving('READY-changed-owner-request',COPY,(raw,system,bytes(changed)),-22)
 changed=bytearray(system);changed[enumeration.BACKUP]^=1
 preserving('READY-changed-backup',COPY,(raw,bytes(changed),owner),-22)
 changed=bytearray(system);changed[RAW_SNAPSHOT]^=1
 preserving('READY-changed-raw-snapshot',COPY,(raw,bytes(changed),owner),-22)
 for phase in (enumeration.PROBING,enumeration.REPLAYING):
  changed=bytearray(owner);enumeration.pput(changed,phase=phase)
  preserving('READY-enum-phase-'+str(phase),COPY,(raw,system,bytes(changed)),-16)
 changed=bytearray(initial_system);put(changed,PROCESS,1)
 preserving('begin-process-busy',BEGIN,(raw,bytes(changed),initial_owner),-16)
 preserving('begin-selector-before-process',BEGIN,(raw_frame(number=216),bytes(changed),initial_owner),-22)
 exhausted=bytearray(owner);enumeration.pput(exhausted,phase=enumeration.DONE,sequence=MASK)
 preserving('begin-sequence-exhaustion',BEGIN,(raw,initial_system,bytes(exhausted)),-75)
 status,raw,system,owner,pages,_=copy(raw,system,owner,pages);assert status==NEED_REPLAY
 status,owner,system=enumeration.replay(image,owner,system,linear_return=len(payload),linear_payload=payload);assert status==0
 changed=bytearray(owner);at=enumeration.fd.STATE+384+16;put(changed,at,get(changed,at)+1)
 stopped=copy(raw,system,bytes(changed),pages)
 assert stopped[0]==STOP and stopped[1]==raw and stopped[3]==bytes(changed) and stopped[4]==pages
 assert control_get(stopped[2],'fatal_reason')==6 and control_get(stopped[2],'linux_result')==unsigned(-5)
 checks.append(dict(name='committed-authority-discrepancy',action=STOP,diagnostic=6,user_pages_and_actual_authority_preserved=True,oracle_only=True))
 bad_owner=bytearray(owner);enumeration.pput(bad_owner,phase=enumeration.FATAL,linux_result=-5,fatal_reason=4)
 bad_system=bytearray(system);control_put(bad_system,completed_bytes=7)
 stopped=copy(raw,bytes(bad_system),bytes(bad_owner),pages)
 assert stopped[0]==STOP and control_get(stopped[2],'fatal_reason')==1 and stopped[3]==bytes(bad_owner) and stopped[4]==pages
 checks.append(dict(name='enum-fatal-before-phase-specific-progress',action=STOP,diagnostic=1,oracle_only=True))
 return checks

def self_check():
 import hashlib
 digest=lambda raw:hashlib.sha256(raw).hexdigest()
 owners=owner_fixture();expected={
  'complete-tombstone-batch':[(80,2048)],'padding-only-unmapped':[(24,1036)],
  'first-NUL-fault-before-body':[(-14,12),(24,1036)],'first-scalar-short-prefix':[(-14,12)],
  'second-record-ino-fault':[(24,1036)],'second-record-NUL-fault':[(24,1036)],'third-record-NUL-fault':[(56,1052)],
  'mapped-cross-page-fields':[(80,2048)],'readonly-code-first-field':[(-14,12)],
  'bad-fd-before-invalid-pointer':[(-9,0),(24,1036)],'count-boundaries-before-pointer':[(-22,12),(-14,12),(24,1036)],
  'EOF-before-invalid-pointer':[(80,2048),(0,2048),(0,2048)],'shared-dup-cursor':[(24,1036),(32,1052),(24,2048),(0,2048)],
  'high32-syscall-fd-count':[(24,1036),(32,1052)],'embedded-NUL-and-nonutf8':[(48,1024)],
  'invalid-first-name-before-pointer':[(-5,12)],'later-invalid-name-and-continuation':[(32,28),(-5,28)],'tombstone-only-EOF':[(0,1024)]}
 summaries=[];outputs={};transactions=0
 for spec in cases():
  result=scenario(spec,owners=owners);outputs[spec['name']]=result;transactions+=len(result['transactions'])
  if spec['name'] in expected:
   assert [(tx['raw_result'],tx['cursor']) for tx in result['transactions']]==[(unsigned(code),cursor) for code,cursor in expected[spec['name']]],spec['name']
   assert all(tx['action']==COMPLETE for tx in result['transactions'])
  else:
   assert spec['name']=='entry-refusals-then-valid'
   assert [tx['action'] for tx in result['transactions']]==[unsigned(-22)]*6+[COMPLETE]
  assert result['pages']==_replay_stores(result['initial_pages'],result['operations'])
  assert (len(result['raw']),len(result['system']),len(result['owner']))==(RAW_BYTES,SYSTEM_BYTES,OWNER_BYTES)
  assert result['system'][:65600]==owners and result['system'][SAVED:SAVED+128]==saved_frame(spec['frames'][-1])
  assert result['system'][RAW_SNAPSHOT:RAW_SNAPSHOT+160]==spec['frames'][-1]
  captured=bytearray(saved_frame(spec['frames'][-1]));put(captured,0,217);put(captured,40,effective_budget(get(spec['frames'][-1],88)));assert result['owner'][:128]==captured
  raw=bytearray(spec['frames'][-1]);put(raw,112,result['transactions'][-1]['raw_result']);assert result['raw']==raw
  assert result['system'][ADAPTER:ADAPTER+16]==words(1,result['transactions'][-1]['raw_result'])
  assert all(len(page)==4096 and address>=0x1801000 for address,page in result['pages'].items())
  summaries.append(dict(name=spec['name'],classification=spec['classification'],transactions=len(result['transactions']),
   expected_raw_sha256=digest(result['raw']),expected_system_sha256=digest(result['system']),expected_owner_sha256=digest(result['owner']),
   expected_physical_pages={str(address):digest(page) for address,page in sorted(result['pages'].items())}))
 assert len(summaries)==19
 full=outputs['complete-tombstone-batch'];terminal=[event for event in full['operations'] if event['operation']=='terminal']
 assert [event['field'] for event in terminal]==list(FIELD_NAMES)*3+['final_d_off']
 assert int.from_bytes(read_virtual(owners,full['pages'],0x40004080+8,8),'little')==1036
 assert int.from_bytes(read_virtual(owners,full['pages'],0x40004080+24+8,8),'little')==1052
 assert int.from_bytes(read_virtual(owners,full['pages'],0x40004080+56+8,8),'little')==2048
 padding=outputs['padding-only-unmapped'];base=0x40008000-21
 assert all(base<=store['virtual']<store['virtual']+store['bytes']<=base+21 for event in padding['operations'] for store in event.get('stores',()))
 scalar=outputs['first-scalar-short-prefix'];assert scalar['pages']==scalar['initial_pages']
 assert not any(event['operation']=='terminal' for event in scalar['operations'])
 assert any(event['operation']=='planner' and get(event['plan'],40)==5 for event in scalar['operations'])
 nul=outputs['first-NUL-fault-before-body'];assert not any(event.get('field')=='name_body' for event in nul['transactions'][0]['events'])
 assert read_virtual(owners,nul['pages'],0x40007fff,1)==read_virtual(owners,nul['initial_pages'],0x40007fff,1)
 no_copy={'bad-fd-before-invalid-pointer':(0,),'count-boundaries-before-pointer':(0,),'EOF-before-invalid-pointer':(1,2),
  'invalid-first-name-before-pointer':(0,),'later-invalid-name-and-continuation':(1,),'tombstone-only-EOF':(0,)}
 for name,indices in no_copy.items():
  for index in indices:assert [event['operation'] for event in outputs[name]['transactions'][index]['events']]==['publication']
 controls=[]
 for spec in injected_control_cases():
  result=scenario(spec,owners=owners);transaction=result['transactions'][0]
  assert result['pages']==_replay_stores(result['initial_pages'],result['operations'])
  assert any(event.get('injected_control')==spec['name'] for event in result['operations'])
  if spec['name'].startswith('internal-'):
   assert transaction['action']==STOP and result['raw']==spec['frames'][0] and control_get(result['system'],'linux_result')==unsigned(-5)
   assert transaction['cursor']==(1036 if 'final-' in spec['name'] else 0)
  else:
   assert transaction['action']==COMPLETE and transaction['raw_result']==unsigned(-14)
   assert transaction['cursor']==(1036 if spec['name'].startswith('final-') else 12)
  if spec['name']=='name-body-nonempty-prefix':
   assert read_virtual(owners,result['pages'],0x40004080+19,3)==b'abc'
   assert read_virtual(owners,result['pages'],0x40004080+22,5)==read_virtual(owners,result['initial_pages'],0x40004080+22,5)
  controls.append(dict(name=spec['name'],action=transaction['action'],raw_result=transaction['raw_result'],cursor=transaction['cursor'],
   fatal_reason=transaction['fatal_reason'],injected_control=True,oracle_only=True))
 assert len(controls)==13
 checks=protocol_checks(owners)
 return dict(schema='heptakernel.directory-copyout-independent-model-checks.v1',status='PASS',mode='independent-model-only',
  fixture_families=len(summaries),fixture_transactions=transactions,injected_control_families=len(controls),protocol_checks=len(checks),
  fixtures=summaries,injected_controls=controls,protocol_controls=checks,
  sources=[dict(path=str(path),bytes=path.stat().st_size,sha256=digest(path.read_bytes())) for path in source_paths()],
  complete_roots_and_physical_page_values_modeled=True,exact_Linux_fault_footprint_claimed=False,
  count4097_scope='Internal budget4096; valid large counts reach copying, while negative signed low32 counts use budget0. Large-directory whole-call equivalence is not claimed.',
  actual_compiler_invocations=0,actual_native_calls=0,actual_guest_executions=0)

if __name__=='__main__':
 import argparse,json
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path);args=parser.parse_args()
 report=self_check()
 if args.output:
  args.output.parent.mkdir(parents=True,exist_ok=True)
  with args.output.open('x') as handle:handle.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
 print(json.dumps({key:report[key] for key in ('status','mode','fixture_families','fixture_transactions','injected_control_families',
  'protocol_checks','actual_compiler_invocations','actual_native_calls','actual_guest_executions')},sort_keys=True))
