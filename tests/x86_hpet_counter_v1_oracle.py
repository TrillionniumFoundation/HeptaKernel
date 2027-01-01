#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved-memory and hardware-register observer; never executes the subject."""
from __future__ import annotations
import hashlib,json,re,struct
from pathlib import Path
from virtio_blk_legacy_support import elf
BASE=0xfed00000
MEMORY_BASE=0x100000
MEMORY_BYTES=0x130000
OWNER=0x485045540001
SEEDS={"zero":0,"high64":0x12345678fffffff0}
SAMPLES=8
def u64(raw,offset=0): return struct.unpack_from("<Q",raw,offset)[0]
def words(raw): assert len(raw)%8==0;return list(struct.unpack("<"+"Q"*(len(raw)//8),raw))
def pack(values): return struct.pack("<"+"Q"*len(values),*values)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def memory_read(memory,address,length):
 offset=address-MEMORY_BASE
 assert 0<=offset<=len(memory) and 0<=length<=len(memory)-offset
 return memory[offset:offset+length]
def registers(text):
 names=("RIP","RSP","RFL","EFL","CR0","CR3","CR4","EFER")
 values={}
 for name in names:
  matches=re.findall(r"\b"+name+r"=([0-9a-fA-F]+)\b",text)
  assert len(matches)<=1
  if matches: values[name]=int(matches[0],16)
 for name in ("CS","SS"):
  matches=re.findall(r"\b"+name+r"\s*=\s*([0-9a-fA-F]+)\b",text)
  assert len(matches)==1
  values[name]=int(matches[0],16)
 for name in ("CPL","SMM","HLT"):
  matches=re.findall(r"\b"+name+r"=([0-9]+)\b",text)
  assert len(matches)==1;values[name]=int(matches[0])
 assert {"RIP","RSP","CR0","CR3","CR4","EFER"}<=values.keys()
 assert ("RFL" in values)^("EFL" in values)
 values["flags"]=values.get("RFL",values.get("EFL"))
 return values
def walk(memory,cr3,virtual):
 table=cr3;rows=[];effective_user=True;effective_write=True;nx=False
 for level,shift in [(4,39),(3,30),(2,21),(1,12)]:
  index=(virtual>>shift)&511
  address=table+index*8;entry=u64(memory_read(memory,address,8))
  assert entry&1,(level,hex(virtual))
  effective_user=effective_user and bool(entry&4)
  effective_write=effective_write and bool(entry&2)
  nx=nx or bool(entry>>63)
  rows.append(dict(level=level,table=table,index=index,entry=entry,present=True,
    user=bool(entry&4),write=bool(entry&2),nx=bool(entry>>63)))
  if level==1 or (level in (2,3) and entry&128):
   size=1<<shift;physical=(entry&0x000ffffffffff000)&~(size-1)
   physical+=virtual&(size-1)
   return dict(virtual=virtual,physical=physical,page_bytes=size,
     effective_user=effective_user,effective_write=effective_write,effective_nx=nx,levels=rows)
  table=entry&0x000ffffffffff000
 raise AssertionError("Page walk has no leaf")
def expected_state(cap,cfg,period,seed,last,number,timers):
 count=((cap>>8)&31)+1
 header=[int.from_bytes(b"HIAHPET1","little"),1,OWNER,0x210000,BASE,cap,cfg|1,
   period,seed,last,number,count,0x200000,cfg,0,0]
 assert len(timers)==32 and all(x==0 for x in timers[count:])
 return pack(header+timers+[0]*16)
def observe(image,case,seed_name,board):
 case=Path(case);seed=SEEDS[seed_name]
 memory=(case/"memory.bin").read_bytes()
 assert len(memory)==MEMORY_BYTES
 obs=memory_read(memory,0x214000,4096)
 history=memory_read(memory,0x212000,8192)
 state_page=memory_read(memory,0x210000,4096)
 output_page=memory_read(memory,0x211000,4096)
 regs=registers((case/"cpu-registers.txt").read_text())
 assert u64(obs)==int.from_bytes(b"HPETOBS1","little")
 assert u64(obs,8)==1 and u64(obs,16)==4
 assert u64(obs,24)==seed and u64(obs,32)==OWNER
 assert u64(obs,40)==0 and u64(obs,48)==9 and u64(obs,56)==8 and u64(obs,128)==8
 cap=u64(obs,64);cfg=u64(obs,72);period=cap>>32;count=((cap>>8)&31)+1;mask=(1<<count)-1
 assert cap&255 and cap&(1<<13) and 0<period<=100000000
 assert cfg&3==0 and u64(obs,80)==seed
 assert u64(obs,104)==u64(obs,216)==cap
 assert u64(obs,112)==u64(obs,224)==cfg|1
 assert all(u64(obs,at)&mask==0 for at in (88,120,208))
 timers=words(obs[256:512]);after_timers=words(obs[512:768])
 assert timers==after_timers
 assert all(value&((1<<2)|(1<<14))==0 for value in timers[:count])
 assert all(value==0 for value in timers[count:])
 initialized=obs[1024:1536];initial_last=u64(initialized,72)
 assert seed<initial_last<=u64(obs,96)
 assert initialized==expected_state(cap,cfg,period,seed,initial_last,0,timers)
 previous=initial_last;sample_rows=[]
 for index in range(SAMPLES):
  record=history[index*608:(index+1)*608]
  assert u64(record)==index and u64(record,8)==0
  before,after=u64(record,16),u64(record,24)
  output=words(record[32:96]);cycle=output[0]
  assert previous<cycle and before<=cycle<=after and before>=previous
  expected=[cycle,period,seed,cycle-seed,index+1,OWNER,cap,cfg|1]
  assert output==expected
  assert record[96:608]==expected_state(cap,cfg,period,seed,cycle,index+1,timers)
  sample_rows.append(dict(index=index,status=0,before=before,cycles=cycle,after=after,
    period_fs=period,elapsed_cycles=cycle-seed,full_output=expected,
    state_sha256=sha(record[96:608])))
  previous=cycle
 assert history[SAMPLES*608:]==b"\xa5"*(8192-SAMPLES*608)
 assert state_page[:512]==expected_state(cap,cfg,period,seed,previous,SAMPLES,timers)
 assert state_page[512:]==b"\xa5"*(4096-512)
 assert output_page[:64]==b"\xa5"*64 and output_page[128:]==b"\xa5"*(4096-128)
 assert output_page[64:128]==pack(sample_rows[-1]["full_output"])
 assert memory_read(memory,0x220000,512)==b"\xa5"*512
 assert u64(obs,176)==u64(obs,184)==0x230000
 assert u64(obs,192)==image["symbols"]["init_call"]
 assert u64(obs,200)==image["symbols"]["sample_call"]
 assert u64(obs,232)>=previous and u64(obs,240)==0x212000+7*608 and u64(obs,248)==0
 assert obs[776:1024]==bytes(248) and obs[1536:]==bytes(2560)
 assert regs["CPL"]==regs["SMM"]==0 and regs["HLT"]==1
 assert regs["CS"]==24 and regs["SS"]==16
 assert regs["RSP"]==0x230000 and regs["RIP"]==image["symbols"]["halt_forever"]+2
 assert regs["flags"]&0x600==u64(obs,136)&0x600==0
 assert regs["CR3"]==u64(obs,144)==0x200000
 assert regs["CR0"]==u64(obs,152) and regs["CR0"]&0x80000001==0x80000001
 assert regs["CR4"]==u64(obs,160) and regs["CR4"]&0x21020==32
 assert regs["EFER"]==u64(obs,168) and regs["EFER"]&0xd00==0xd00
 pat=u64(obs,768)
 assert ((pat>>24)&255)==0  # PAT index 3 is actual uncacheable memory.
 expected_tables=[0]*2560
 expected_tables[0]=0x201003
 expected_tables[512]=0x202003
 expected_tables[512+3]=0x203003
 for index in range(512):expected_tables[1024+index]=(index<<21)|0x83
 expected_tables[1536+502]=0x204003
 expected_tables[2048+256]=0x80000000fed0001b
 actual_tables=words(memory_read(memory,0x200000,20480))
 for actual,expected in zip(actual_tables,expected_tables):
  assert actual==0 if expected==0 else actual&~0x60==expected
 walks=[walk(memory,regs["CR3"],address) for address in
   (BASE,BASE+4095,0x210000,0x2101ff,0x211040,0x21107f,0x220000,0x22ffff)]
 for item in walks:
  assert item["physical"]==item["virtual"]
  assert item["effective_user"] is False and item["effective_write"] is True
 for item in walks[:2]:
  assert item["page_bytes"]==4096 and item["effective_nx"] is True
  leaf=item["levels"][-1]["entry"]
  assert leaf&0x98==0x18 and ((leaf>>3)&3)==3
 immutable=[]
 image_path=Path(image["image64"]["path"]);raw=image_path.read_bytes();parsed=elf(raw)
 assert sha(raw)==image["image64"]["sha256"]
 for segment in parsed["segments"]:
  if segment["type"]!=1 or segment["flags"]&2:continue
  expected=raw[segment["offset"]:segment["offset"]+segment["file_bytes"]]
  assert memory_read(memory,segment["physical"],segment["file_bytes"])==expected
  immutable.append(dict(address=segment["physical"],bytes=len(expected),sha256=sha(expected)))
 hardware={name:u64((case/("hpet-"+name+".bin")).read_bytes()) for name in
   ("capabilities","configuration","interrupt-status","counter")}
 assert hardware["capabilities"]==cap and hardware["configuration"]==cfg|1
 assert hardware["interrupt-status"]&mask==0
 assert hardware["counter"]>=u64(obs,232)
 hardware_timers=[u64((case/f"hpet-timer-{i}.bin").read_bytes()) for i in range(count)]
 assert hardware_timers==timers[:count]
 if seed_name=="high64":
  assert seed>>32==0x12345678
  assert all(row["cycles"]>>32>=0x12345679 for row in sample_rows)
 else:assert seed==0
 trace=observe_trace(case,seed,cfg,count)
 return dict(trace=trace,status="HARDWARE_MEMORY_OBSERVATION_PASS",board=board,seed=seed,period_fs=period,
  timer_count=count,capabilities=cap,original_configuration=cfg,enabled_configuration=cfg|1,
  initialize_status=0,native_export_calls=9,returned_export_calls=9,
  epoch_cycles=seed,initial_last_cycles=initial_last,final_cycles=previous,
  samples=sample_rows,paging=dict(page_root=regs["CR3"],pat=pat,all_2560_entries_checked=True,
   ignored_hardware_accessed_dirty_bits_only=True,walks=walks),
  immutable_segments=immutable,full_state_sha256=sha(state_page[:512]),
  complete_memory_sha256=sha(memory),hardware=hardware,hardware_timers=hardware_timers,
  all_timer_irq_enables_clear=True,all_timer_fsb_enables_clear=True,
  legacy_replacement_disabled=True,implemented_interrupt_status_bits_clear=True,
  output_and_state_guards_intact=True,bottom_stack_guard_intact=True,
  cpu_accounting_connected=False,production_runtime_integrated=False,full_linux_acceptance="HOLD")

def observe_trace(case,seed,cfg,count):
 case=Path(case)
 raw=(case/"hpet-trace.log").read_bytes()
 lines=raw.decode().splitlines()
 writes=[];reads=[];counter_detail=[]
 allowed={0,4,16,20,32,36,240,244}
 allowed.update(256+32*i+half for i in range(count) for half in (0,4))
 for line in lines:
  written=re.fullmatch(r"hpet_ram_write enter hpet_ram_writel at (0x[0-9a-f]+) = (0x[0-9a-f]+)",line)
  read=re.fullmatch(r"hpet_ram_read enter hpet_ram_readl at (0x[0-9a-f]+)",line)
  if written:
   writes.append([int(written[1],16),int(written[2],16)])
  elif read:
   address=int(read[1],16);assert address in allowed,address;reads.append(address)
  elif line.startswith("hpet_ram_read_reading_counter "):
   counter_detail.append(line)
  else:raise AssertionError(("Unexpected HPET event",line))
 assert writes==[[240,seed&0xffffffff],[244,seed>>32],[16,(cfg&0xffffffff)|1]],writes
 assert reads and set((0,4,16,20,240,244))<=set(reads)
 assert all(256+32*i in reads and 260+32*i in reads for i in range(count))
 interrupts=(case/"cpu-interrupts.log").read_bytes()
 assert interrupts==b"","Unexpected CPU interrupt or exception log"
 assert (case/"qemu.stdout").read_bytes()==b"" and (case/"qemu.stderr").read_bytes()==b""
 return dict(trace_sha256=sha(raw),trace_bytes=len(raw),read_events=len(reads),
  counter_detail_events=len(counter_detail),all_mmio_writes=writes,
  seed_written_while_disabled=True,only_subject_write_is_main_counter_enable=True,
  no_timer_configuration_writes=True,no_counter_writes_after_enable=True,
  cpu_interrupt_or_exception_log_bytes=0,
  irq_scope="All HPET timer/FSB enables stayed zero, legacy stayed off; no interrupt delivery observed.")
