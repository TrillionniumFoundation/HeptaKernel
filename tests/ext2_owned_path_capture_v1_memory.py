#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Owned ordinary mmap buffers with actual readonly and PROT_NONE boundaries.

Only libc already mapped in the current Python process may be opened, using
RTLD_NOLOAD. Its sole bound export is mprotect. No executable memory is created.
The original subject ExecutionAudit remains installed and unchanged.
"""
from __future__ import annotations
import ctypes,hashlib,mmap,os,sys
from pathlib import Path
PAGE=4096
sha=lambda data:hashlib.sha256(data).hexdigest()

def maps():
 return Path("/proc/self/maps").read_text().splitlines()

def parsed(lines):
 result=[]
 for line in lines:
  parts=line.split(maxsplit=5);assert len(parts)>=5
  first,last=(int(v,16) for v in parts[0].split("-"))
  assert first<last and len(parts[1])==4
  result.append((first,last,parts[1],int(parts[2],16),parts[3],int(parts[4]),parts[5] if len(parts)==6 else ""))
 return result

def interval_rows(lines,begin,end):
 assert type(begin) is type(end) is int and 0<begin<end<1<<64
 return [line for line in lines if (lambda r:r[0]<end and begin<r[1])(parsed([line])[0])]

def coverage(lines,begin,end,wanted):
 rows=parsed(interval_rows(lines,begin,end));cursor=begin
 for first,last,permissions,_offset,_dev,inode,path in rows:
  assert first<=cursor<last and permissions==wanted,(hex(cursor),permissions,wanted)
  assert inode==0 and path in ("","[anon]"),(inode,path)
  cursor=min(end,last)
 assert cursor==end
 return True

def geometry(size,layout):
 assert type(size) is int and 0<=size<=8192 and layout in ("end","cross")
 if layout=="end":
  pages=max(1,(size+PAGE-1)//PAGE);offset=pages*PAGE-size if size else 0
 else:
  offset=PAGE-3;pages=max(1,(offset+size+PAGE-1)//PAGE)
 return pages*PAGE,offset

class Runtime:
 def __init__(self,audit,identity):
  assert audit.active and audit.phase=="native" and str(audit.allowed_library).startswith("/proc/self/fd/")
  self.identity=identity;self.events=[];self.requests=[]
  before=maps();candidates={r[6] for r in parsed(before) if r[6].endswith("/libc.so.6") and "x" in r[2]}
  assert len(candidates)==1,candidates
  path=Path(next(iter(candidates))).resolve();self.library=identity(path)
  assert path.is_file() and str(path) in {r[6] for r in parsed(before)}
  flags=os.RTLD_NOW|os.RTLD_LOCAL|os.RTLD_NOLOAD
  prior=audit.allowed_library;initial=len(audit.loads)
  try:
   audit.allowed_library=str(path)
   self.libc=ctypes.CDLL(str(path),mode=flags,use_errno=True)
  finally:audit.allowed_library=prior
  assert audit.loads[initial:]==[dict(path=str(path),phase="native")]
  self.mprotect=self.libc.mprotect
  self.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
  self.mprotect.restype=ctypes.c_int
  function=ctypes.cast(self.mprotect,ctypes.c_void_p).value
  after=maps()
  executable=[r for r in parsed(after) if r[0]<=function<r[1] and r[2]=="r-xp" and r[6]==str(path)]
  assert len(executable)==1
  old=[r for r in parsed(before) if r[6]==str(path)]
  new=[r for r in parsed(after) if r[6]==str(path)]
  assert old==new and identity(path)==self.library
  self.initial=dict(library=self.library,ctypes_library_request=str(path),load_flags=flags,
   rtld_noload_required=True,already_mapped_complete_ranges=[line for line in before if str(path) in line],
   unchanged_mapped_complete_ranges=[line for line in after if str(path) in line],
   mprotect_address=hex(function),only_bound_export="mprotect",
   new_memory_library_mappings=0,new_memory_library_requests=1)
 def protect(self,address,length,protection):
  assert address%PAGE==length%PAGE==0 and length>0 and protection in (0,1)
  ctypes.set_errno(0);result=self.mprotect(address,length,protection);err=ctypes.get_errno()
  row=dict(address=hex(address),bytes=length,protection=protection,result=result,errno=err)
  self.events.append(row);assert result==0 and err==0,row
  return row
 def receipt(self):
  assert self.identity(self.library["path"])==self.library
  return dict(self.initial,mprotect_calls=len(self.events),mprotect_events=list(self.events),
   protection_values=[0,1],executable_permissions_requested=False)

class Source:
 def __init__(self,runtime,name,raw,layout):
  assert type(raw) is bytes
  self.runtime,self.name,self.raw,self.layout=runtime,name,raw,layout
  self.data_bytes,self.offset=geometry(len(raw),layout)
  self.mapping=mmap.mmap(-1,self.data_bytes+2*PAGE,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
   prot=mmap.PROT_READ|mmap.PROT_WRITE)
  self.base=ctypes.addressof(ctypes.c_ubyte.from_buffer(self.mapping))
  assert self.base%PAGE==0
  self.data_begin=self.base+PAGE
  self.address=self.data_begin+self.offset;self.size=len(raw)
  self.total=self.data_bytes+2*PAGE
  fill=bytes((i*73+19)&255 for i in range(self.data_bytes))
  payload=bytearray(fill);payload[self.offset:self.offset+self.size]=raw
  self.expected=bytes(payload)
  self.mapping[PAGE:PAGE+self.data_bytes]=self.expected
  self.calls=[runtime.protect(self.base,PAGE,0),
   runtime.protect(self.data_begin,self.data_bytes,1),
   runtime.protect(self.data_begin+self.data_bytes,PAGE,0)]
  self.maps_before=maps()
  self.closed=False
  assert self.body()==raw and self.data()==self.expected
  self.verify_live()
 def body(self):
  assert not self.closed
  first=PAGE+self.offset
  return self.mapping[first:first+self.size]
 def data(self):
  assert not self.closed
  return self.mapping[PAGE:PAGE+self.data_bytes]
 def verify_live(self):
  lines=maps()
  coverage(lines,self.base,self.data_begin,"---p")
  coverage(lines,self.data_begin,self.data_begin+self.data_bytes,"r--p")
  coverage(lines,self.data_begin+self.data_bytes,self.base+self.total,"---p")
  assert self.body()==self.raw and self.data()==self.expected
  return lines
 def before(self):
  return dict(name=self.name,layout=self.layout,allocation_base=hex(self.base),allocation_bytes=self.total,
   data_begin=hex(self.data_begin),data_bytes=self.data_bytes,source_address=hex(self.address),
   source_bytes=self.size,source_offset=self.offset,source_sha256=sha(self.raw),
   complete_readable_pages_sha256=sha(self.expected),
   guards=dict(before=[hex(self.base),PAGE],after=[hex(self.data_begin+self.data_bytes),PAGE]),
   mprotect_calls=list(self.calls),maps_before=interval_rows(self.maps_before,self.base,self.base+self.total),
   scan_page_count=(1+(self.address%PAGE+min(self.size,PAGE)-1)//PAGE) if self.size else 0,
   source_end_at_guard=self.address+self.size==self.data_begin+self.data_bytes,
   root_fully_readable=True,readonly_during_subject=True)
 def after(self):
  lines=self.verify_live()
  return dict(maps_after=interval_rows(lines,self.base,self.base+self.total),
   complete_readable_pages_after_sha256=sha(self.data()),source_after_sha256=sha(self.body()),
   mapping_held_through_return=True,complete_readable_pages_unchanged=True)
 def close(self):
  assert not self.closed;self.mapping.close();self.closed=True

def verify_source(receipt,raw,name,layout):
 assert type(raw) is bytes and type(receipt) is dict
 required={"name","layout","allocation_base","allocation_bytes","data_begin","data_bytes","source_address",
  "source_bytes","source_offset","source_sha256","complete_readable_pages_sha256","guards","mprotect_calls",
  "maps_before","scan_page_count","source_end_at_guard","root_fully_readable","readonly_during_subject",
  "maps_after","complete_readable_pages_after_sha256","source_after_sha256",
  "mapping_held_through_return","complete_readable_pages_unchanged","closed_after_return"}
 assert set(receipt)==required
 data_bytes,offset=geometry(len(raw),layout)
 base=int(receipt["allocation_base"],16);data=base+PAGE;address=data+offset;total=data_bytes+2*PAGE
 assert base>0 and base%PAGE==0 and base+total<1<<64
 expected=dict(name=name,layout=layout,allocation_base=hex(base),allocation_bytes=total,
  data_begin=hex(data),data_bytes=data_bytes,source_address=hex(address),
  source_bytes=len(raw),source_offset=offset,source_sha256=sha(raw),
  guards=dict(before=[hex(base),PAGE],after=[hex(data+data_bytes),PAGE]),
  scan_page_count=(1+(address%PAGE+min(len(raw),PAGE)-1)//PAGE) if raw else 0,
  source_end_at_guard=address+len(raw)==data+data_bytes,
  root_fully_readable=True,readonly_during_subject=True,mapping_held_through_return=True,
  complete_readable_pages_unchanged=True,closed_after_return=True)
 for key,value in expected.items():
  assert type(receipt[key]) is type(value) and receipt[key]==value,(key,receipt[key],value)
 payload=bytearray((i*73+19)&255 for i in range(data_bytes));payload[offset:offset+len(raw)]=raw
 assert receipt["complete_readable_pages_sha256"]==receipt["complete_readable_pages_after_sha256"]==sha(payload)
 assert receipt["source_after_sha256"]==sha(raw)
 assert receipt["mprotect_calls"]==[
  dict(address=hex(base),bytes=PAGE,protection=0,result=0,errno=0),
  dict(address=hex(data),bytes=data_bytes,protection=1,result=0,errno=0),
  dict(address=hex(data+data_bytes),bytes=PAGE,protection=0,result=0,errno=0)]
 for field in ("maps_before","maps_after"):
  lines=receipt[field]
  assert type(lines) is list and lines and all(type(x) is str for x in lines)
  assert interval_rows(lines,base,base+total)==lines
  coverage(lines,base,data,"---p");coverage(lines,data,data+data_bytes,"r--p")
  coverage(lines,data+data_bytes,base+total,"---p")
 return expected

def verify_runtime(receipt,source_receipts,identity):
 assert type(receipt) is dict
 assert receipt["library"]==identity(receipt["library"]["path"])
 assert receipt["ctypes_library_request"]==receipt["library"]["path"]
 assert receipt["load_flags"]==os.RTLD_NOW|os.RTLD_LOCAL|os.RTLD_NOLOAD
 for key in ("rtld_noload_required",):assert receipt[key] is True
 assert receipt["new_memory_library_requests"]==1 and receipt["new_memory_library_mappings"]==0
 assert receipt["only_bound_export"]=="mprotect" and receipt["executable_permissions_requested"] is False
 assert receipt["already_mapped_complete_ranges"]==receipt["unchanged_mapped_complete_ranges"]
 function=int(receipt["mprotect_address"],16)
 assert hex(function)==receipt["mprotect_address"]
 assert len([r for r in parsed(receipt["already_mapped_complete_ranges"])
  if r[0]<=function<r[1] and r[2]=="r-xp" and r[6]==receipt["library"]["path"]])==1
 assert receipt["protection_values"]==[0,1]
 events=[e for source in source_receipts for e in source["mprotect_calls"]]
 assert receipt["mprotect_calls"]==3*len(source_receipts)==len(events)
 assert receipt["mprotect_events"]==events
 return len(events)
