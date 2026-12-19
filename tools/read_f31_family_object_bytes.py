#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read six original f31 objects as bytes and compare fixed complete fragments."""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import stat
import struct
import sys
import tarfile
import traceback

ROOT = "/tmp/heptakernel-8180-f31-six-object-data-root-01"
PINS = {
 "archive-manifest.json":"aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
 "actual-output-identities.json":"3048d8cf6c03fa19575f60bb1dedd97a39c1383e",
 "family-bindings.json":"ebec0d56857ec33b5d01efee85bcefb5b1df9f08",
}
NAMES = ("dispatch_compose", "dispatch_failstop", "frame_content",
         "restore_select", "stack_bounded_dispatch", "terminal_dispatch")
F31_ID = "03f119586aad55f1032355a0ec9b15d23e0b4468"
HELPER_ID = "9dd92c21f4cf0c11ec2b83274b4789dd39b533d6"

def require(value, message):
 if not value: raise ValueError(message)

def identity(raw):
 return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
         "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def same(raw, want):
 got=identity(raw)
 require(all(got[k]==want[k] for k in ("bytes","sha256","git_blob")), "whole identity mismatch")
 return got

def read(path, expected=None):
 fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
 try:
  first=os.fstat(fd)
  require(stat.S_ISREG(first.st_mode) and first.st_size<=16*1024*1024,"bounded regular input")
  chunks=[]; total=0
  while True:
   b=os.read(fd,65536)
   if not b: break
   total+=len(b); require(total<=16*1024*1024,"input grew")
   chunks.append(b)
  last=os.fstat(fd)
  fields=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
  require(fields(first)==fields(last) and total==first.st_size,"input changed")
  raw=b"".join(chunks)
  require(expected is None or identity(raw)["git_blob"]==expected,"pinned Git content mismatch")
  return raw
 finally: os.close(fd)

def unique(items):
 result={}
 for k,v in items:
  require(k not in result,"duplicate JSON key"); result[k]=v
 return result

def parsed(raw):
 return json.loads(raw,object_pairs_hook=unique)

def write_new(path, raw):
 require(len(raw)<=16*1024*1024,"bounded output")
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
 with os.fdopen(fd,"wb") as f:
  require(f.write(raw)==len(raw),"short output"); f.flush(); os.fsync(f.fileno())
 require(read(path)==raw,"whole output readback")
 return identity(raw)

def encoded(x):
 return (json.dumps(x,sort_keys=True,indent=2)+"\n").encode("ascii")

def object_text(raw, want):
 same(raw,want["output"])
 require(len(raw)>=64,"ELF header")
 h=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
 require(h[0]==b"\x7fELF\x02\x01\x01"+b"\0"*9 and h[1:4]==(1,62,1),"fixed little-endian x86-64 relocatable object")
 require(h[4]==h[5]==h[7]==h[10]==0 and h[8]==64 and h[11]==64 and h[12]==7,"fixed header fields")
 require(0<h[13]<h[12] and h[6]+64*h[12]==len(raw),"bounded section table")
 sections=[struct.unpack_from("<IIQQQQIIQQ",raw,h[6]+64*i) for i in range(h[12])]
 ns=sections[h[13]]; require(ns[1]==3 and ns[4]+ns[5]<=h[6],"section names span")
 names=raw[ns[4]:ns[4]+ns[5]]; named={}
 for sh in sections:
  require(sh[0]<len(names),"name offset"); end=names.find(b"\0",sh[0]); require(end>=0,"name end")
  name=names[sh[0]:end].decode("ascii"); require(name not in named,"duplicate section"); named[name]=sh
  if sh[1]!=8: require(sh[4]+sh[5]<=len(raw),"section file span")
 sh=named[".text"]
 require(sh[1]==1 and sh[2]==6 and sh[3]==0 and sh[4]==64,"text metadata")
 text=raw[sh[4]:sh[4]+sh[5]]; same(text,want["text"])
 return text

def find_all(haystack, needle):
 result=[]; start=0
 while True:
  at=haystack.find(needle,start)
  if at<0: return result
  result.append(at); start=at+1

def main(output):
 source=read(os.path.abspath(__file__)); source_id=identity(source)
 raw_inputs={name:read(ROOT+"/inputs/"+name,pin) for name,pin in PINS.items()}
 manifest=parsed(raw_inputs["archive-manifest.json"])
 table=parsed(raw_inputs["actual-output-identities.json"])
 family=parsed(raw_inputs["family-bindings.json"])
 require(manifest["original_file_count"]==138 and manifest["original_file_bytes"]==11948578,"fixed original archive inventory")
 require(table["module_count"]==9 and table["original_compiler_calls"]==18,"original output scope")
 require(family["status"]=="SIX_COMPLETE_SOURCE_TRIPLES_IDENTICAL_TO_REVIEWED_CONTRACT","source contract binding")
 parts=[]
 for p in manifest["parts"]:
  require(re.fullmatch(r"original-next-nine-pairs\.tar\.gz\.part-\d{4}\.b64",p["path"]),"fixed part name")
  b=read(ROOT+"/inputs/"+p["path"]); same(b,p)
  require(re.fullmatch(rb"[A-Za-z0-9+/=]+\n",b) is not None,"one canonical base64 line")
  parts.append(b[:-1]); raw_inputs[p["path"]]=b
 require(len(parts)==16,"sixteen complete archive parts")
 compressed=base64.b64decode(b"".join(parts),validate=True); same(compressed,manifest["archive"])
 tar=gzip.decompress(compressed); require(len(tar)<=16*1024*1024,"bounded decompressed archive")
 files={r["path"]:r for r in manifest["files"]}
 require(len(files)==len(manifest["files"])==138,"unique original members")
 members={}
 with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
  items=tf.getmembers()
  require(len(items)==138 and {x.name for x in items}==set(files),"complete exact tar membership")
  for item in items:
   want=files[item.name]
   require(item.isfile() and item.mode==0o600 and item.size==want["bytes"],"regular data-only member")
   b=tf.extractfile(item).read(); same(b,want); members[item.name]=b
 require(sum(map(len,members.values()))==11948578,"all original member bytes")
 byname={m["name"]:m for m in table["modules"]}
 require(len(byname)==9,"unique original modules")
 source_members={m["path"]:m for m in family["members"]}
 require(len(source_members)==6,"six source contract modules")
 reference=byname["stack_bounded_dispatch"]
 reftext=object_text(members[reference["archive_object_member"]],reference)
 refbody=reftext[56698:58697]; refhelper=reftext[70373:72371]
 require(len(refbody)==1999 and identity(refbody)["git_blob"]==F31_ID,"fixed complete reference f31")
 require(len(refhelper)==1998 and identity(refhelper)["git_blob"]==HELPER_ID,"fixed complete reference helper")
 require(refbody[1040]==0xe8,"reference CALL opcode")
 normalized=refbody[:1041]+b"\0"*4+refbody[1045:]
 rows=[]; saved=[]; member_rows=[]
 for name in NAMES:
  m=byname[name]; path="src/x86_native_"+name+".hepta"; bound=source_members[path]
  require(m["module_path"]==path and m["source"]["git_blob"]==bound["source"]["git_blob"],"current source to original object binding")
  body_source=members["pairs/"+name+"/input.hepta"]; same(body_source,bound["source"])
  for f in bound["functions"]:
   starts=list(re.finditer(rb"(?m)^fn "+f["name"].encode()+rb"\(",body_source))
   require(len(starts)==1 and starts[0].start()==f["source_byte_offset"],"unique original whole function offset")
   end=body_source.find(b"\nend\n",starts[0].start()); require(end>=0,"complete source function")
   same(body_source[starts[0].start():end+5],f)
  first=members["pairs/"+name+"/output-1"]; second=members["pairs/"+name+"/output-2"]
  same(first,m["output"]); same(second,m["output"]); require(first==second,"complete original pair equality")
  text=object_text(first,m)
  candidates=[at for at in find_all(text,refbody[:1041]) if text[at+1045:at+1999]==refbody[1045:]]
  require(len(candidates)==1,"unique complete CALL-operand-normalized caller fragment")
  entry=candidates[0]; fragment=text[entry:entry+1999]
  helpers=find_all(text,refhelper); require(len(helpers)==1,"unique complete fixed helper fragment")
  helper=helpers[0]; call=entry+1040; continuation=call+5
  require(text[call]==0xe8,"actual direct CALL opcode")
  disp=int.from_bytes(text[call+1:call+5],"little",signed=True)
  require(continuation+disp==helper,"actual signed rel32 reaches identical helper")
  current_normalized=fragment[:1041]+b"\0"*4+fragment[1045:]
  require(current_normalized==normalized,"all remaining 1995 caller bytes equal")
  different=[i for i,(a,b) in enumerate(zip(refbody,fragment)) if a!=b]
  require(set(different)<=set(range(1041,1045)),"only permitted CALL operand bytes differ")
  destination=output+"/object_"+name+".data"; file_id=write_new(destination,first)
  saved.append({"path":destination,**file_id,"mode":"0600"})
  rows.append({"name":name,"module_path":path,"source":bound["source"],"object":identity(first),"text":identity(text),
   "f31":{"start":entry,"end":entry+1999,"whole_identity":identity(fragment),"normalized_identity":identity(current_normalized),
          "CALL_offset":call,"CALL_hex":text[call:call+5].hex(),"signed_rel32":disp,
          "normal_return_continuation":continuation,"different_reference_byte_offsets":different},
   "helper":{"start":helper,"end":helper+1998,"whole_identity":identity(refhelper)},
   "source_triple_equal":True,"whole_original_pair_equal":True,"entry_reachability_or_other_code_qualified":False})
 for name,raw in raw_inputs.items(): require(read(ROOT+"/inputs/"+name)==raw,"whole source-data postread")
 require(read(os.path.abspath(__file__))==source,"method postread")
 for name,want in files.items(): member_rows.append({"path":name,**identity(members[name])})
 report={"schema":"heptakernel.six-f31-fixed-object-byte-binding.v1","status":"SIX_WHOLE_ORIGINAL_PAIRS_AND_CALLER_HELPER_BYTE_BINDINGS_PASS",
  "method":source_id,"inputs":{name:identity(raw) for name,raw in raw_inputs.items()},
  "archive":identity(compressed),"decompressed_tar":identity(tar),"complete_original_members":member_rows,
  "member_count":138,"member_bytes":11948578,"reference_f31":identity(refbody),"reference_helper":identity(refhelper),
  "normalized_f31":identity(normalized),"bindings":rows,"saved_object_data":saved,"complete_postreads_equal":True,
  "scope":"Exact complete archived data, source-body identity and fixed caller/helper byte relations. Conditional transfer of the complete f31 proof requires a separate explicit argument; matching bytes alone do not establish runtime entry, mapping, all surrounding functions, or general compiler correctness.",
  "actions":{"old_archiver_calls":0,"old_producer_calls":0,"compiler_calls":0,"target_calls":0,"object_loading":0,"guest_calls":0},
  "whole_system_gates_closed":0}
 result=write_new(output+"/byte-binding-report.json",encoded(report))
 print(json.dumps({"status":report["status"],"report":result,"modules":len(rows),"original_members":138,"target_calls":0}))

if __name__=="__main__":
 require(sys.implementation.name=="cpython" and sys.platform=="linux" and sys.flags.isolated==1 and sys.flags.no_site==1 and sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0,"CPython -I -S -B")
 out=ROOT+"/data-01"; os.mkdir(out,0o700)
 try: main(out)
 except BaseException as e:
  try: write_new(out+"/failure.json",encoded({"status":"FAILED","error":str(e),"traceback":traceback.format_exc(),"partial_outputs_not_authoritative":True,"target_calls":0}))
  except BaseException: pass
  raise
