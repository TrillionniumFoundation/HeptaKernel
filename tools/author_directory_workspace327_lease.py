#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate actual-domain lease for the 327-page workspace."""
from __future__ import annotations
import argparse, hashlib, json, re, sys, textwrap
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions and unoptimized execution are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/directory_workspace327_lease.hepta"
ABI=ROOT/"compatibility/directory-workspace327-lease-abi.json"
ACTIVATION=ROOT/"src/directory_workspace327_activation.hepta"
RETIRE=ROOT/"src/disk_init_loader_alias_retire.hepta"
PINS={
 "src/directory_workspace327_activation.hepta":(13896,"ea79ca4c776880703d83c3788b8998c6df4801639e3b7c20cdffadccab497983"),
 "compatibility/directory-workspace327-activation-abi.json":(12238,"9bdcc8da8e2afdb7d54baa470ac20cae1076b3a5acbc6f8455e233f96e49f147"),
 "src/disk_init_loader_alias_retire.hepta":(44188,"5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec"),
}
CONFIG_MAGIC=int.from_bytes(b"HKD327C1","little")
STATE_MAGIC=int.from_bytes(b"HKD327L1","little")
MASK=(1<<64)-1
READ="privilege,read,trap"
WRITE="privilege,read,write,trap"
ATOMIC="privilege,atomic,read,write,trap"
KEPT=("mode","load","parent","parents","leaf","same_current","workspace_word","fixed_absent")

def require(ok,message):
 if not ok:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def functions(source):
 rows=list(re.finditer(r"(?ms)^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n",source))
 names=[m.group(1) for m in rows]
 require(names==re.findall(r"(?m)^fn ([A-Za-z0-9_]+)\(",source) and len(names)==len(set(names)),"Function inventory")
 return {m.group(1):m.group(0) for m in rows}

def fn(name,params,result,effects,body):
 return "fn "+name+"("+params+") -> ("+result+") effects("+effects+") entry(start)\n"+textwrap.dedent(body).strip()+"\nend\n"

def pinned_inputs():
 result=[]
 for name,(size,digest) in PINS.items():
  raw=(ROOT/name).read_bytes()
  require((len(raw),sha(raw))==(size,digest),"Pinned input differs: "+name)
  result.append({"path":name,"bytes":len(raw),"sha256":sha(raw)})
 return result

def retained():
 pinned_inputs()
 source=ACTIVATION.read_text();bodies=functions(source)
 rename={"dwa327_"+name:"d327l_"+name for name in KEPT}
 pattern=r"\b(?:"+"|".join(map(re.escape,rename))+r")\b"
 result=[];proof=[]
 for name in KEPT:
  original=bodies["dwa327_"+name]
  new=re.sub(pattern,lambda m:rename[m.group(0)],original)
  inverse=re.sub(r"\bd327l_("+ "|".join(map(re.escape,KEPT))+r")\b",
                 lambda m:"dwa327_"+m.group(1),new)
  require(inverse==original,"Retained activation helper inverse")
  result.append(new);proof.append({"original_file":ACTIVATION.relative_to(ROOT).as_posix(),
    "original_function":"dwa327_"+name,"derived_function":"d327l_"+name,
    "original_sha256":sha(original.encode()),"derived_sha256":sha(new.encode()),
    "complete_function_inverse":True})
 original=functions(RETIRE.read_text())["retire_store64"]
 new=re.sub(r"\bretire_store64\b","d327l_store",original)
 require(new.replace("d327l_store","retire_store64")==original,"Store helper inverse")
 result.append(new);proof.append({"original_file":RETIRE.relative_to(ROOT).as_posix(),
   "original_function":"retire_store64","derived_function":"d327l_store",
   "original_sha256":sha(original.encode()),"derived_sha256":sha(new.encode()),
   "complete_function_inverse":True})
 return result,proof

def selected_word(name,params,index_name,rows):
 lines=["block start("+params+")", '  selected0:u64 = const() {"value":0}']
 prior="selected0"
 for n,(index,value) in enumerate(rows,1):
  lines.extend([f'  at{n}:u64 = const() {{"value":{index}}}',
                f"  same{n}:bool = compare.eq({index_name},at{n})"])
  if isinstance(value,int):
   lines.append(f'  wanted{n}:u64 = const() {{"value":{value}}}')
   value="wanted"+str(n)
  lines.append(f"  selected{n}:u64 = select(same{n},{value},{prior})")
  prior="selected"+str(n)
 lines.append("  ret("+prior+")")
 return fn(name,params,"u64","","\n".join(lines))

def fixed_header(name,params,setup,root,rows):
 lines=["block start("+params+")",*setup]
 prior=None
 for n,(index,value) in enumerate(rows):
  lines.extend([f'  at{n}:u64 = const() {{"value":{index}}}',
                f'  actual{n}:u64 = call({root},at{n}) {{"function":"d327l_load"}}'])
  if isinstance(value,int):
   lines.append(f'  wanted{n}:u64 = const() {{"value":{value}}}')
   value="wanted"+str(n)
  lines.append(f"  same{n}:bool = compare.eq(actual{n},{value})")
  if prior is None:prior="same"+str(n)
  else:
   lines.append(f"  agree{n}:bool = bool.and({prior},same{n})")
   prior="agree"+str(n)
 lines.append("  ret("+prior+")")
 return fn(name,params,"bool",READ,"\n".join(lines))

def geometry_functions():
 result=[]
 result.append(fn("d327l_extent","base:u64,bytes:u64,mask:u64,limit:u64","bool","",r'''
 block start(base:u64,bytes:u64,mask:u64,limit:u64)
   minimum:u64 = const() {"value":4194304}
   zero:u64 = const() {"value":0}
   low:bool = compare.ge(base,minimum)
   bits:u64 = bit.and(base,mask)
   aligned:bool = compare.eq(bits,zero)
   after:u64 = int.add.wrap(base,bytes)
   nowrap:bool = compare.gt(after,base)
   high:bool = compare.le(after,limit)
   first:bool = bool.and(low,aligned)
   second:bool = bool.and(nowrap,high)
   valid:bool = bool.and(first,second)
   ret(valid)
 '''))
 result.append(fn("d327l_apart","left:u64,left_bytes:u64,right:u64,right_bytes:u64","bool","",r'''
 block start(left:u64,left_bytes:u64,right:u64,right_bytes:u64)
   left_after:u64 = int.add.wrap(left,left_bytes)
   right_after:u64 = int.add.wrap(right,right_bytes)
   first:bool = compare.le(left_after,right)
   second:bool = compare.le(right_after,left)
   apart:bool = bool.or(first,second)
   ret(apart)
 '''))
 result.append(fn("d327l_region_base","config:u64,state:u64,index:u64","u64",READ,r'''
 block start(config:u64,state:u64,index:u64)
   zero:u64 = const() {"value":0}
   one:u64 = const() {"value":1}
   config_region:bool = compare.eq(index,zero)
   state_region:bool = compare.eq(index,one)
   immediate:bool = bool.or(config_region,state_region)
   branch immediate local(config,state,config_region) indirect(config,index)
 block local(local_config:u64,local_state:u64,is_config:bool)
   address:u64 = select(is_config,local_config,local_state)
   ret(address)
 block indirect(packet:u64,ordinal:u64)
   increment:u64 = const() {"value":1}
   field:u64 = int.add.wrap(ordinal,increment)
   pointer:u64 = call(packet,field) {"function":"d327l_load"}
   ret(pointer)
 '''))
 result.append(selected_word("d327l_region_size","index:u64","index",
                             [(0,128),(1,256),(2,24576),(3,24576),(4,24576),(5,24576),(6,24640)]))
 result.append(selected_word("d327l_region_mask","index:u64","index",
                             [(0,7),(1,63),(2,4095),(3,4095),(4,4095),(5,4095),(6,7)]))
 result.append(fixed_header("d327l_config_header","config:u64,state:u64",[],"config",
   [(0,CONFIG_MAGIC),(1,1),(8,6422528),(9,1339392),(10,1336192),
    (11,6418432),(12,7761920),(13,"state"),(14,0),(15,0)]))
 result.append(fn("d327l_ranges","config:u64,state:u64,limit:u64","bool",READ,r'''
 block start(config:u64,state:u64,limit:u64)
   first:u64 = const() {"value":0}
   jump loop(config,state,limit,first)
 block loop(lc:u64,ls:u64,ll:u64,index:u64)
   total:u64 = const() {"value":7}
   more:bool = compare.lt(index,total)
   branch more inspect(lc,ls,ll,index) yes()
 block inspect(ic:u64,is:u64,il:u64,ii:u64)
   base:u64 = call(ic,is,ii) {"function":"d327l_region_base"}
   bytes:u64 = call(ii) {"function":"d327l_region_size"}
   mask:u64 = call(ii) {"function":"d327l_region_mask"}
   valid:bool = call(base,bytes,mask,il) {"function":"d327l_extent"}
   one:u64 = const() {"value":1}
   next:u64 = int.add.wrap(ii,one)
   branch valid loop(ic,is,il,next) no()
 block yes()
   accepted:bool = const() {"value":true}
   ret(accepted)
 block no()
   rejected:bool = const() {"value":false}
   ret(rejected)
 '''))
 result.append(fn("d327l_pairs","config:u64,state:u64","bool",READ,r'''
 block start(config:u64,state:u64)
   zero:u64 = const() {"value":0}
   jump outer(config,state,zero)
 block outer(oc:u64,os:u64,left:u64)
   total:u64 = const() {"value":7}
   more:bool = compare.lt(left,total)
   branch more begin(oc,os,left) yes()
 block begin(bc:u64,bs:u64,bi:u64)
   unit:u64 = const() {"value":1}
   first_right:u64 = int.add.wrap(bi,unit)
   jump inner(bc,bs,bi,first_right)
 block inner(ic:u64,is:u64,ii:u64,right:u64)
   end:u64 = const() {"value":7}
   another:bool = compare.lt(right,end)
   branch another compare(ic,is,ii,right) next_left(ic,is,ii)
 block compare(cc:u64,cs:u64,ci:u64,cj:u64)
   left_base:u64 = call(cc,cs,ci) {"function":"d327l_region_base"}
   right_base:u64 = call(cc,cs,cj) {"function":"d327l_region_base"}
   left_bytes:u64 = call(ci) {"function":"d327l_region_size"}
   right_bytes:u64 = call(cj) {"function":"d327l_region_size"}
   separate:bool = call(left_base,left_bytes,right_base,right_bytes) {"function":"d327l_apart"}
   step:u64 = const() {"value":1}
   next_right:u64 = int.add.wrap(cj,step)
   branch separate inner(cc,cs,ci,next_right) no()
 block next_left(nc:u64,ns:u64,ni:u64)
   next_step:u64 = const() {"value":1}
   increment:u64 = int.add.wrap(ni,next_step)
   jump outer(nc,ns,increment)
 block yes()
   accepted:bool = const() {"value":true}
   ret(accepted)
 block no()
   rejected:bool = const() {"value":false}
   ret(rejected)
 '''))
 result.append(fn("d327l_geometry","config:u64,state:u64","bool",READ,r'''
 block start(config:u64,state:u64)
   ceiling:u64 = const() {"value":6152192}
   config_bytes:u64 = const() {"value":128}
   state_bytes:u64 = const() {"value":256}
   config_mask:u64 = const() {"value":7}
   state_mask:u64 = const() {"value":63}
   cgood:bool = call(config,config_bytes,config_mask,ceiling) {"function":"d327l_extent"}
   sgood:bool = call(state,state_bytes,state_mask,ceiling) {"function":"d327l_extent"}
   basic:bool = bool.and(cgood,sgood)
   branch basic header(config,state) no()
 block header(hc:u64,hs:u64)
   header_ok:bool = call(hc,hs) {"function":"d327l_config_header"}
   branch header_ok bound(hc,hs) no()
 block bound(bc:u64,bs:u64)
   limit_at:u64 = const() {"value":2}
   limit:u64 = call(bc,limit_at) {"function":"d327l_load"}
   maximum:u64 = const() {"value":6152192}
   page_mask:u64 = const() {"value":4095}
   zero:u64 = const() {"value":0}
   bits:u64 = bit.and(limit,page_mask)
   aligned:bool = compare.eq(bits,zero)
   bounded:bool = compare.le(limit,maximum)
   bound_ok:bool = bool.and(aligned,bounded)
   branch bound_ok ranges(bc,bs,limit) no()
 block ranges(rc:u64,rs:u64,rl:u64)
   checked:bool = call(rc,rs,rl) {"function":"d327l_ranges"}
   branch checked pairs(rc,rs) no()
 block pairs(pc:u64,ps:u64)
   separate:bool = call(pc,ps) {"function":"d327l_pairs"}
   ret(separate)
 block no()
   rejected:bool = const() {"value":false}
   ret(rejected)
 '''))
 return result


def table_functions():
 result=[]
 result.append(fn("d327l_reference_word","expected:u64,index:u64","bool","",r'''
 block start(expected:u64,index:u64)
   first:u64 = const() {"value":1568}
   after:u64 = const() {"value":1895}
   low:bool = compare.ge(index,first)
   high:bool = compare.lt(index,after)
   target:bool = bool.and(low,high)
   branch target workspace(expected,index) retained(expected,index)
 block workspace(we:u64,wi:u64)
   wanted:u64 = call(wi) {"function":"d327l_workspace_word"}
   correct:bool = compare.eq(we,wanted)
   ret(correct)
 block retained(re:u64,ri:u64)
   absent:bool = call(ri) {"function":"d327l_fixed_absent"}
   zero:u64 = const() {"value":0}
   empty:bool = compare.eq(re,zero)
   other:bool = bool.not(absent)
   accepted:bool = bool.or(other,empty)
   ret(accepted)
 '''))
 result.append(fn("d327l_table","root:u64,reference:u64","bool",READ,r'''
 block start(root:u64,reference:u64)
   zero:u64 = const() {"value":0}
   jump loop(root,reference,zero)
 block loop(lr:u64,lf:u64,index:u64)
   words:u64 = const() {"value":3072}
   more:bool = compare.lt(index,words)
   branch more inspect(lr,lf,index) yes()
 block inspect(ir:u64,ip:u64,ii:u64)
   actual:u64 = call(ir,ii) {"function":"d327l_load"}
   expected:u64 = call(ip,ii) {"function":"d327l_load"}
   reference_ok:bool = call(expected,ii) {"function":"d327l_reference_word"}
   actual_ok:bool = call(actual,expected,ii) {"function":"d327l_same_current"}
   valid:bool = bool.and(reference_ok,actual_ok)
   one:u64 = const() {"value":1}
   next:u64 = int.add.wrap(ii,one)
   branch valid loop(ir,ip,next) no()
 block yes()
   accepted:bool = const() {"value":true}
   ret(accepted)
 block no()
   rejected:bool = const() {"value":false}
   ret(rejected)
 '''))
 result.append(fn("d327l_tables","config:u64","bool",READ,r'''
 block start(config:u64)
   at0:u64 = const() {"value":3}
   at1:u64 = const() {"value":4}
   at2:u64 = const() {"value":5}
   at3:u64 = const() {"value":6}
   root0:u64 = call(config,at0) {"function":"d327l_load"}
   root1:u64 = call(config,at1) {"function":"d327l_load"}
   reference0:u64 = call(config,at2) {"function":"d327l_load"}
   reference1:u64 = call(config,at3) {"function":"d327l_load"}
   parents0:bool = call(root0) {"function":"d327l_parents"}
   parents1:bool = call(root1) {"function":"d327l_parents"}
   parents_ok:bool = bool.and(parents0,parents1)
   branch parents_ok first(root0,root1,reference0,reference1) no()
 block first(fr0:u64,fr1:u64,fp0:u64,fp1:u64)
   first_ok:bool = call(fr0,fp0) {"function":"d327l_table"}
   branch first_ok second(fr1,fp1) no()
 block second(sr1:u64,sp1:u64)
   second_ok:bool = call(sr1,sp1) {"function":"d327l_table"}
   ret(second_ok)
 block no()
   rejected:bool = const() {"value":false}
   ret(rejected)
 '''))
 result.append(fixed_header("d327l_claim_header","config:u64",
  ['  claim_at:u64 = const() {"value":7}',
   '  claim:u64 = call(config,claim_at) {"function":"d327l_load"}'],"claim",
  list(enumerate([3,1,1,0,1339392,6422528,1339392,1]))))
 return result

def state_functions():
 result=[]
 result.append(selected_word("d327l_state_word","index:u64,config:u64","index",
  [(0,STATE_MAGIC),(1,1),(2,256),(3,6422528),(4,1339392),(5,"config"),(6,327),(7,2)]))
 result.append(fn("d327l_state_header","config:u64,state:u64","bool",READ,r'''
 block start(config:u64,state:u64)
   zero:u64 = const() {"value":0}
   jump loop(config,state,zero)
 block loop(lc:u64,ls:u64,index:u64)
   words:u64 = const() {"value":16}
   more:bool = compare.lt(index,words)
   branch more inspect(lc,ls,index) yes()
 block inspect(ic:u64,is:u64,ii:u64)
   token_at:u64 = const() {"value":8}
   token:bool = compare.eq(ii,token_at)
   branch token advance(ic,is,ii) compare(ic,is,ii)
 block compare(cc:u64,cs:u64,ci:u64)
   expected:u64 = call(ci,cc) {"function":"d327l_state_word"}
   actual:u64 = call(cs,ci) {"function":"d327l_load"}
   same:bool = compare.eq(actual,expected)
   branch same advance(cc,cs,ci) no()
 block advance(ac:u64,ast:u64,ai:u64)
   one:u64 = const() {"value":1}
   next:u64 = int.add.wrap(ai,one)
   jump loop(ac,ast,next)
 block yes()
   accepted:bool = const() {"value":true}
   ret(accepted)
 block no()
   rejected:bool = const() {"value":false}
   ret(rejected)
 '''))
 result.append(fn("d327l_state_config","config:u64,state:u64","bool",READ,r'''
 block start(config:u64,state:u64)
   zero:u64 = const() {"value":0}
   jump loop(config,state,zero)
 block loop(lc:u64,ls:u64,index:u64)
   words:u64 = const() {"value":16}
   more:bool = compare.lt(index,words)
   branch more inspect(lc,ls,index) yes()
 block inspect(ic:u64,is:u64,ii:u64)
   start:u64 = const() {"value":16}
   snapshot_at:u64 = int.add.wrap(start,ii)
   expected:u64 = call(ic,ii) {"function":"d327l_load"}
   actual:u64 = call(is,snapshot_at) {"function":"d327l_load"}
   same:bool = compare.eq(actual,expected)
   one:u64 = const() {"value":1}
   next:u64 = int.add.wrap(ii,one)
   branch same loop(ic,is,next) no()
 block yes()
   accepted:bool = const() {"value":true}
   ret(accepted)
 block no()
   rejected:bool = const() {"value":false}
   ret(rejected)
 '''))
 result.append(fn("d327l_state_valid","config:u64,state:u64","bool",READ,r'''
 block start(config:u64,state:u64)
   header:bool = call(config,state) {"function":"d327l_state_header"}
   snapshot:bool = call(config,state) {"function":"d327l_state_config"}
   valid:bool = bool.and(header,snapshot)
   ret(valid)
 '''))
 result.append(fn("d327l_zero","state:u64","bool",READ,r'''
 block start(state:u64)
   zero:u64 = const() {"value":0}
   jump loop(state,zero)
 block loop(ls:u64,index:u64)
   words:u64 = const() {"value":32}
   more:bool = compare.lt(index,words)
   branch more inspect(ls,index) yes()
 block inspect(is:u64,ii:u64)
   actual:u64 = call(is,ii) {"function":"d327l_load"}
   empty:u64 = const() {"value":0}
   clear:bool = compare.eq(actual,empty)
   one:u64 = const() {"value":1}
   next:u64 = int.add.wrap(ii,one)
   branch clear loop(is,next) no()
 block yes()
   accepted:bool = const() {"value":true}
   ret(accepted)
 block no()
   rejected:bool = const() {"value":false}
   ret(rejected)
 '''))
 result.append(fn("d327l_initialize","config:u64,state:u64,expected:u64","u64",ATOMIC,r'''
 block start(config:u64,state:u64,expected:u64)
   zero:u64 = const() {"value":0}
   initial:bool = compare.eq(expected,zero)
   branch initial fresh(config,state) invalid()
 block fresh(fc:u64,fs:u64)
   empty:bool = call(fs) {"function":"d327l_zero"}
   first:u64 = const() {"value":1}
   branch empty header(fc,fs,first) busy()
 block header(hc:u64,hs:u64,index:u64)
   words:u64 = const() {"value":16}
   more:bool = compare.lt(index,words)
   branch more write_header(hc,hs,index) begin_snapshot(hc,hs)
 block write_header(wc:u64,ws:u64,wi:u64)
   value:u64 = call(wi,wc) {"function":"d327l_state_word"}
   eight:u64 = const() {"value":8}
   offset:u64 = int.mul.wrap(wi,eight)
   _ = call(ws,offset,value) {"function":"d327l_store"}
   one:u64 = const() {"value":1}
   next:u64 = int.add.wrap(wi,one)
   jump header(wc,ws,next)
 block begin_snapshot(bc:u64,bs:u64)
   initial_word:u64 = const() {"value":0}
   jump snapshot(bc,bs,initial_word)
 block snapshot(sc:u64,ss:u64,si:u64)
   total:u64 = const() {"value":16}
   another:bool = compare.lt(si,total)
   branch another write_snapshot(sc,ss,si) publish(sc,ss)
 block write_snapshot(pc:u64,ps:u64,pi:u64)
   raw:u64 = call(pc,pi) {"function":"d327l_load"}
   base:u64 = const() {"value":16}
   at:u64 = int.add.wrap(base,pi)
   stride:u64 = const() {"value":8}
   where:u64 = int.mul.wrap(at,stride)
   _ = call(ps,where,raw) {"function":"d327l_store"}
   unit:u64 = const() {"value":1}
   increment:u64 = int.add.wrap(pi,unit)
   jump snapshot(pc,ps,increment)
 block publish(out_config:u64,out_state:u64)
   _ = x86.fence.mfence()
   magic_at:u64 = const() {"value":0}
   magic:u64 = call(magic_at,out_config) {"function":"d327l_state_word"}
   _ = call(out_state,magic_at,magic) {"function":"d327l_store"}
   _ = x86.fence.mfence()
   result:u64 = const() {"value":0}
   ret(result)
 block invalid()
   bad:u64 = const() {"value":18446744073709551594}
   ret(bad)
 block busy()
   occupied:u64 = const() {"value":18446744073709551600}
   ret(occupied)
 '''))
 return result


def token_functions():
 result=[]
 result.append(fn("d327l_active","config:u64,domain:u64","bool",READ,r'''
 block start(config:u64,domain:u64)
   first:u64 = const() {"value":3}
   at:u64 = int.add.wrap(first,domain)
   wanted:u64 = call(config,at) {"function":"d327l_load"}
   actual:u64 = x86.cr3.read()
   same:bool = compare.eq(actual,wanted)
   ret(same)
 '''))
 result.append(fn("d327l_exchange","state:u64,expected:u64,wanted:u64","u64",ATOMIC,r'''
 block start(state:u64,expected:u64,wanted:u64)
   offset:u64 = const() {"value":64}
   address:u64 = int.add.wrap(state,offset)
   observed:u64 = x86.atomic.cmpxchg64(address,expected,wanted)
   exchanged:bool = compare.eq(observed,expected)
   branch exchanged done() stale()
 block done()
   success:u64 = const() {"value":0}
   ret(success)
 block stale()
   changed:u64 = const() {"value":18446744073709551605}
   ret(changed)
 '''))
 result.append(fn("d327l_token","state:u64,expected:u64,domain:u64,operation:u64","u64",ATOMIC,r'''
 block start(state:u64,expected:u64,domain:u64,operation:u64)
   twice:u64 = const() {"value":2}
   one:u64 = const() {"value":1}
   selected:u64 = int.mul.wrap(domain,twice)
   owner:u64 = int.add.wrap(selected,one)
   acquire:bool = compare.eq(operation,one)
   branch acquire free(state,expected,owner) held(state,expected,owner,operation)
 block free(fs:u64,fe:u64,fo:u64)
   mask:u64 = const() {"value":3}
   zero:u64 = const() {"value":0}
   bits:u64 = bit.and(fe,mask)
   aligned:bool = compare.eq(bits,zero)
   branch aligned free_bound(fs,fe,fo) invalid()
 block free_bound(bs:u64,be:u64,bo:u64)
   last_free:u64 = const() {"value":18446744073709551608}
   safe:bool = compare.le(be,last_free)
   branch safe acquire(bs,be,bo) overflow()
 block acquire(as:u64,ae:u64,ao:u64)
   token:u64 = bit.or(ae,ao)
   acquired:u64 = call(as,ae,token) {"function":"d327l_exchange"}
   ret(acquired)
 block held(hs:u64,he:u64,ho:u64,hp:u64)
   owner_mask:u64 = const() {"value":3}
   actual_owner:u64 = bit.and(he,owner_mask)
   correct_owner:bool = compare.eq(actual_owner,ho)
   branch correct_owner held_bound(hs,he,hp) stale()
 block held_bound(ls:u64,le:u64,lp:u64)
   last_held:u64 = const() {"value":18446744073709551611}
   no_wrap:bool = compare.le(le,last_held)
   branch no_wrap choose(ls,le,lp) overflow()
 block choose(cs:u64,ce:u64,cp:u64)
   check_op:u64 = const() {"value":2}
   check:bool = compare.eq(cp,check_op)
   branch check observe(cs,ce) release(cs,ce)
 block observe(os:u64,oe:u64)
   checked:u64 = call(os,oe,oe) {"function":"d327l_exchange"}
   ret(checked)
 block release(rs:u64,re:u64)
   epoch_mask:u64 = const() {"value":18446744073709551612}
   epoch:u64 = bit.and(re,epoch_mask)
   step:u64 = const() {"value":4}
   next_free:u64 = int.add.wrap(epoch,step)
   released:u64 = call(rs,re,next_free) {"function":"d327l_exchange"}
   ret(released)
 block invalid()
   invalid_code:u64 = const() {"value":18446744073709551594}
   ret(invalid_code)
 block stale()
   stale_code:u64 = const() {"value":18446744073709551605}
   ret(stale_code)
 block overflow()
   exhausted:u64 = const() {"value":18446744073709551541}
   ret(exhausted)
 '''))
 return result

def entry_function():
 return fn("f0","config:u64,state:u64,expected:u64,operation:u64","u64",ATOMIC,r'''
 block start(config:u64,state:u64,expected:u64,operation:u64)
   highest:u64 = const() {"value":3}
   known:bool = compare.le(operation,highest)
   branch known quiet(config,state,expected,operation) invalid()
 block quiet(qc:u64,qs:u64,qe:u64,qo:u64)
   flags:u64 = x86.rflags.read()
   if_mask:u64 = const() {"value":512}
   if_bits:u64 = bit.and(flags,if_mask)
   zero:u64 = const() {"value":0}
   excluded:bool = compare.eq(if_bits,zero)
   branch excluded geometry(qc,qs,qe,qo) busy()
 block geometry(gc:u64,gs:u64,ge:u64,go:u64)
   numeric:bool = call(gc,gs) {"function":"d327l_geometry"}
   branch numeric mode(gc,gs,ge,go) invalid()
 block mode(mc:u64,ms:u64,me:u64,mo:u64)
   supported:bool = call() {"function":"d327l_mode"}
   branch supported active(mc,ms,me,mo) invalid()
 block active(ac:u64,ast:u64,ae:u64,ao:u64)
   root0_at:u64 = const() {"value":3}
   root1_at:u64 = const() {"value":4}
   root0:u64 = call(ac,root0_at) {"function":"d327l_load"}
   root1:u64 = call(ac,root1_at) {"function":"d327l_load"}
   cr3:u64 = x86.cr3.read()
   first:bool = compare.eq(cr3,root0)
   second:bool = compare.eq(cr3,root1)
   admitted:bool = bool.or(first,second)
   domain0:u64 = const() {"value":0}
   domain1:u64 = const() {"value":1}
   domain:u64 = select(first,domain0,domain1)
   branch admitted tables(ac,ast,ae,ao,domain) stale()
 block tables(tc:u64,ts:u64,te:u64,to:u64,td:u64)
   mapped:bool = call(tc) {"function":"d327l_tables"}
   branch mapped claim(tc,ts,te,to,td) corrupt()
 block claim(cc:u64,cs:u64,ce:u64,co:u64,cd:u64)
   claimed:bool = call(cc) {"function":"d327l_claim_header"}
   branch claimed current(cc,cs,ce,co,cd) corrupt()
 block current(rc:u64,rs:u64,re:u64,ro:u64,rd:u64)
   still_current:bool = call(rc,rd) {"function":"d327l_active"}
   branch still_current dispatch(rc,rs,re,ro,rd) stale()
 block dispatch(dc:u64,ds:u64,de:u64,do:u64,dd:u64)
   init_op:u64 = const() {"value":0}
   initialize:bool = compare.eq(do,init_op)
   branch initialize init(dc,ds,de) bound(dc,ds,de,do,dd)
 block init(ic:u64,is:u64,ie:u64)
   initialized:u64 = call(ic,is,ie) {"function":"d327l_initialize"}
   ret(initialized)
 block bound(bc:u64,bs:u64,be:u64,bo:u64,bd:u64)
   same:bool = call(bc,bs) {"function":"d327l_state_valid"}
   branch same token(bs,be,bo,bd) corrupt()
 block token(ws:u64,we:u64,wo:u64,wd:u64)
   result:u64 = call(ws,we,wd,wo) {"function":"d327l_token"}
   ret(result)
 block invalid()
   invalid_code:u64 = const() {"value":18446744073709551594}
   ret(invalid_code)
 block busy()
   busy_code:u64 = const() {"value":18446744073709551600}
   ret(busy_code)
 block stale()
   stale_code:u64 = const() {"value":18446744073709551605}
   ret(stale_code)
 block corrupt()
   corrupt_code:u64 = const() {"value":18446744073709551611}
   ret(corrupt_code)
 ''')

def render():
 kept,proof=retained()
 code="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"
 code+="".join([entry_function(),*geometry_functions(),*table_functions(),
                *state_functions(),*token_functions(),*kept])
 bodies=functions(code)
 calls=set(re.findall(r'\{"function":"([^"]+)"\}',code))
 require(calls<=set(bodies),"Closed privileged call graph")
 require(len(bodies)==len(set(bodies)),"Unique functions")
 require("x86.cr3.write" not in code and "x86.invlpg" not in code,"Lease must not install mappings")
 return code,proof

def contract(source,proof):
 return {
  "schema":"heptakernel.directory-workspace327-lease-abi.v1",
  "source":SOURCE.relative_to(ROOT).as_posix(),"source_bytes":len(source.encode()),
  "source_sha256":sha(source.encode()),"profile":"hepta.hia.program.kernel-tlb.v1",
  "export":"f0","parameters":["config:u64","state:u64","expected_token:u64","operation:u64"],
  "result":"u64 status","effects":["privilege","atomic","read","write","trap"],
  "imports":[],
  "operations":{"initialize":0,"acquire":1,"check":2,"release":3},
  "statuses":{"success":0,"invalid_shape_mode_operation":-22,"if_enabled_or_state_not_fresh":-16,
              "stale_root_owner_or_token":-11,"mapping_claim_or_state_mismatch":-5,"epoch_exhausted":-75},
  "config_bytes":128,"state_bytes":256,"token_byte_offset":64,
  "config_words":["HKD327C1","version_1","resident_end","root0","root1",
                  "reference0","reference1","claim_control","workspace_base",
                  "workspace_bytes","logical_owner_bytes","guard_low","guard_high",
                  "bound_state_address","reserved_zero","reserved_zero"],
  "state_header_words":["HKD327L1","version_1","state_bytes_256","workspace_base",
                         "workspace_bytes","bound_config_address","pages_327","domains_2",
                         "atomic_token","reserved_zero","reserved_zero","reserved_zero",
                         "reserved_zero","reserved_zero","reserved_zero","reserved_zero"],
  "state_config_snapshot":[128,256],
  "geometry":{"resident_minimum":4194304,"resident_end_maximum":6152192,
              "region_sizes":[128,256,24576,24576,24576,24576,24640],
              "region_alignments":[8,64,4096,4096,4096,4096,8],
              "all_seven_regions_pairwise_disjoint":True,
              "workspace":[6422528,7761920],"workspace_bytes":1339392,
              "logical_owner_bytes":1336192,"tail_bytes":3200,
              "workspace_words":[1568,1895],"guard_words":[1567,1895],
              "loader_alias_words":[1552,1557],"actual_table_words_per_root":3072,
              "actual_roots_checked":2},
  "token":{"free_low_bits":0,"domain0_held_low_bits":1,"domain1_held_low_bits":3,
           "epoch_step":4,"last_acquirable_free_decimal":str(MASK-7),
           "last_admissible_held_decimal":str(MASK-4),
           "exhausted_free_decimal":str(MASK-3),
           "acquire":"CAS(expected_free, expected_free | (2*actual_domain+1))",
           "check":"CAS(expected_held, expected_held)",
           "release":"CAS(expected_held, (expected_held & ~3)+4)",
           "stale_expected_never_replaced":True,"owner_is_actual_cr3":True,
           "no_multifield_owner_publication":True},
  "checks":{"if_clear":True,"original_4level_nx_no_pcid_no_pge_mode":True,
            "current_cr3_is_one_bound_root":True,"current_cr3_reread_after_tables":True,
            "six_parent_links_per_root":True,"complete_3072_words_per_root":True,
            "reference_workspace_words_canonical_rw_nx_supervisor":True,
            "both_guards_and_all_aliases_exact_zero_in_each_root":True,
            "actual_words_follow_original_monotone_ad_relation":True,
            "successful_claim_header_words":[3,1,1,0,1339392,6422528,1339392,1],
            "claim_record_body_revalidated_in_this_entry":False,
            "exact_config_snapshot_and_state_header":True,
            "state_address_bound_by_config":True,"config_address_bound_by_state":True},
  "write_scope":{"initialization":"Fresh 256-byte state only; publish magic after header and snapshot.",
                 "acquire_check_release":"One aligned 64-bit token word only.",
                 "workspace_payload_writes":0,"workspace_tail_writes":0,
                 "page_table_writes":0,"cr3_writes":0,
                 "mapping_damage_does_not_unlock":True,"failed_request_does_not_clear_held_token":True},
  "retained_helpers":{"complete_function_inverses":proof,"count":len(proof),
                       "new_functions":[name for name in functions(source)
                                        if name not in {row["derived_function"] for row in proof}]},
  "inputs":pinned_inputs(),
  "caller_preconditions":[
   "One canonical protected config/state pair owns this physical workspace; callers may not clone lease authority.",
   "The full admitted 327 claim/RAM record and both complete ordinary retirement candidates were checked before initialization.",
   "References are immutable admitted post-activation table images, not caller-chosen unauthenticated tables.",
   "Both actual loader-alias retirements and activations completed under the preceding bound executable chain.",
   "All seven numeric extents are genuinely owned resident storage and do not overlap executable text or any active stack.",
   "Exclusive BSP authority excludes concurrent SMP and NMI mutation of config, state, references, claim and both tables; IF alone does not prove this.",
   "The actual caller retains its acquired expected token across the protected directory operation and releases only after completion.",
   "Only the initial claim clears the full payload; lease operations preserve all owner, transaction and tail bytes.",
   "Default system/image lifetimes, PIT/TLS scheduling and whole-image stacks require independent integration proofs."
  ],
  "scope":{"source_only":True,"compiled":False,"guest_executions":0,"privileged_calls":0,
           "actual_lease_qualified":False,"default_runtime_adopted":False,
           "full_linux_acceptance":"HOLD"},
 }

def expected():
 source,proof=render()
 return source,contract(source,proof)

def verify_bytes(source,supplied):
 wanted,canonical=expected()
 require(source==wanted,"Lease source differs")
 require(supplied==canonical,"Lease ABI differs")
 return canonical

def check():
 return verify_bytes(SOURCE.read_text(),json.loads(ABI.read_text()))

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--check",action="store_true")
 args=parser.parse_args()
 if args.check:result=check()
 else:
  source,result=expected()
  SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
  SOURCE.write_text(source);ABI.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
  check()
 print(json.dumps({"status":"PASS","source":result["source"],"source_bytes":result["source_bytes"],
                   "source_sha256":result["source_sha256"],
                   "retained_helpers":result["retained_helpers"]["count"],
                   "new_functions":len(result["retained_helpers"]["new_functions"]),
                   "new_hia_compiler_processes":0,"new_privileged_calls":0,"new_guest_executions":0},sort_keys=True))

if __name__=="__main__":main()
