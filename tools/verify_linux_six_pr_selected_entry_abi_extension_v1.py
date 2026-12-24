#!/usr/bin/env python3
"""Selected ordinary supplied numerical fixture rows, same prebuilt exact images."""
import argparse,ctypes as C,hashlib,json,os,pathlib as P,re,struct,collections,base64
p=argparse.ArgumentParser()
for k in ('plan-receipt','actual-receipt','prior-receipt','source-stage','forward','reverse','prior-byte-receipt','prior-sched-receipt','prior-block-receipt'):p.add_argument('--'+k,type=P.Path,required=True)
p.add_argument('--recipe-root',type=P.Path,action='append',required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-six-pr-selected-entry-abi-extension-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,e):assert all(e[k]==v for k,v in ident(b).items());return b
def pick(roots,f):
 for r in roots:
  p=r/f['path']
  if p.is_file():
   b=p.read_bytes()
   if all(f[k]==v for k,v in ident(b).items()):return b
 raise ValueError(f['path'])
recipes={f['path']:pick(a.recipe_root,f) for f in lock['prior_recipe_files']}

def resource(path=a.forward):
 s=os.statvfs(path);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
 return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
plan=json.loads(check(a.plan_receipt.read_bytes(),lock['selected_plan_receipt']));parts={}
for n,x in plan['shards'].items():
 if n.startswith(('selected_rows-','held_rows-')):parts[n]=json.loads(check((a.plan_receipt.parent/n).read_bytes(),x))
selected=sum([v for n,v in sorted(parts.items()) if n.startswith('selected_rows-')],[]);held=sum([v for n,v in sorted(parts.items()) if n.startswith('held_rows-')],[])
assert len(selected)==180 and len(held)==103
actual=json.loads(check(a.actual_receipt.read_bytes(),lock['actual_link_receipt']))['terminal_summary']
for i,f in enumerate((a.forward,a.reverse)):assert hashlib.sha256(f.read_bytes()).hexdigest()==actual['ordered_link_images'][i]['sha256']
libs=[C.CDLL(str(f.resolve())) for f in (a.forward,a.reverse)]
prior=json.loads(check(a.prior_receipt.read_bytes(),lock['prior_extension_receipt']));prior_names=set(prior['terminal_summary']['baseline_direct_exports'])
for n,x in prior['shards'].items():prior_names.update(k for k,v in json.loads(check((a.prior_receipt.parent/n).read_bytes(),x)))
assert len(prior_names)==168
prior=json.loads(check(a.prior_byte_receipt.read_bytes(),lock['prior_byte_receipt']))
for n,x in prior['shards'].items():prior_names.update(k for k,v in json.loads(check((a.prior_byte_receipt.parent/n).read_bytes(),x)))
assert len(prior_names)==357
prior=json.loads(check(a.prior_sched_receipt.read_bytes(),lock['prior_sched_receipt']))
for n,x in prior['shards'].items():prior_names.update(k for k,v in json.loads(check((a.prior_sched_receipt.parent/n).read_bytes(),x)))
assert len(prior_names)==372
prior=json.loads(check(a.prior_block_receipt.read_bytes(),lock['prior_block_receipt']))
for n,x in prior['shards'].items():prior_names.update(k for k,v in json.loads(check((a.prior_block_receipt.parent/n).read_bytes(),x)))
assert len(prior_names)==391
signatures={};owner={};sel=set()
for row in selected:
 f=row['source'];b=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']);t=b.decode()
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',t,re.M)}
 for n in row['exports']:
  assert n not in signatures;signatures[n]=fs[n];owner[n]=row['object_sha256']
  if 441 in row['approved_lane_occurrences'] and n not in prior_names:sel.add(n)
assert len(signatures)==477 and len(sel)==17
M=(1<<64)-1;INVALID=1<<63;EINVALID=(-22)&M;EILSEQ=(-84)&M;Q=C.c_uint64
TYPE={'u64':Q,'i64':C.c_int64,'u32':C.c_uint32,'i32':C.c_int32,'u8':C.c_uint8,'bool':C.c_bool}
class V:
 def __init__(self,data):
  self.n=len(data);self.before=b'\xa9'*16;self.after=b'\xb7'*16;self.buf=C.create_string_buffer(self.before+data+self.after)
 def ptr(self):return C.addressof(self.buf)+16
 def data(self):return self.buf.raw[16:16+self.n]
 def check(self,want):
  assert self.data()==want and self.buf.raw[:16]==self.before and self.buf.raw[16+self.n:16+self.n+16]==self.after
entries={};counts=collections.Counter();digest=hashlib.sha256()
def invoke(lib,operation,args,want,outputs=None,label='prior supplied numeric fixture'):
 n='native_linux_'+operation+('' if operation.endswith('_v2') else '_v1');assert n in sel,n
 types,ret=signatures[n];assert len(types)==len(args) and ret in TYPE
 physical=[];argtypes=[];view_state={};readonly=set();mut=set();logical=[]
 for typ,v in zip(types,args):
  if typ in ('mutbuf','readbuf'):
   obj,ln=v if isinstance(v,tuple) else (v,v.n);assert isinstance(obj,V) and 0<=ln<=obj.n
   data=obj.data();view_state[obj]=data;logical.append(dict(type=typ,length=ln,bytes_hex=data.hex()))
   physical.extend((obj.ptr(),ln));argtypes.extend((C.c_void_p,C.c_size_t));(mut if typ=='mutbuf' else readonly).add(obj)
  else:
   argtypes.append(TYPE[typ]);physical.append(v);logical.append(v)
 f=getattr(lib,n);f.argtypes=argtypes;f.restype=TYPE[ret];got=f(*physical)
 assert int(got)&M==want&M,(n,logical,got,want)
 outputs=outputs or {};assert set(outputs)<=mut
 for v,b in view_state.items():v.check(outputs.get(v,b))
 outcome=[dict(before=view_state[v].hex(),after=outputs.get(v,view_state[v]).hex()) for v in view_state if v in mut]
 rec=dict(fixture=label,inputs=logical,expected_raw_u64=want&M,expected_mutable_views=outcome)
 if n not in entries:entries[n]=dict(object_sha256=owner[n],parameters=types,result=ret,rows=[],actual_calls=0)
 # Only one copy of duplicate order-equal known fixture rows in the record.
 entries[n]['actual_calls']+=1;entries[n]['rows'].append(rec);counts[n]+=1
 digest.update((json.dumps([n,rec],sort_keys=True,separators=(',',':'))+'\n').encode())



ERR=M-21;U32=(1<<32)-1
def pack(ws,w=8):return struct.pack('<'+('Q' if w==8 else 'I')*len(ws),*ws)
def mk(w,r,s,u):
 b=bytearray(112 if w==8 else 64);fmt='<Q' if w==8 else '<I'
 for i,v in enumerate((1,2,3,4,r,5,6,7,s,8)):struct.pack_into(fmt,b,i*w,v)
 struct.pack_into('<H',b,10*w,9);struct.pack_into(fmt,b,11*w,10);struct.pack_into(fmt,b,12*w,11);struct.pack_into('<I',b,13*w,u);return bytes(b)
def scale(raw,w,u):
 fmt='<Q' if w==8 else '<I';maxv=(1<<(w*8))-1;r,s=(struct.unpack_from(fmt,raw,i*w)[0] for i in (4,8))
 if (r+s)*u>maxv:return raw
 b=bytearray(raw)
 for i in (4,5,6,7,8,9,11,12):struct.pack_into(fmt,b,i*w,struct.unpack_from(fmt,raw,i*w)[0]*u&maxv)
 struct.pack_into('<I',b,13*w,1);return bytes(b)
def project(raw,p):
 f=list(struct.unpack_from('<4Q',raw));mem=[struct.unpack_from('<Q',raw,i*8)[0] for i in (4,5,6,7,8,9,11,12)];u=struct.unpack_from('<I',raw,104)[0]
 if u==1 and (mem[0]>U32 or mem[4]>U32):mem=[v//p for v in mem];u=p
 return struct.pack('<10IHH3I8x',*[x&U32 for x in f+mem[:6]],struct.unpack_from('<H',raw,80)[0],0,*[x&U32 for x in mem[6:]],u)
for lib in libs:
 def q(op,raw,want):
  out=V(b'\xa7'*len(want));invoke(lib,op,[V(raw),out],0,{out:want},'prior supplied numerical ABI model')
 def bad(op,raw,n):
  out=V(b'\xa7'*n);invoke(lib,op,[V(raw),out],ERR,label='prior no-write malformed copied view')
 for ws in [(0,0,0,0),(10000000,20000001,0,M)]:
  raw=pack(ws);ticks=tuple(v//10000000 for v in ws)
  q('times_tms_lp64_from_ns',raw,pack(ticks));q('times_tms_ilp32_from_ns',raw,pack([v&U32 for v in ticks],4));q('times_tms_lp64_to_compat',raw,pack([v&U32 for v in ws],4))
 for hz in (100,250,300,1000):
  x=123;raw=pack((x,hz));q('times_compat_jiffies_return_lp64',raw,pack((((x*100)&M)//hz,)));tick=(1000000000+hz//2)//hz;q('times_native_times_return_ilp32',raw,pack(((x if hz==100 else ((x*tick)&M)//10000000)&U32,),4))
 bad('times_compat_jiffies_return_lp64',pack((1,0)),8);bad('times_native_times_return_ilp32',pack((1,0)),4)
 for w,p,op in [(8,4096,'sysinfo_scale'),(4,4096,'sysinfo32_scale_values'),(8,16384,'sysinfo64_scale_large_pages_values'),(4,16384,'sysinfo32_scale_large_pages_values'),(8,32768,'sysinfo_remaining_pages_values'),(4,8192,'sysinfo_remaining_pages_values')]:
  for r,s in ((1,2),(((1<<(w*8))-1),1)):
   raw=mk(w,r,s,p);sc=scale(raw,w,p);q(op,raw,sc)
 for r,s in [(1,2),(1<<30,2)]:
  raw=mk(8,r,s,4096);sc=scale(raw,8,4096);q('compat_sysinfo',raw,project(sc,4096));q('compat_sysinfo_project',sc,project(sc,4096))
 for p,op in [(8192,'compat_sysinfo_large_values'),(32768,'compat_sysinfo_remaining_pages_values')]:
  for r,s in [(1,2),(1<<30,2)]:
   raw=scale(mk(8,r,s,p),8,p);q(op,raw+pack((p,)),project(raw,p))
 for ws in [(0,0,0),(U32,2048,4096)]:
  z=[]
  for v in ws:
   v=(v+10)&U32;z+=[v>>11,((v&2047)*100)>>11]
  q('loadavg_fields_ilp32_values',pack(ws,4),pack(z,4));q('sysinfo_avenrun_ilp32_values',pack((*ws,0,5),4),pack([(v<<5)&U32 for v in ws],4))
 ws=(2048,1884,4096,0,11);l,e,act,n,f=ws
 def calc(exp):return ((l*exp+act*((2048-exp)&U32)+2047)&U32)>>11
 q('loadavg_math_ilp32_values',pack(ws,4),pack((2048,2048,calc(e),calc(2048),1,0),4))
end=resource();tested=set(entries);assert tested==sel,(tested,sel-tested)
print(json.dumps(dict(scope=lock['scope'],same_exact_linked_images=[x['sha256'] for x in actual['ordered_link_images']],direct_this_extension=len(tested),new_direct_unique=len(tested-prior_names),prior_direct_unique=len(prior_names),cumulative_direct_unique=len(tested|prior_names),remaining_not_directly_sampled=477-len(tested|prior_names),actual_native_calls=sum(counts.values()),original_C_new_calls=0,actual_rebuilds=0,held_objects=103,canary_checks_every_view=True,actual_guard_page_read_proof_claimed=False,entries=entries,transcript_sha256=digest.hexdigest(),resource_before=start,resource_after=end,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
