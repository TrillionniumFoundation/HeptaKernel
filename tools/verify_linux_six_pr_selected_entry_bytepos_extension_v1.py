#!/usr/bin/env python3
"""Selected ordinary supplied numerical fixture rows, same prebuilt exact images."""
import argparse,ctypes as C,hashlib,json,os,pathlib as P,re,struct,collections,base64
p=argparse.ArgumentParser()
for k in ('plan-receipt','actual-receipt','prior-receipt','source-stage','forward','reverse','prior-byte-receipt','prior-sched-receipt','prior-block-receipt','prior-abi-receipt','prior-mathscalar-receipt','prior-mathbuf-receipt'):p.add_argument('--'+k,type=P.Path,required=True)
p.add_argument('--recipe-root',type=P.Path,action='append',required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-six-pr-selected-entry-bytepos-extension-v1-lock.json').read_text())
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
prior=json.loads(check(a.prior_abi_receipt.read_bytes(),lock['prior_abi_receipt']))
for n,x in prior['shards'].items():prior_names.update(k for k,v in json.loads(check((a.prior_abi_receipt.parent/n).read_bytes(),x)))
assert len(prior_names)==408
prior=json.loads(check(a.prior_mathscalar_receipt.read_bytes(),lock['prior_mathscalar_receipt']))
for n,x in prior['shards'].items():prior_names.update(k for k,v in json.loads(check((a.prior_mathscalar_receipt.parent/n).read_bytes(),x)))
assert len(prior_names)==458
prior=json.loads(check(a.prior_mathbuf_receipt.read_bytes(),lock['prior_mathbuf_receipt']))
for n,x in prior['shards'].items():prior_names.update(k for k,v in json.loads(check((a.prior_mathbuf_receipt.parent/n).read_bytes(),x)))
assert len(prior_names)==477
signatures={};owner={};sel=set()
for row in selected:
 f=row['source'];b=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']);t=b.decode()
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',t,re.M)}
 for n in row['exports']:
  assert n not in signatures;signatures[n]=fs[n];owner[n]=row['object_sha256']
  if 438 in row['approved_lane_occurrences']:sel.add(n)
assert len(signatures)==477 and len(sel)==194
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






def pad(b,n):assert len(b)<=n;return b+b'\x91'*(n-len(b))
for lib in libs:
 def q(op,args,want,outputs=None):invoke(lib,op,args,want,outputs,'prior positive ordinary copied string/byte model')
 for order in ('le','be'):
  data=(42).to_bytes(8,'little' if order=='le' else 'big');q('get_unaligned_'+order+'64',[V(data),0],42)
 q('strnlen',[V(b'ab\0'),3],2);q('strlen',[V(b'ab\0')],2)
 q('memchr',[V(b'abc'),98,3],1);q('memchr_inv',[V(b'aab'),97,3],2)
 q('memcmp',[V(b'abc'),V(b'abc'),3],0)
 v=V(b'abab\0')
 q('strchr',[v,98],1);q('strchrnul',[v,99],4);q('strrchr',[v,98],3)
 q('strnchr',[v,4,98],1);q('strnchrnul',[v,4,99],4)
 q('strpbrk',[v,V(b'b\0')],1);q('strspn',[v,V(b'ab\0')],4);q('strcspn',[v,V(b'b\0')],1)
 q('strstr',[v,V(b'ba\0')],1);q('strnstr',[v,V(b'ba\0'),4],1)
 q('memcmp',[V(b'abc'),V(b'abc'),3],0)
 for op in ('strcmp','strcasecmp'):
  q(op,[V(b'abc\0'),V(b'abc\0')],0)
 for op in ('strncmp','strncasecmp'):
  q(op,[V(b'abc\0'),V(b'abc\0'),4],0)
 for op in ('strcpy','stpcpy'):
  out=V(b'\x91'*8);q(op,[out,V(b'ab\0')],2 if op=='stpcpy' else 0,{out:pad(b'ab\0',8)})
 for op in ('strcat','strncat','strlcat'):
  out=V(pad(b'ab\0',8));args=[out,V(b'cd\0')]+([2] if op=='strncat' else [8] if op=='strlcat' else [])
  q(op,args,4 if op=='strlcat' else 0,{out:pad(b'abcd\0',8)})
 for op in ('string_upper','string_lower'):
  out=V(b'\x91'*8);q(op,[out,V(b'AbC\0')],0,{out:pad(b'ABC\0' if op=='string_upper' else b'abc\0',8)})
 for op in ('sized_strscpy_scalar','sized_strscpy_aligned'):
  out=V(b'\x91'*8);q(op,[out,V(b'ab\0\x91\x91\x91\x91\x91'),8],2,{out:(b'ab'+b'\0'*6) if op.endswith('aligned') else pad(b'ab\0',8)})
 out=V(b'\x91'*8);q('hex_dump_to_buffer',[out,V(b'AB'),(16<<32)|1,0],5,{out:pad(b'41 42\0',8)})
 out=V(b'\x91'*2);q('nls_default_uni2char',[out,65,1],1,{out:b'A\x91'})
 out=V(b'\x91'*4);q('nls_default_char2uni',[V(b'A'),out,1],1,{out:b'A\0\x91\x91'})
 src=V(b'\xc3\xa9');out=V(b'\x91'*8);q('utf8_to_utf32',[src,2,out],2,{out:struct.pack('<I',0xe9)+b'\x91'*4});q('utf8_decode_token',[src,0,2],(2<<32)|0xe9)
end=resource();tested=set(entries);assert tested<=sel
print(json.dumps(dict(scope=lock['scope'],same_exact_linked_images=[x['sha256'] for x in actual['ordered_link_images']],direct_this_extension=len(tested),new_direct_unique=len(tested-prior_names),prior_direct_unique=len(prior_names),cumulative_direct_unique=len(tested|prior_names),remaining_not_directly_sampled=477-len(tested|prior_names),actual_native_calls=sum(counts.values()),original_C_new_calls=0,actual_rebuilds=0,held_objects=103,canary_checks_every_view=True,actual_guard_page_read_proof_claimed=False,entries=entries,transcript_sha256=digest.hexdigest(),resource_before=start,resource_after=end,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
