#!/usr/bin/env python3
"""Selected ordinary supplied numerical fixture rows, same prebuilt exact images."""
import argparse,ctypes as C,hashlib,json,os,pathlib as P,re,struct,collections,base64
p=argparse.ArgumentParser()
for k in ('plan-receipt','actual-receipt','prior-receipt','source-stage','forward','reverse','prior-byte-receipt','prior-sched-receipt','prior-block-receipt','prior-abi-receipt','prior-mathscalar-receipt'):p.add_argument('--'+k,type=P.Path,required=True)
p.add_argument('--recipe-root',type=P.Path,action='append',required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-six-pr-selected-entry-mathbuf-extension-v1-lock.json').read_text())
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
signatures={};owner={};sel=set()
for row in selected:
 f=row['source'];b=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']);t=b.decode()
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',t,re.M)}
 for n in row['exports']:
  assert n not in signatures;signatures[n]=fs[n];owner[n]=row['object_sha256']
  if 442 in row['approved_lane_occurrences'] and n not in prior_names and fs[n][0]==['readbuf','mutbuf']:sel.add(n)
assert len(signatures)==477 and len(sel)==19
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
def pack(*ws):return struct.pack('<'+'Q'*len(ws),*[w&M for w in ws])
for lib in libs:
 def q(op,ws,z):
  raw=pack(*ws);want=pack(*z);out=V(b'\xa5'*len(want));invoke(lib,op,[V(raw),out],0,{out:want},'prior independent copied arithmetic model')
 def bad(op,ws,n):
  raw=pack(*ws);out=V(b'\xa5'*n);invoke(lib,op,[V(raw),out],ERR,label='prior invalid numeric shape/domain no-write')
 q('math64_div_values',(0,13,5),(2,3));q('math64_div_values',(1,-13,5),(-2,-3));bad('math64_div_values',(0,1,0),16)
 q('math_abs_frac_values',(0,9,5,2),(22,));q('math_abs_frac_values',(3,-13,0,0),(13,));bad('math_abs_frac_values',(0,9,5,0),8)
 q('narrow_math_values',(0,9,7,3),(21,0));q('narrow_math_values',(2,9,7,0),(63,0));bad('narrow_math_values',(0,9,7,0),16)
 q('math64_round_values',(0,9,0,4),(3,0));q('math64_round_values',(2,9,0,4),(2,0));bad('math64_round_values',(0,9,0,0),16)
 q('signed_mul_shift_values',(0,-9,7,2),(-15,));q('signed_mul_shift_values',(0,9,7,2),(15,));bad('signed_mul_shift_values',(0,9,7,128),8)
 q('rational_best_approximation',(3,5,100,100),(3,5));q('rational_best_approximation',(1,2,100,100),(1,2))
 q('iter_div_u64_values',(0,13,5),(2,3));q('iter_div_u64_values',(1,13,5),(2,3));bad('iter_div_u64_values',(0,13,0),16)
 for op in ('wide_mul_div_values','wide_mul_div_linked_values'):
  q(op,(0,9,7,3,2),(33,0));q(op,(0,M,M,0,1),(M,1));bad(op,(0,9,7,3,0),16)
 q('mixed_integer_overflow_values',(0,3,3,3,M,1),(0,1));q('mixed_integer_overflow_values',(0,3,3,3,9,7),(16,0));bad('mixed_integer_overflow_values',(4,3,3,3,9,7),16)
 q('wide_mul_shift_values',(0,9,7,0,2),(15,));q('wide_mul_shift_values',(4,9,7,3,2),(16,));bad('wide_mul_shift_values',(0,9,7,0,128),8)
 q('int_log',(1,),(0,0,0));q('int_log',(0,),(0,0,2))
 d=7;l=(d-1).bit_length();m=((1<<32)*((1<<l)-d)//d+1)&U32;s1=min(l,1);s2=max(l-1,0)
 q('reciprocal_div_values',(0,17,d,0,0),(m,s1,s2,17//d));q('reciprocal_div_values',(1,17,m,s1,s2),(m,s1,s2,17//d));bad('reciprocal_div_values',(0,17,0,0,0),32)
 q('integer_overflow_values',(0,M,1),(0,1));q('integer_overflow_values',(1,9,7),(2,0));bad('integer_overflow_values',(99,9,7),16)
 q('div_u64_values',(13,5),(2,3));bad('div_u64_values',(13,0),16)
 for op in ('polynomial_calc_linked','polynomial_calc'):
  q(op,(9,2,0,12,1,1),(6,));q(op,(9,2,1,4,2,1,0,6,1,1),(12,))
 q('math_align_values',(0,9,4),(12,0));q('math_align_values',(1,9,4),(8,0));bad('math_align_values',(8,9,0),16)
 q('slow_prime_values',(0,2),(1,));q('slow_prime_values',(1,4),(5,));bad('slow_prime_values',(2,17),8)
end=resource();tested=set(entries);assert tested==sel,(tested,sel-tested)
print(json.dumps(dict(scope=lock['scope'],same_exact_linked_images=[x['sha256'] for x in actual['ordered_link_images']],direct_this_extension=len(tested),new_direct_unique=len(tested-prior_names),prior_direct_unique=len(prior_names),cumulative_direct_unique=len(tested|prior_names),remaining_not_directly_sampled=477-len(tested|prior_names),actual_native_calls=sum(counts.values()),original_C_new_calls=0,actual_rebuilds=0,held_objects=103,canary_checks_every_view=True,actual_guard_page_read_proof_claimed=False,entries=entries,transcript_sha256=digest.hexdigest(),resource_before=start,resource_after=end,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
