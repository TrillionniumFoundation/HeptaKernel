#!/usr/bin/env python3
"""Selected ordinary supplied numerical fixture rows, same prebuilt exact images."""
import argparse,ctypes as C,hashlib,json,os,pathlib as P,re,struct,collections,base64
p=argparse.ArgumentParser()
for k in ('plan-receipt','actual-receipt','prior-receipt','source-stage','forward','reverse','prior-byte-receipt','prior-sched-receipt','prior-block-receipt','prior-abi-receipt'):p.add_argument('--'+k,type=P.Path,required=True)
p.add_argument('--recipe-root',type=P.Path,action='append',required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-six-pr-selected-entry-mathscalar-extension-v1-lock.json').read_text())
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
signatures={};owner={};sel=set()
for row in selected:
 f=row['source'];b=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']);t=b.decode()
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',t,re.M)}
 for n in row['exports']:
  assert n not in signatures;signatures[n]=fs[n];owner[n]=row['object_sha256']
  if 442 in row['approved_lane_occurrences'] and n not in prior_names and fs[n][0]!=['readbuf','mutbuf']:sel.add(n)
assert len(signatures)==477 and len(sel)==50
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




import math
U32=(1<<32)-1;I64MIN=-(1<<63);I64MAX=(1<<63)-1
for lib in libs:
 def q(op,args,want):invoke(lib,op,args,want,label='prior independent ordinary scalar model')
 for aa,bb,cc,dd in ((1,2,3,4),(M,M,0,1),(123,456,789,10)):
  val=(aa*bb+cc)//dd;fits=val<=M
  for suffix in ('scalar','linked'):
   q('mul_u64_add_u64_div_u64_generic_'+suffix,[aa,bb,cc,dd],min(M,val));q('mul_u64_add_u64_div_u64_fit_'+suffix,[aa,bb,cc,dd],int(fits))
 q('integer_negative',[7,M],1);q('integer_negative',[3,M],0)
 q('integer_addsub_wrap',[M,1,True],0);q('integer_addsub_wrap',[0,1,False],M)
 q('integer_addsub_signed_overflow',[6,0x7fffffff,1,0x80000000,0xffffffff80000000,True],1)
 q('integer_addsub_signed_overflow',[7,I64MAX,1,1<<63,1<<63,True],1)
 q('integer_addsub_signed_overflow',[7,1,1,2,2,True],0)
 q('integer_division_min_overflow',[7,1<<63,M],1);q('integer_division_min_overflow',[3,1<<63,M],0)
 for b in (False,True):q('bool_to_u64',[b],int(b))
 q('mult_frac_i32_domain_ok',[9,2,3],1);q('mult_frac_i32_domain_ok',[9,2,0],0)
 q('add_u64_u32_scalar',[M,1],0);q('mul_u64_u32_div_scalar',[9,7,3],21);q('mul_u64_u32_div_fit_scalar',[M,2,1],0);q('mul_u64_u32_div_fit_scalar',[9,7,3],1)
 q('narrow_abs_diff_strict_ok',[4,1,2],1);q('narrow_abs_diff_strict_ok',[4,0x80000000,0x7fffffff],0)
 for x in (1,2,3,U32):
  q('ilog2_u32_fallback',[x],x.bit_length()-1);q('rounddown_pow2_value',[x],1<<(x.bit_length()-1));q('is_power_of_2_32',[x],int(x&(x-1)==0));q('rounddown_pow2_32_value',[x],1<<(x.bit_length()-1));q('bits_per_32',[x],x.bit_length())
 q('math64_round_mixed_flags',[0,3,3,9,4],0);q('math64_round_mixed_flags',[0,3,3,9,0],2)
 q('generic32_div_s64_rem',[-13,5],-3);q('generic32_div64_s64_strict_ok',[-13,5],1);q('generic32_div64_s64_strict_ok',[I64MIN,1],0)
 q('check_add_u64_flag',[M,1],1);q('check_sub_u64_flag',[0,1],1);q('check_add_i64_flag',[I64MAX,1],1);q('check_sub_i64_flag',[I64MIN,1],1)
 q('check_shl_result_u64',[M,1],(M<<1)&M);q('check_shl_result_u64',[9,64],9);q('check_shl_u64_flag',[M,1],1);q('check_shl_u64_flag',[9,1],0);q('check_shl_i64_flag',[I64MAX,1],1);q('check_shl_i64_flag',[9,1],0)
 for x in (0,1,U32,M):q('int_sqrt32',[x],math.isqrt(x&U32))
 q('intlog10_scalar',[1],0)
 for v,b,ad,shift in ((9,7,3,2),(M,U32,1,65)):
  q('mul_u64_u32_shr_scalar',[v,b,shift],((v*b)>>shift)&M);q('mul_u64_u32_add_u64_shr_scalar',[v,b,ad,shift],((v*b+ad)>>shift)&M)
 for suffix in ('value','value_linked'):
  q('max_t_'+suffix,[3,4,9],9);q('min3_'+suffix,[3,4,9,7],4);q('max3_'+suffix,[3,4,9,7],9);q('min_not_zero_'+suffix,[3,0,9],9)
 q('mult_frac_i64_wrap_scalar',[9,5,2],22);q('mult_frac_i64_strict_ok',[9,5,2],1);q('mult_frac_i64_domain_ok',[9,5,2],1);q('mult_frac_i64_domain_ok',[9,5,0],0)
 for suffix in ('','_linked'):
  q('lcm32'+suffix,[12,18],36);q('lcm_not_zero64'+suffix,[0,18],18)
 for d in (1,3,U32):
  l=(d-1).bit_length();m=((1<<32)*((1<<l)-d)//d+1)&U32;s1=min(l,1);s2=max(l-1,0)
  q('reciprocal_value_packed',[d],m|(s1<<32)|(s2<<40));q('reciprocal_divide_scalar',[123,m,s1,s2],123//d)
end=resource();tested=set(entries);assert tested==sel,(tested,sel-tested)
print(json.dumps(dict(scope=lock['scope'],same_exact_linked_images=[x['sha256'] for x in actual['ordered_link_images']],direct_this_extension=len(tested),new_direct_unique=len(tested-prior_names),prior_direct_unique=len(prior_names),cumulative_direct_unique=len(tested|prior_names),remaining_not_directly_sampled=477-len(tested|prior_names),actual_native_calls=sum(counts.values()),original_C_new_calls=0,actual_rebuilds=0,held_objects=103,canary_checks_every_view=True,actual_guard_page_read_proof_claimed=False,entries=entries,transcript_sha256=digest.hexdigest(),resource_before=start,resource_after=end,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
