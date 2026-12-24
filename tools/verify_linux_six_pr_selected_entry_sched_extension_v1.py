#!/usr/bin/env python3
"""Selected ordinary supplied numerical fixture rows, same prebuilt exact images."""
import argparse,ctypes as C,hashlib,json,os,pathlib as P,re,struct,collections,base64
p=argparse.ArgumentParser()
for k in ('plan-receipt','actual-receipt','prior-receipt','source-stage','forward','reverse','prior-byte-receipt'):p.add_argument('--'+k,type=P.Path,required=True)
p.add_argument('--recipe-root',type=P.Path,action='append',required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-six-pr-selected-entry-sched-extension-v1-lock.json').read_text())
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

def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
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
signatures={};owner={};sel=set()
for row in selected:
 f=row['source'];b=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']);t=b.decode()
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',t,re.M)}
 for n in row['exports']:
  assert n not in signatures;signatures[n]=fs[n];owner[n]=row['object_sha256']
  if 439 in row['approved_lane_occurrences'] and n not in prior_names and not n.startswith('native_linux_times_'):sel.add(n)
assert len(signatures)==477 and len(sel)==15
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

ERR=M-21
def pack(ws):return struct.pack('<'+'Q'*len(ws),*ws)
def pad(b,n,c=b'\x91'):assert len(b)<=n;return b+c*(n-len(b))
for lib in libs:
 def q(op,args,want,outputs=None):invoke(lib,'sched_'+op,args,want,outputs)
 # Original copied PELT decay model explicit cutoff, no updating actual state.
 q('pelt_decay_scalar',[123,2017],0)
 q('pelt_segments_scalar',[2017,10,30],47742-1024+30)
 q('calc_load_scalar_lp64',[2048,1884,4096],(2048*1884+4096*(2048-1884)+2047)>>11)
 for ws in [(0,0,0),(2048,4096,6154)]:
  z=[]
  for w in ws:
   r=(w+10)&M;z.extend((r//2048,(r%2048)*100//2048))
  out=V(b'\x91'*48);q('loadavg_fields_lp64',[V(pack(ws)),out],0,{out:pack(z)})
 for ws in [(0,0,0,0,0,0),(1,2,3,4,5,6)]:
  b=' '.join(f'{ws[i]}.{ws[i+1]:02d}' for i in (0,2,4)).encode()
  for op in ('loadavg_decimal_values','loadavg_decimal_values_v2'):
   out=V(b'\x91'*72);q(op,[V(pack(ws)),out],len(b),{out:pad(b,72)})
 out=V(b'\x91'*32);q('decimal_pair_at',[out,1,123,4],6,{out:pad(b'\x91123.04',32)})
 out=V(b'\x91'*32);q('decimal_pair_at',[out,1,123,100],ERR)
 for ws in [(0,0,0),(123,420000000,9000000000)]:
  s,n,idle=ws;z=(s,n//10000000,idle//1000000000,idle%1000000000//10000000)
  out=V(b'\x91'*32);q('proc_uptime_fields_lp64',[V(pack(ws)),out],0,{out:pack(z)})
  b=f'{z[0]}.{z[1]:02d} {z[2]}.{z[3]:02d}\n'.encode();out=V(b'\x91'*48);q('uptime_decimal_values',[V(pack(z)),out],len(b),{out:pad(b,48)})
 out=V(b'\x91'*32);q('proc_uptime_fields_lp64',[V(pack((0,1000000000,0))),out],ERR)
 for vals in [(0,)*10,tuple(range(1,11))]:
  ws=(1,*vals,*([0]*30));z=(sum(vals),*vals);i=V(pack(ws));out=V(b'\x91'*88)
  q('proc_softirq_sum_lp64',[i,out],0,{out:pack(z)})
  scratch=pack(z)+b'softirq \0 \0';b=b'softirq '+b' '.join(str(i).encode() for i in z)+b'\n'
  out=V(b'\x91'*140);q('supplied_count_line',[V(scratch),out],len(b),{out:pad(b,140)})
  out=V(b'\x91'*140);w=V(b'\xa5'*99);q('supplied_count_raw_line',[i,w,out],len(b),{out:pad(b,140),w:scratch})
  raw=tuple(v*10000000 for v in vals);order=(0,1,2,5,6,4,3,7,8,9);rr=tuple(raw[i] for i in order);tt=tuple(v//10000000 for v in rr);label=b'cpu  \0 \0';b=b'cpu  '+b' '.join(str(i).encode() for i in tt)+b'\n'
  out=V(b'\x91'*216);q('stat_tick_line_v2',[V(pack(tt)+label),out],len(b),{out:pad(b,216)})
  out=V(b'\x91'*216);w=V(b'\xa5'*168);q('stat_raw_line',[V(pack((1,*raw,*([0]*30)))),w,out],len(b),{out:pad(b,216),w:pack(rr+tt)+label})
 for op,sz,cap in [('stat_raw_line',168,216),('supplied_count_raw_line',99,140)]:
  out=V(b'\x91'*cap);w=V(b'\xa5'*sz);q(op,[V(pack((5,*([0]*40)))),w,out],ERR)
 for ws in [(1,2,3,4,5,6,7,2,9,3,12)]:
  aa,af,ia,iff,rec,unrec,tot,hi,fre,hif,profile=ws;z=tuple(v<<(profile-10)&M for v in (aa+af,ia+iff,tot-hi,fre-hif,rec+unrec));labels=tuple(x.encode() for x in ('Active:         ','Inactive:       ','LowTotal:       ','LowFree:        ','Slab:           '));scratch=pack(z)+b''.join(x+b'\0' for x in labels)+b' kB\n';b=b''.join(x+f'{v:8d}'.encode()+b' kB\n' for x,v in zip(labels,z))
  out=V(b'\x91'*216);w=V(b'\xa5'*129);q('meminfo_raw_lines',[V(pack(ws)),w,out],len(b),{out:pad(b,216),w:scratch})
  out=V(b'\x91'*216);w=V(b'\xa5'*129);q('meminfo_raw_lines',[V(pack((*ws[:-1],13))),w,out],ERR)
end=resource();tested=set(entries);assert tested==sel,(tested,sel-tested)
print(json.dumps(dict(scope=lock['scope'],same_exact_linked_images=[x['sha256'] for x in actual['ordered_link_images']],direct_this_extension=len(tested),new_direct_unique=len(tested-prior_names),prior_direct_unique=len(prior_names),cumulative_direct_unique=len(tested|prior_names),remaining_not_directly_sampled=477-len(tested|prior_names),actual_native_calls=sum(counts.values()),original_C_new_calls=0,actual_rebuilds=0,held_objects=103,canary_checks_every_view=True,actual_guard_page_read_proof_claimed=False,entries=entries,transcript_sha256=digest.hexdigest(),resource_before=start,resource_after=end,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
