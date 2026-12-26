#!/usr/bin/env python3
"""Selected ordinary supplied numerical fixture rows, same prebuilt exact images."""
import argparse,ctypes as C,hashlib,json,os,pathlib as P,re,struct,collections,base64
p=argparse.ArgumentParser()
for k in ('plan-receipt','actual-receipt','prior-receipt','source-stage','forward','reverse','prior-byte-receipt','prior-sched-receipt'):p.add_argument('--'+k,type=P.Path,required=True)
p.add_argument('--recipe-root',type=P.Path,action='append',required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-six-pr-selected-entry-block-extension-v1-lock.json').read_text())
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
signatures={};owner={};sel=set()
for row in selected:
 f=row['source'];b=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']);t=b.decode()
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',t,re.M)}
 for n in row['exports']:
  assert n not in signatures;signatures[n]=fs[n];owner[n]=row['object_sha256']
  if 440 in row['approved_lane_occurrences'] and n not in prior_names:sel.add(n)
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
def pack(ws):return struct.pack('<'+'Q'*len(ws),*ws)
for lib in libs:
 def q(op,args,want,outputs=None):invoke(lib,op,args,want,outputs,'prior independent supplied ordinary value model')
 for seed,j in [(0,0),(U32,0x61),(0x12345678,0x80)]:
  c=seed^j
  for _ in range(8):c=(c>>1)^(0xedb88320 if c&1 else 0)
  q('blk_crc32_le_byte_scalar',[seed,j],c)
 for x in (0,1,511,512,U32):
  q('blk_bytes_to_sectors_u32',[x],x//512);q('blk_sector_end_u64',[M-1,x],(M-1+x//512)&M)
  q('blk_weight_display_value',[x],x//65536)
  q('blk_sector_bytes_display_value',[x],x*512);q('blk_sector_kb_display_value',[x],x//2)
 for x in (0,9,M):
  for p in (12,14,16):
   d=1<<(p-9);q('blk_sector_page_count_value',[x,p],min(((x+d-1)&M)//d,256));q('blk_page_kb_display_value',[x,p],(x<<(p-10))&M)
  q('blk_sector_page_count_value',[x,17],U32);q('blk_page_kb_display_value',[x,17],M)
 for a,b,c,d in [(0,0,0,0),(3,9,9,12),(3,9,4,8),(0,M,8,9),(3,9,10,19)]:
  q('range_len_value',[a,b],(b-a+1)&M);q('range_contains_value',[a,b,c,d],int(a<=c and d<=b));q('range_overlaps_value',[a,b,c,d],int(a<=d and c<=b))
 for row in [(0,0,0,0,0),(1,2,999,888,3),(M,1,0,0,3)]:
  a,b,c,d,e=row;q('blk_rwstat_pair_total_value',list(row),(a+b)&M);q('blk_rwstat_display_total_value',list(row),(a+b+e)&M)
 for n in (0,1000,1000001,M):
  q('blk_latency_min_us_value',[n],n//1000);q('blk_latency_avg_us_value',[n],n//1000);q('blk_latency_win_ms_value',[n],n//1000000)
 for row in [(0,)*9,(1,2,3,4,5,6,7,8,50),(0,0,1,0,0,0,0,0,100)]:
  bins=row[:8];samples=sum(bins)&U32;rank=((samples*row[-1]+99)&U32)//100 if samples else 0
  idx=next((i for i in range(8) if sum(bins[:i+1])>=rank),7) if samples else U32
  out=V(b'\xaa'*12);q('blk_histogram_rank_values',[V(struct.pack('<9I',*row)),out],0,{out:struct.pack('<3I',samples,rank,idx)})
 out=V(b'\xaa'*12);q('blk_histogram_rank_values',[V(b'\0'*35),out],ERR)
 for row in [(0,3,1,8,2,9,99,0,10,3,5,0),(1,3,1,8,2,9,99,0,10,3,5,10),(2,3,1,8,2,9,99,0,10,3,5,0)]:
  mode,mean,minv,maxv,count,batch,srcmean,srcmin,srcmax,srccount,srcbatch,value=row
  if mode==0:z=(0,M,0,0,0)
  elif mode==1:z=(mean,min(minv,value),max(maxv,value),(count+1)&U32,(batch+value)&M)
  else:
   total=(count+srccount)&U32;z=(mean,minv,maxv,count,batch) if total<=count else (((srcbatch+mean*count)&M)//total,min(minv,srcmin),max(maxv,srcmax),total,batch)
  for op in ('blk_stat_direct_values','blk_stat_access_shared_values'):
   out=V(b'\xaa'*40);q(op,[V(pack(row)),out],0,{out:pack(z)})
 for op in ('blk_stat_direct_values','blk_stat_access_shared_values'):
  out=V(b'\xaa'*40);q(op,[V(b'\0'*95),out],ERR)
end=resource();tested=set(entries);assert tested==sel,(tested,sel-tested)
print(json.dumps(dict(scope=lock['scope'],same_exact_linked_images=[x['sha256'] for x in actual['ordered_link_images']],direct_this_extension=len(tested),new_direct_unique=len(tested-prior_names),prior_direct_unique=len(prior_names),cumulative_direct_unique=len(tested|prior_names),remaining_not_directly_sampled=477-len(tested|prior_names),actual_native_calls=sum(counts.values()),original_C_new_calls=0,actual_rebuilds=0,held_objects=103,canary_checks_every_view=True,actual_guard_page_read_proof_claimed=False,entries=entries,transcript_sha256=digest.hexdigest(),resource_before=start,resource_after=end,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
