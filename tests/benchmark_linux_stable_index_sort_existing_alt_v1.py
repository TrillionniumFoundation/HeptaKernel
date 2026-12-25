#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Matched fixed anonymous stable key/payload arrays; existing local original C reference adapter."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,random,statistics,struct,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';COMMIT='58bd61a43d5d1557ddec5812990ee96941015ecf'
REFS={
'src/linux_stable_index_sort_values_v1.hepta':('b74871d6f0e663dab5eb55712a977803774f6092','bcc988a1336c20d4476b5db4f8c8fa27d8b3b611ab1ed72dab61fc6d0f987ec6'),
'src/linux_stable_index_sort_stack_alt_v1.hepta':('35d534d79cd00f86572b702e44b2b64d3f02d288','59df822973c7e83bdbf677f15e8c42d67909ccc9194889e7d53e11b716cc53d5'),
'src/linux_unaligned_fixed_v1.hepta':('85a3b3626d227464a255cff9bcd17dd820f42f06','5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d'),
'src/linux_string_write_v1.hepta':('0c5c59c71be944217237fdd3bf0593d21e0f14b5','b5c26211525df553f343f7e983e990dd3c5d9aa418996efa469238f7f226379a'),
'tests/linux_stable_index_sort_values_native_v1.py':('c54b2444df2252955fbaa114f26e909440ee1b48','6fd7a4956e330a8adc501360029f2698b3eaa8f49159556710aa151ccaee8b40'),
'validation/native-linux-stable-index-sort-values-v1-20261224/report.json':('a92821afa928e50f7a38b448753234ba35b53349','1e9ca8c77915fed8435144bf0fd5c08dad08fd7bbda2074f68c8ca9081c35e16'),
'validation/native-linux-stable-index-sort-stack-alt-v1-20261224/report.json':('0a28580b0eed604b6df78a439a0af0c39685a21f','dba71b4e37cfa5d9e63a8c50022ab2bc2f087594d2198252a8ff159e6c0240b5'),
'validation/native-linux-stable-index-sort-stack-v1-20261224/report.json':('09a2a139f089d8e52ad9cb3336ff961af1e9523d','c74796e9eec41f4652ec174d9c27cde8955de069bbc382ced061ca77954d9b05'),
'tests/linux_reference/stable_index_sort_locked/lib/list_sort.c':('ff99203f208f8b8b684da3c0e8fc35f49278e1a0','af8e3887d45ce4144e6204d66e9e70d5eecdd8e94cec05b2ad0cd6dea256c5d6'),
'tests/linux_reference/stable_index_sort_locked/lib/tests/test_list_sort.c':('28158557b1641f9e6ccdedffdd1f83696ed0a404','ea64fb11724258406f0de2c0c0d9c1655fcfc6a82df4c0ec41dde118ee6d1dc7')}
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def run(args,**kw):return subprocess.run(list(map(str,args)),capture_output=True,check=True,**kw).stdout
HARNESS=r'''
/* Exact existing local synthetic C reference adapter, exposed through the
 * anonymous array ABI. No actual kernel list is supplied or accessed. */
uint64_t original_array(uint8_t*d,uint64_t dl,uint8_t*s,uint64_t sl,uint64_t n){
 if(dl>65536||sl>65536||n>8192)return UINT64_C(1)<<63;
 if(n<=1)return 0;
 uint64_t bytes=n*8;
 if(dl<bytes||sl<bytes)return UINT64_C(1)<<63;
 if(original(s,d,n,0)!=n)return UINT64_C(1)<<63;
 memcpy(d,s,bytes);return 0;
}
typedef uint64_t (*array_fn)(void*,uint64_t,void*,uint64_t,uint64_t);
struct row{const uint8_t*data,*want;uint64_t n,dl,sl;};
static uint8_t d[65568],s[65568],expected_d[65536],expected_s[65536];
uint64_t bench_sweep(array_fn f,const struct row *r,uint64_t n,uint64_t loops){
 uint64_t total=0;
 for(uint64_t k=0;k<loops;k++)for(uint64_t j=0;j<n;j++){
  const struct row *x=r+j;uint64_t bytes=x->n*8;
  memset(d,0x71,x->dl+32);memset(s,0x62,x->sl+32);
  memcpy(d+16,x->data,bytes);memset(d+16+bytes,0x83,x->dl-bytes);
  memset(s+16,0xa5,bytes);memset(s+16+bytes,0x79,x->sl-bytes);
  uint64_t rc=f(d+16,x->dl,s+16,x->sl,x->n);if(rc)return 0;
  if(memcmp(d+16,x->want,bytes))return 0;
  if(x->n>=2){if(memcmp(s+16,x->want,bytes))return 0;}
  else for(uint64_t i=0;i<bytes;i++)if(s[16+i]!=0xa5)return 0;
  for(uint64_t i=bytes;i<x->dl;i++)if(d[16+i]!=0x83)return 0;
  for(uint64_t i=bytes;i<x->sl;i++)if(s[16+i]!=0x79)return 0;
  for(unsigned i=0;i<16;i++)if(d[i]!=0x71||d[16+x->dl+i]!=0x71||s[i]!=0x62||s[16+x->sl+i]!=0x62)return 0;
  total++;
 }
 return total;
}
'''
class Row(C.Structure):
 _fields_=[('data',C.c_void_p),('want',C.c_void_p),('n',C.c_uint64),('dl',C.c_uint64),('sl',C.c_uint64)]
def corpus(expected):
 rng=random.Random(24122665);rs=[]
 for seed in range(16):
  r=random.Random(seed);rs.append([(r.randrange(214),i) for i in range(642)])
 for n in (0,1,2,3,4,5,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,512,513,641,642,643,1023,1024,1025,4095,4096,4097,8191,8192):
  for kind in range(4):
   keys=[(i if kind==0 else n-i if kind==1 else 7 if kind==2 else (-2147483648,2147483647,0,-1,1)[i%5]) for i in range(n)]
   rs.append([(k,(i*0x12345)^0xdeadbeef) for i,k in enumerate(keys)])
 for i in range(512):
  n=i%129;rs.append([(rng.randrange(-20,21) if i%2 else rng.randrange(-2147483648,2147483648),rng.getrandbits(32)) for _ in range(n)])
 def packed(rs):return b''.join(struct.pack('<iI',k,i&0xffffffff) for k,i in rs)
 keep=[];rows=[];dig=hashlib.sha256()
 for r in rs:
  n=len(r);data=packed(r);want=packed(sorted(r,key=lambda x:x[0]));dig.update(struct.pack('<Q',n)+want)
  x=C.create_string_buffer(data,max(len(data),1));y=C.create_string_buffer(want,max(len(want),1));keep.extend((x,y));rows.append(Row(C.addressof(x),C.addressof(y),n,len(data)+min(5,65536-len(data)),len(data)+min(7,65536-len(data))))
 assert len(rows)==680 and sum(r.n for r in rows)==189718 and dig.hexdigest()==expected
 return keep,(Row*len(rows))(*rows)
def fn(lib,orig=False):
 f=getattr(lib,'original_array' if orig else 'native_linux_stable_index_sort_values_v1');f.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def worker(b,arm,digest):
 keep,rows=corpus(digest);c=C.CDLL(str(b/'bench.so'));lib=c if arm=='C' else C.CDLL(str(b/('old.so' if arm=='OLD' else 'alt.so')));f=fn(lib,arm=='C');bs=c.bench_sweep;bs.argtypes=[C.c_void_p,C.POINTER(Row),C.c_uint64,C.c_uint64];bs.restype=C.c_uint64;ptr=C.cast(f,C.c_void_p)
 def sweep():
  start=time.perf_counter_ns();r=bs(ptr,rows,len(rows),1);t=time.perf_counter_ns()-start;assert r==len(rows);return t/r
 cold=sweep();warm=sweep();hot=[sweep() for _ in range(3)]
 return dict(arm=arm,first_ns=cold,warmup_ns=warm,hot_ns=hot,median_hot=statistics.median(hot),calls=len(rows)*5)
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path);p.add_argument('--reference-root',type=Path);p.add_argument('--report',type=Path);p.add_argument('--worker',choices=('C','OLD','ALT'));p.add_argument('--build',type=Path);p.add_argument('--digest');a=p.parse_args()
 if a.worker:print(json.dumps(worker(a.build,a.worker,a.digest)));return
 root=a.reference_root.resolve();co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
 for path,(bl,sh) in REFS.items():
  x=(root/path).read_bytes();assert (blob(x),sha(x))==(bl,sh)
 old,alt,stack=[json.loads((root/list(REFS)[i]).read_bytes()) for i in (5,6,7)];assert old['status']==alt['status']=='PASS' and alt['same_original_transcript'] and alt['static']['engineering_pass']==1 and alt['old_6_actual_SIGSEGV_failures_preserved']
 digest=old['result_stream_sha256'];assert digest==alt['result_stream_sha256']
 sys.path.insert(0,str(root/'tests'));import linux_stable_index_sort_values_native_v1 as ref
 with tempfile.TemporaryDirectory(dir='/tmp') as t:
  b=Path(t);origdir=b/'original';origdir.mkdir();raw=(root/list(REFS)[8]).read_text();body=raw[raw.index('/*\n * Returns a list organized'):];assert sha(body.encode())==old['original_extracted_body_sha256']
  _,creports,csha=ref.cbuild(origdir,body);assert csha==old['original_TU_sha256']
  cp=b/'bench.c';cp.write_bytes((origdir/'original.c').read_bytes()+b'\n'+HARNESS.encode());run(['gcc','-O2','-fno-builtin','-funsigned-char','-fPIC','-shared',cp,'-o',b/'bench.so'])
  mods=old['graph']['modules'];objs=[]
  for row in mods:
   o=b/(row['module']+'.o');src=(root/'src'/(row['module']+'.hepta')).read_bytes();assert sha(src)==row['source_sha256'];o.write_bytes(run([co],input=src,env={'PATH':''}));assert sha(o.read_bytes())==row['object_sha256'];objs.append(o)
  run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',b/'old.so']);ao=b/'alt.o';ao.write_bytes(run([co],input=(root/list(REFS)[1]).read_bytes(),env={'PATH':''}));assert sha(ao.read_bytes())==alt['object_sha256'];run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',ao,'-o',b/'alt.so'])
  tests=[]
  for k in ('C','OLD','ALT'):
   l=C.CDLL(str(b/('bench.so' if k=='C' else k.lower()+'.so')));f=fn(l,k=='C');bad=0
   for n,dx,dy in ((2,15,16),(2,16,15),(8193,16,16),((1<<64)-1,16,16),(2,65537,16),(2,16,65537)):
    x=C.create_string_buffer(b'X'*dx,dx);y=C.create_string_buffer(b'Y'*dy,dy);assert f(x,dx,y,dy,n)==1<<63 and x.raw==b'X'*dx and y.raw==b'Y'*dy;bad+=1
   for n in (0,1):assert f(None,0,None,0,n)==0
   tests.append(dict(arm=k,no_write_refusals=bad,zero_view_no_access=2))
  orders=[['C','ALT','ALT','C'],['ALT','C','C','ALT'],['OLD','ALT','ALT','OLD'],['ALT','OLD','OLD','ALT']];trials=[]
  for i,seq in enumerate(orders):
   for j,arm in enumerate(seq):
    z=json.loads(run([sys.executable,__file__,'--worker',arm,'--build',b,'--digest',digest],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));trials.append(dict(block=i,position=j,**z))
  groups={}
  for arm in ('C','OLD'):
   gt=[x for x in trials if arm in orders[x['block']]];aa=[x for x in gt if x['arm']==arm];bb=[x for x in gt if x['arm']=='ALT'];cold=[statistics.median([x['first_ns'] for x in y]) for y in (aa,bb)];hot=[statistics.median([x['median_hot'] for x in y]) for y in (aa,bb)];groups[arm]=dict(cold_baseline_alt_ns=cold,hot_baseline_alt_ns=hot,hot_baseline_over_alt=hot[0]/hot[1])
  out=dict(status='MEASURED',scope='anonymous signed32 key/u32 payload arrays and disjoint scratch only; exact existing original local synthetic C adapter, no actual kernel list, scheduler, address lookup or system state',reference_commit=COMMIT,reference_files=REFS,old_object_sha256=mods[0]['object_sha256'],alt_object_sha256=alt['object_sha256'],original_TU_sha256=csha,original_C_builds=creports,bench_TU_sha256=sha(cp.read_bytes()),full_historical_transcript=digest,rows=680,records_per_sweep=189718,controls=tests,old_actual_SIGSEGV_failures_preserved=6,old_stack_status=stack['status'],alt_static=alt['static'],alt_actual_guard=alt['actual_guard'],groups=groups,trials=trials,checked_calls=sum(x['calls'] for x in trials),new_actual_guard_calls=0,new_source_candidates=0,live_kernel_calls=0,production=False)
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'groups':groups,'calls':out['checked_calls']}))
if __name__=='__main__':main()
