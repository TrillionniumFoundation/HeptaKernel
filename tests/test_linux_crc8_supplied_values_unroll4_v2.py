#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Single neutral supplied-table four-step serial unroll; unchanged table and input contracts."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,random,statistics,subprocess,sys,time
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
from test_linux_sched_supplied_crc64_stack_v1 import names_count
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/linux_crc8_supplied_values_unroll4_v2.hepta';BAD=1<<63
REF_COMMIT='bd2ef143c1df0afc65f2bf9dcb2f8abed2684cc8'
REFS={
'src/linux_crc8_supplied_values_v1.hepta':('352b53ad11049c8895345a2e2b61a3da8ea6dfe9','658b88f27dca93a278932b3cfb3ef765afbe23cbb4eead02f972fbbb4ba1a129'),
'tests/linux_crc8_supplied_values_native_v1.py':('709d5c38f059e3f3635b7d789efe97ec31eebdcf','c2415bf9bd599f905d6f09930adedc45a51a7949ea20e5bc439999a0ac28b93f'),
'validation/native-linux-crc8-supplied-values-v1-20261224/report.json':('7f1ae644bce83a7f7624f1363009a5dda6370e7e','da27916cc5d6add37c9cc6fcf482aa4de01f5e339a1b99eaaf3648a9c688edc2'),
'tests/fixtures/linux_crc8_values_v1/guard.c':('1a510c9fbac33b93b3ea2dae20ea3c3b2cf2877f','4efd4fdafb0907a8021df8726841412645372037cd5a5159c52bd80dc22d6ba0'),
'tests/linux_reference/crc8_values_locked/include/linux/crc8.h':('674045c59a044f0b9f4eb5bbe35ba49257527bf5','6f8af04b45a3cd30e140c307d7e6a5170be8818e7f3bf4438b51ecb4ea131b92'),
'tests/linux_reference/crc8_values_locked/lib/crc/crc8.c':('329c52158c4557f99f2e8a5e3bd6cc648d9b9286','c7b4e1b3996a6ec237431a9ab8f1504e6a140456583043f8add0d01964c3c5b7')}
HARNESS=r'''
#include <stdint.h>
uint64_t original_value(const void*t,uint64_t tl,const void*d,uint64_t n,uint64_t state){
 if(tl!=256||n>4096||state>255)return UINT64_C(1)<<63;
 if(!n)return state;
 return crc8(t,d,n,(u8)state);
}
typedef uint64_t (*value_fn)(const void*,uint64_t,const void*,uint64_t,uint64_t);
struct row {const void*t,*d;uint64_t n,seed,want;};
uint64_t bench_sweep(value_fn f,const struct row*r,uint64_t n,uint64_t loops){
 uint64_t total=0;for(uint64_t k=0;k<loops;k++)for(uint64_t i=0;i<n;i++){
 uint64_t v=f(r[i].t,256,r[i].d,r[i].n,r[i].seed);if(v!=r[i].want)return UINT64_MAX;total+=v;}
 return total;
}
'''
class Row(C.Structure):
 _fields_=[('table',C.c_void_p),('data',C.c_void_p),('n',C.c_uint64),('seed',C.c_uint64),('want',C.c_uint64)]
def ref(root):
 for n,(bl,sh) in REFS.items():
  r=(root/n).read_bytes();assert (blob(r),sha(r))==(bl,sh)
 path=root/list(REFS)[1];sp=importlib.util.spec_from_file_location('crc8_reference',path);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 return m,json.loads((root/list(REFS)[2]).read_bytes())
def corpus(m):
 tabs={(q,p):m.table(p,q) for q in range(2) for p in range(256)}
 rng=random.Random(20261224);rows=[(tabs[0,7],b'123456789',0),(tabs[1,0x8c],b'123456789',0)]
 for n in range(4097):rows.append((tabs[n%2,n%256],rng.randbytes(n),rng.randrange(256)))
 for i in range(512):rows.append((rng.randbytes(256),rng.randbytes(rng.randrange(257)),rng.randrange(256)))
 return tabs,rows
def func(l,orig=False):
 f=getattr(l,'original_value' if orig else 'native_linux_crc8_supplied_values_v1');f.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def tables(l,orig=False):
 out=[]
 for kind in ('msb','lsb'):
  f=getattr(l,'crc8_populate_'+kind if orig else 'native_linux_crc8_populate_'+kind+'_supplied_v1');f.argtypes=[C.c_void_p,C.c_uint8] if orig else [C.c_void_p,C.c_uint64,C.c_uint64];f.restype=None if orig else C.c_uint64;out.append(f)
 return out
def worker(root,b,arm):
 m,prior=ref(root);tabs,rs=corpus(m);keep=[];r=[];total=0
 for t,d,seed in rs:
  tb=C.create_string_buffer(t,len(t));db=C.create_string_buffer(d,max(1,len(d)));w=m.calc(t,d,seed);keep.extend((tb,db));r.append(Row(C.addressof(tb),C.addressof(db),len(d),seed,w));total+=w
 rows=(Row*len(r))(*r);ol=C.CDLL(str(b/'original-O2.so'));hl=C.CDLL(str(b/('old.so' if arm=='OLD' else 'new-a.so')));f=func(ol if arm=='C' else hl,arm=='C')
 bs=ol.bench_sweep;bs.argtypes=[C.c_void_p,C.POINTER(Row),C.c_uint64,C.c_uint64];bs.restype=C.c_uint64;ptr=C.cast(f,C.c_void_p)
 before=[sha(x.raw) for x in keep]
 def sweep():
  start=time.perf_counter_ns();v=bs(ptr,rows,len(r),1);elapsed=time.perf_counter_ns()-start;assert v==total;return elapsed/len(r)
 cold=sweep();warm=sweep();hot=[sweep() for _ in range(3)]
 assert before==[sha(x.raw) for x in keep]
 return dict(arm=arm,cold_ns=cold,warmup_ns=warm,hot_ns=hot,median_hot_ns=statistics.median(hot),calls=len(r)*5)
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path);p.add_argument('--reference-root',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--worker',choices=('C','OLD','NEW'));a=p.parse_args();root=a.reference_root.resolve();b=a.build.resolve()
 if a.worker:print(json.dumps(worker(root,b,a.worker)));return
 fs=os.statvfs(b.parent);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
 m,prior=ref(root);old=(root/list(REFS)[0]).read_bytes();s=SRC.read_bytes();mark=b'fn native_linux_crc8_supplied_values_v1';assert old.split(mark)[0]==s.split(mark)[0]
 oldo=compile_hia(co,old,b,'old',{});assert sha(oldo.read_bytes())==prior['object_sha256'];ol=linked([oldo],b,'old')
 objs=[compile_hia(co,s,b,'new-'+k,{}) for k in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes();nl=[linked([o],b,'new-'+k) for o,k in zip(objs,('a','b'))]
 c,h=(m.orig(p) for p in m.PINS);define=next(l for l in h.splitlines() if l.startswith(b'#define CRC8_TABLE_SIZE'))
 exact=b'\n'.join(m.body(c,x) for x in (b'void crc8_populate_msb(',b'void crc8_populate_lsb(',b'u8 crc8('));assert sha(exact)==prior['original_exact_bodies_sha256'] and sha(define)==prior['original_table_define_sha256']
 cp=b/'original.c';cp.write_bytes(b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;\n'+define+b'\n'+exact+b'\n'+HARNESS.encode());cl=[];prof={}
 for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  so=b/f'original-{name}.so';run(['cc','-std=gnu11','-fno-builtin',*flags,'-shared','-fPIC',cp,'-o',so]);cl.append(C.CDLL(str(so)));prof[name]=sha(so.read_bytes())
 tabs,rs=corpus(m);stream=hashlib.sha256();nt=[tables(l) for l in [ol,*nl]];ct=[tables(l,True) for l in cl]
 for (q,poly),want in tabs.items():
  for orig,fs in ((False,nt),(True,ct)):
   for f in fs:
    x=C.create_string_buffer(b'\xa5'*16+b'\x19'*256+b'\x73'*16,288);ptr=C.addressof(x)+16
    if orig:f[q](ptr,poly)
    else:assert f[q](ptr,256,poly)==0
    assert x.raw==b'\xa5'*16+want+b'\x73'*16
  stream.update(bytes([q,poly])+want)
 nf=[func(l) for l in [ol,*nl]];cf=[func(l,True) for l in cl]
 for t,d,seed in rs:
  w=m.calc(t,d,seed);tb=C.create_string_buffer(b'\xa5'*16+t+b'\x73'*16,288);db=C.create_string_buffer(b'\x39'*16+d+b'\x83'*16,len(d)+32);pt=C.addressof(tb)+16;pd=C.addressof(db)+16
  assert all(f(pt,256,pd,len(d),seed)==w for f in nf+cf)
  assert tb.raw==b'\xa5'*16+t+b'\x73'*16 and db.raw==b'\x39'*16+d+b'\x83'*16
  stream.update(hashlib.sha256(t).digest()+hashlib.sha256(d).digest()+bytes([seed,w]))
 assert len(tabs)==512 and len(rs)==4611 and stream.hexdigest()==prior['full_transcript_sha256']
 bad=0
 for fs in nt[1:]:
  for f in fs:
   for n,poly in ((255,7),(257,7),(256,256),(0,0)):
    x=C.create_string_buffer(b'\xa5'*288,288);assert f(C.addressof(x)+16,n,poly)==BAD and x.raw==b'\xa5'*288;bad+=1
 for f in nf[1:]:
  for tl,il,seed in ((255,16,0),(257,16,0),(256,4097,0),(256,16,256)):
   assert f(None,tl,None,il,seed)==BAD;bad+=1
  assert f(C.create_string_buffer(tabs[0,7]),256,None,0,123)==123
 # Arbitrary non-linear table and changed suffixes at 4-byte and cap edges.
 rng=random.Random(20261225);extra=0
 for n in (0,1,2,3,4,5,7,8,9,4092,4093,4094,4095,4096):
  t=rng.randbytes(256);d=rng.randbytes(n);tb=C.create_string_buffer(t);w=m.calc(t,d,255)
  for suffix in (b'\xff'*8,bytes(8)):
   db=C.create_string_buffer(d+suffix)
   assert all(f(tb,256,db,n,255)==w for f in nf+cf);extra+=1
 mut=s.replace(b'bit.xor(crc0,val1)',b'bit.xor(bc,val1)');assert mut!=s
 mf=func(linked([compile_hia(co,mut,b,'wrong-chain',{})],b,'wrong-chain'))
 assert any(mf(C.create_string_buffer(t),256,C.create_string_buffer(d),len(d),seed)!=m.calc(t,d,seed) for t,d,seed in rs[:30])
 names,count=names_count([s]);checks=[]
 for i,k in enumerate(('a','b')):
  so=b/f'new-{k}.so';st=analyze(so,count,names);gx=b/f'guard-{i}';run(['gcc','-O2','-pthread',root/list(REFS)[3],'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx]);proc=subprocess.run([gx],capture_output=True,timeout=30);g=json.loads(proc.stdout) if proc.returncode==0 else {'status':'HOLD','exit':proc.returncode};checks.append(dict(static=st,guard=g))
 gate=all(x['static']['engineering_pass']==3 and x['guard']['status']=='PASS' for x in checks)
 trials=[];orders=[['C','NEW','NEW','C'],['NEW','C','C','NEW'],['OLD','NEW','NEW','OLD'],['NEW','OLD','OLD','NEW']]
 for i,seq in enumerate(orders):
  for j,arm in enumerate(seq):
   z=json.loads(run([sys.executable,__file__,'--reference-root',root,'--build',b,'--worker',arm],env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'}));trials.append(dict(block=i,position=j,**z))
 groups={}
 for arm in ('C','OLD'):
  gt=[t for t in trials if arm in orders[t['block']]];ca=[t for t in gt if t['arm']==arm];na=[t for t in gt if t['arm']=='NEW'];cold=[statistics.median([t['cold_ns'] for t in v]) for v in (ca,na)];hot=[statistics.median([t['median_hot_ns'] for t in v]) for v in (ca,na)];groups[arm]=dict(cold_baseline_new_ns=cold,hot_baseline_new_ns=hot,hot_baseline_over_new=hot[0]/hot[1])
 out=dict(status='PASS_SCOPED' if gate else 'HOLD',scope='anonymous ordinary supplied table/byte value only; no actual network, file, device, security or kernel',reference_commit=REF_COMMIT,reference_files=REFS,source_sha256=sha(s),object_sha256=sha(objs[0].read_bytes()),same_population_source=True,old_object_sha256=sha(oldo.read_bytes()),historical_transcript_sha256=stream.hexdigest(),population_cases=len(tabs),crc_rows=len(rs),extra_poison_rows=extra,native_comparisons=3*(len(tabs)+len(rs)+extra),original_C_comparisons=3*(len(tabs)+len(rs)+extra),C_profiles=prof,malformed_refusals=bad,compiled_mutant='wrong_serial_dependency',strict_guard=checks,timing_calls=sum(t['calls'] for t in trials),groups=groups,trials=trials,live_kernel_calls=0,deployment=False)
 (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'groups':groups,'calls':out['timing_calls']}))
if __name__=='__main__':main()
