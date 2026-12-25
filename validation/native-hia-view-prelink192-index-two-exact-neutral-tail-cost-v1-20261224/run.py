#!/usr/bin/env python3
"""Fresh-process paired cost of exact approved 131 metadata, no candidate link/exec."""
import ctypes as C,hashlib,itertools,json,os,random,statistics,subprocess,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import elf,sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import ident
from test_hia_view_prelink192_ordinary import oracle
from test_hia_view_prelink32 import raw_objects
import hia_view_prelink192_index as old
import hia_view_prelink192_index_two_exact_neutral_tail as new
def budget(p,start=False):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=(5.3 if start else 5)*(1<<30) and s.f_favail>=70000
def inputs(w,o):
 q=w/'hk_bit_scan_20261224/prelink192-index-two-tail-r1'
 a=(q/'receipt.json').read_bytes();ix=(HERE.parent/'native-hia-view-prelink192-index-two-exact-neutral-tail-v1-20261224/index.json').read_bytes()
 assert hashlib.sha1(b'blob '+str(len(ix)).encode()+b'\0'+ix).hexdigest()=='5c657c724349d748d54c1c0907a2c52ee4a095e3'
 i=json.loads(ix);assert ident(a)=={'bytes':i['receipt_bytes'],'sha256':i['receipt_sha256']};r=json.loads(a)
 older=(w/'hk_lib_string_20261224/metadata131-r3/report.json').read_bytes();assert sha(older)=='4b3e0594d5d2891a4b919eb1073ad79daaf45a7cbec18f2d536b383781e3ffcb';prior=json.loads(older)
 union=(w/'hk_bit_scan_20261224/prelink192-approved-union-r1/receipt.json').read_bytes();assert sha(union)=='ccd499933b7017579b3779143441de4113089e694499311245f1dddabe41c8b0';old122=json.loads(union)
 raw=(q/'combined-replacement.bundle').read_bytes();subref={x['case']:x for x in r['substituted131']}
 assert ident(raw)==subref['combined-forward']['exact_dispatch_replacement_input']
 patched=raw_objects(raw);assert len(patched)==131 and bundle(patched)==raw
 for j,b in enumerate(patched):
  want=r['dispatcher_exact_replacement'] if j==128 else (old122['objects'][j]['object'] if j<122 else prior['objects'][j-122]['object'])
  assert ident(b)==want
 orig=(o/'original-dispatch.o').read_bytes();assert ident(orig)==r['dispatcher_original']
 original=patched.copy();original[128]=orig;assert len(orig)==len(patched[128])==9608 and sum(a!=b for a,b in zip(original,patched))==1
 return q,r,prior,original,patched
def load_archived(q,tag,lock):
 d=q/tag;obj=(d/'gate.o').read_bytes();so=(d/'gate.so').read_bytes();src=(d/'gate.hepta').read_bytes()
 assert sha(obj)==lock['object_sha256'] and sha(src)==lock['source_sha256']
 t=elf(obj)['sections']['.text']['data'];assert sha(t)==lock['text_sha256'] and elf(so)['sections']['.text']['data']==t
 lib=C.CDLL(str((d/'gate.so').resolve()));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint32
 assert C.string_at(C.cast(f,C.c_void_p).value,len(t))==t
 return lib,f,{'source':ident(src),'object':ident(obj),'shared':ident(so),'loaded_text_sha256':sha(t),'whole_text_verified':True}
def timed(f,raw):
 elapsed=[];cpu=[]
 def wrap(*a):
  ts=time.perf_counter_ns();cs=time.process_time_ns();v=f(*a);cpu.append(time.process_time_ns()-cs);elapsed.append(time.perf_counter_ns()-ts);return v
 host=time.perf_counter_ns();code,out,ws,mem=gate_call_guarded(wrap,raw,output_size=1600,scratch_size=131072);host=time.perf_counter_ns()-host
 assert len(elapsed)==len(cpu)==1 and all(x['complete_mapping_matches'] for x in mem.values())
 return (code,out,ws),{'native_wall_ns':elapsed[0],'native_cpu_ns':cpu[0],'guarded_host_wall_ns':host}
def worker(w,o,block):
 q,r,prior,orig,patch=inputs(w,o);oldlock=old.load_lock();newlock=new.load_lock()
 l0,fo,g0=load_archived(q,'old',oldlock);l1,fn,g1=load_archived(q,'new-a' if block<0 or block%2==0 else 'new-b',newlock)
 full=list(range(131));shuf=full.copy();random.Random(131192).shuffle(shuf)
 dirs=[('combined-forward',full),('combined-reverse',full[::-1]),('combined-shuffle',shuf)]
 oldref={x['name']:x for x in prior['observations'] if x['arm']=='index-a'};newref={x['case']:x for x in r['substituted131']}
 rows=[]
 def observe(name,ids,arm,timing=True):
  rs=[(patch if arm in ('new-E9','old-E9-refusal') else orig)[i] for i in ids];raw=bundle(rs);f=fo if arm.startswith('old') else fn
  v,t=timed(f,raw);a=oldref[name];b=newref[name];code,out,ws=v
  if arm=='old-E9-refusal':
   expect=b['old_index_E9'];assert code==7 and ident(raw)==b['exact_dispatch_replacement_input'] and ident(out)==expect['output'] and ident(ws)==expect['workspace']
  else:
   assert code==a['actual'] and ident(out)==a['output'] and ident(ws)==a['workspace']
   assert ident(raw)==(b['exact_dispatch_replacement_input'] if arm=='new-E9' else a['input'])
  if code:assert out==b'\xa5'*1600
  else:oracle(rs,out,ws)
  row={'case':name,'arm':arm,'actual':code,'input':ident(raw),'output':ident(out),'workspace':ident(ws),'guarded_and_readonly':True}
  if timing:row.update(t)
  return row
 if block<0:
  # Four original negative precedence controls on all four relevant arms;
  # all F/R/S positive E8/E9 cases also rechecked before any timed block.
  cases=dirs+[(n,ids) for n,ids in [('missing-new-provider',[i for i in full if i!=126]),('duplicate-new-provider',full+[126]),('missing-prior-provider',[i for i in full if i!=74]),('duplicate-prior-provider',full+[74])]]
  for name,ids in cases:
   a=[observe(name,ids,arm,False) for arm in ('old-E8','new-E8','new-E9','old-E9-refusal')]
   assert len({x['output']['sha256'] for x in a[:3]})==1 and len({x['workspace']['sha256'] for x in a[:3]})==1
   rows+=a
  assert len(rows)==28
  (o/'precheck.json').write_text(json.dumps({'old_gate':g0,'new_gate':g1,'rows':rows},sort_keys=True,indent=2)+'\n')
 else:
  perms=list(itertools.permutations(('old-E8','new-E8','new-E9')))
  for i in range(3):
   name,ids=dirs[(i+block)%3]
   for pos,arm in enumerate(perms[block]):rows.append(dict(observe(name,ids,arm),block=block,arm_position=pos))
  assert len(rows)==9
  (o/f'block-{block}.json').write_text(json.dumps({'block':block,'old_gate':g0,'new_gate':g1,'rows':rows,'fresh_process_verified':True},sort_keys=True,indent=2)+'\n')
def main():
 w=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve()
 if len(sys.argv)==4:return worker(w,o,int(sys.argv[3]))
 assert not o.exists() and not o.is_relative_to(ROOT);budget(o.parent,True);o.mkdir()
 # Prior original 9608-byte dispatcher was only in memory. Rematerialize this
 # one previously verified exact source once; all remaining input bytes archived.
 src=(w/'hk_root_20261224/link-abi-envelope-stage/src/hia_neutral_i386_codegen_dispatch_v1.hepta').read_bytes();assert sha(src)=='b2af8cf7781a06a382d7431d7ee868143a5e9213dfd6a6dab218fa57d9437add'
 cc=w/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 z=subprocess.run([str(cc)],input=src,env={'PATH':''},capture_output=True,timeout=30);assert z.returncode==0 and sha(z.stdout)=='d921acbcef7faedfe222eb2f6160ad59f6023cf9764e85a8ce7f3d2c2edc6ce1';(o/'original-dispatch.o').write_bytes(z.stdout)
 for b in range(-1,6):
  x=subprocess.run([sys.executable,__file__,str(w),str(o),str(b)],capture_output=True,timeout=120);assert x.returncode==0,(b,x.stderr.decode());budget(o)
 pre=json.loads((o/'precheck.json').read_text());blocks=[json.loads((o/f'block-{i}.json').read_text()) for i in range(6)];rows=sum((b['rows'] for b in blocks),[]);assert len(rows)==54
 summary=[]
 for name in ('combined-forward','combined-reverse','combined-shuffle'):
  r={'case':name,'arms':{}}
  groups={arm:[x for x in rows if x['case']==name and x['arm']==arm] for arm in ('old-E8','new-E8','new-E9')}
  assert all(len(a)==6 and sorted(v['arm_position'] for v in a)==[0,0,1,1,2,2] for a in groups.values())
  assert len({x['input']['sha256'] for x in groups['old-E8']+groups['new-E8']})==1 and groups['new-E9'][0]['input']!=groups['old-E8'][0]['input']
  assert len({x['output']['sha256'] for a in groups.values() for x in a})==1 and len({x['workspace']['sha256'] for a in groups.values() for x in a})==1
  for arm,a in groups.items():
   r['arms'][arm]={}
   for k in ('native_wall_ns','native_cpu_ns','guarded_host_wall_ns'):
    vs=[v[k] for v in a];r['arms'][arm][k]={'median':statistics.median(vs),'min':min(vs),'max':max(vs),'all':vs}
  r['paired_ratios_wall_ns']={}
  for lhs,rhs in [('new-E8','old-E8'),('new-E9','new-E8'),('new-E9','old-E8')]:
   a=groups[lhs];b=groups[rhs];assert [x['block'] for x in a]==[x['block'] for x in b]
   vals=[x['native_wall_ns']/y['native_wall_ns'] for x,y in zip(a,b)]
   r['paired_ratios_wall_ns'][lhs+'_over_'+rhs]={'all':vals,'median':statistics.median(vals),'min':min(vals),'max':max(vals)}
  summary.append(r)
 receipt={'scope':'Exactly prior approved131 metadata graph, same E8 input comparison plus separately identified one-reviewed-dispatch E9 replacement comparison. Only metadata gate code executed; no input object linking/execution, real kernel or giant.','prior_commit':'8bec728d130e1b374b3a92e01b78d42163ebe35e','fresh_processes':7,'untimed_correctness_gate_calls':28,'timed_native_metadata_gate_calls':54,'input_object_compiles':1,'input_object_links':0,'input_object_executions':0,'new_gate_cold_builds':0,'precheck':pre,'blocks':blocks,'summary':summary,'clock':'native C ABI wall and CPU; guarded host wall includes guarded mapping setup/readback; exact oracle outside timed host window. Counterbalanced all six orders across six fresh processes with already verified cold gate archives.','whole_linux_acceptance':'HOLD'}
 (o/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({'precheck':28,'timed':54,'summary':[{ 'case':r['case'],'median_ms':{k:round(v['native_wall_ns']['median']/1e6,3) for k,v in r['arms'].items()},'paired':r['paired_ratios_wall_ns']} for r in summary]},indent=2))
if __name__=='__main__':main()
