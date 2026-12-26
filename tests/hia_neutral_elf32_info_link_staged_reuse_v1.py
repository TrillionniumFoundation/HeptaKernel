#!/usr/bin/env python3
"""Only exact prior synthetic readonly metadata population; no input object links/execution."""
import argparse,ctypes as C,hashlib,importlib.util,json,struct,subprocess as S,sys,tempfile
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return S.run(list(map(str,a)),check=True,capture_output=True,**kw).stdout
p=argparse.ArgumentParser()
for n in ('old-root','known-call','known-dataref','compiler','candidate-source','report'):p.add_argument('--'+n,type=Path,required=True)
a=p.parse_args();r=a.old_root.resolve()
pins=[{"path":"src/hia_neutral_elf32_info_link_staged_v1.hepta","git_blob":"bcc9fb5a750580566cbdd7a074dde52793aa5782","sha256":"9cac29a9c9a70faeb65c7a1b0369580cf82e90776f037f164d62b59ff4203800"},{"path":"tests/hia_neutral_elf32_info_link_staged_native_v1.py","git_blob":"485da7d380b41e3aa9b63831b82f6639dd0e681e","sha256":"3ad85f10b905202285656b263dcf76ef8bee9a8b35990eb5dfab0ada3bc9e0f4"},{"path":"tests/hia_neutral_elf32_section_shape_native_v1.py","git_blob":"7f957227397cefffb7893623a5b6271cfe40de3a","sha256":"964fe9cb3d48dcde50adf5e04438a93bac8ca8677a935537a873b40b5d9d4b43"},{"path":"tests/hia_neutral_elf32_section_shape_info_link_v1.py","git_blob":"29fd099f1a913f7e22620718681dac107b770085","sha256":"230ffbb1bf2c9cf690aad095cbde7d0db3bc0b04d7fbd0e6d74c51b296ba7611"},{"path":"tests/linux_priority_arrays_stack_v1.py","git_blob":"808ff8b06264988f33cda94d2b91eee198dccc40","sha256":"5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"},{"path":"tests/fixtures/hia_neutral_elf32_info_link_staged_v1/oracle.c","git_blob":"95ee62f77f389015c3ba1037679742e4ddaed046","sha256":"87741b08328b0744e9829925ce867a8de6200d6eebd95d69398a38670409f9ba"},{"path":"tests/fixtures/hia_neutral_elf32_info_link_staged_v1/guard.c","git_blob":"e236780a872193e53e88157b638b8fff2a714c47","sha256":"2435bec699a3c59dcb01597494e6beeb50fd12cafdda97dcea48b227776142f8"},{"path":"validation/hia-neutral-elf32-info-link-staged-v1-20261224/report.json","git_blob":"85f305c74fdd208a23c5f6ca8ddd36cc1bd06542","sha256":"9cc1750016dc5e63a826136f78fcfd80f647fe40ceb661a0c01969f4ba6d0e95"}]
for pin in pins:
 b=(r/pin['path']).read_bytes();assert sha(b)==pin['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==pin['git_blob']
s0=__import__('os').statvfs(Path.cwd());assert s0.f_bavail*s0.f_frsize>=5.3*2**30 and s0.f_favail>=70000
sys.path.insert(0,str(r/'tests'))
import hia_neutral_elf32_info_link_staged_native_v1 as old
dec=r/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
prior=r/'validation/hia-neutral-elf32-info-link-staged-v1-20261224/report.json';assert sha(prior.read_bytes())=='9cc1750016dc5e63a826136f78fcfd80f647fe40ceb661a0c01969f4ba6d0e95'
src=(r/'src/hia_neutral_elf32_info_link_staged_v1.hepta').read_bytes();assert sha(src)=='9cac29a9c9a70faeb65c7a1b0369580cf82e90776f037f164d62b59ff4203800'
pre,rem=src.split(b'fn rel_pass(',1);rel,tail=rem.split(b'\nend\n',1)
for former,new in [(b'  v285:u64 = const() {"value":1}\n',b''),(b'compare.le(v285,v275)',b'compare.le(v282,v275)'),(b'  v307:u64 = const() {"value":40}\n',b''),(b'int.mul.wrap(cf,v307)',b'int.mul.wrap(cf,v299)'),(b'  v310:u64 = const() {"value":4}\n',b''),(b'int.add.wrap(v309,v310)',b'int.add.wrap(v309,v302)')]:
 assert rel.count(former)==1;rel=rel.replace(former,new)
cand=pre+b'fn rel_pass('+rel+b'\nend\n'+tail;assert cand==a.candidate_source.read_bytes() and sha(cand)=='60f69ee0ded6297efabe50c9e3267397c47a4cf3eab4e7240a9423b309dd2301'
assert sha(a.compiler.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
pr=json.loads(prior.read_bytes());rows=old.corpus(a.known_call,a.known_dataref);assert len(rows)==6392
with tempfile.TemporaryDirectory(dir='/tmp',prefix='neutral-rel-value-') as td:
 d=Path(td);objs=[];libs=[];fs=[];cs=[];stacks=[];guards=[]
 sp=importlib.util.spec_from_file_location('dec',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES=set(old.NAMES)
 for n in ('a','b'):
  obj=run(a.compiler,input=cand,env={'PATH':''});assert sha(obj)=='54f025079e51ce2af4b5e98da643d04aa0524c86d7ba4899b1f3f23a8b2082a6';o=d/(n+'.o');o.write_bytes(obj);so=d/(n+'.so')
  run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
  assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
  st=sm.analyze(so,cand.count(b'\nfn '));assert st['engineering_pass']==3;stacks.append(st);objs.append(sha(obj))
  l=C.CDLL(str(so));libs.append(l);fs.append([getattr(l,x) for x in old.NAMES])
 assert stacks[0]==stacks[1] and objs[0]==objs[1]
 fixture=r/'tests/fixtures/hia_neutral_elf32_info_link_staged_v1'
 (d/'oracle.c').write_bytes((fixture/'oracle.c').read_bytes())
 for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  so=d/(name+'.so');run('cc','-shared','-fPIC',*opts,'oracle.c','-o',so,cwd=d);cl=C.CDLL(str(so));libs.append(cl);cs.append([getattr(cl,'phase_'+n) for n in old.PHASES])
 for f in [g for arm in fs+cs for g in arm]:f.argtypes=[C.c_void_p,C.c_uint64];f.restype=C.c_uint64
 prior_stream=hashlib.sha256();stage_stream=hashlib.sha256();counts={};neg41=0
 for tag,b in rows:
  before_model,new=old.base.oracle(b),old.prior.new_oracle(b);prior_stream.update(struct.pack('<IBB',len(b),before_model,new)+b)
  want=old.python_phases(b);assert int(all(want))==new
  w=C.create_string_buffer(b or b'\0');before=bytes(w)
  one=tuple(f(w,len(b)) for f in fs[0]);two=tuple(f(w,len(b)) for f in fs[1][::-1])[::-1]
  assert one==two==want and all(tuple(f(w,len(b)) for f in arm)==want for arm in cs)
  assert bytes(w)==before
  mask=sum(v<<i for i,v in enumerate(want));counts[str(mask)]=counts.get(str(mask),0)+1;stage_stream.update(struct.pack('<IB',len(b),mask)+b)
  if tag=='actual_flag_mutation' and any(s[1]==9 and s[2]==65 for s in old.prior.sections(b)):
   assert new==0 and want[1]==0;neg41+=1
 assert prior_stream.hexdigest()==pr['prior_corpus_exact_sha256'] and stage_stream.hexdigest()==pr['stage_transcript_sha256'] and counts==pr['phase_mask_counts'] and neg41==pr['actual_0x41_reject_rows']
 assert all(f(None,0)==0 for arm in fs+cs for f in arm)
 good=old.base.make(16,1,3,2048);relid=next(i for i,s in enumerate(old.prior.sections(good)) if s[1]==9);good=old.prior.flags(good,relid,64)
 bad=old.prior.field(good,1,4,0xffffffff);assert old.python_phases(good)==(1,1,1) and old.python_phases(bad)==(0,0,1)
 (d/'sample.inc').write_text(','.join(map(str,good)));(d/'bad.inc').write_text(','.join(map(str,bad)))
 for n,arm in zip(('a','b'),fs):
  for fn,w in zip(arm,(0,0,1)):
   b=C.create_string_buffer(bad);assert fn(b,len(bad))==w
  run('cc','-std=gnu11','-O2','-pthread','-I'+str(d),fixture/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+n+'.so','-o',d/('guard-'+n))
  guard=json.loads(run(d/('guard-'+n)));assert guard==pr['actual_guard'];guards.append(guard)
 out={'status':'PASS_SEPARATE_NEUTRAL_THREE_STAGE_READONLY_STACK_BOUND','prior_remote_commit':'f346e42ac78eb23eef93f77ecce4301241f87bc0','remote_input_pins':pins,'source_old_sha256':sha(src),'source_candidate_sha256':sha(cand),'candidate_object_sha256':objs[0],'prior_report_sha256':sha(prior.read_bytes()),'old_relation_strict_bound':pr['initial_and_single_balance']['balanced']['static_stack']['entries'][old.NAMES[2]]['old_engineering_formula_bytes'],'actual_candidate_static':stacks[0],'cold_objects_and_stack_equal':True,'rows':len(rows),'exact_prior_corpus_sha256':prior_stream.hexdigest(),'exact_prior_stage_transcript_sha256':stage_stream.hexdigest(),'phase_masks':counts,'actual_HIA_calls':2*3*len(rows),'actual_C_calls':3*3*len(rows),'actual_guards':guards,'actual_0x41_rejections':neg41,'input_object_executions':0,'input_object_links':0,'scope':'Three redundant constants removed from exact prior rel_pass only, same supplied anonymous readonly metadata corpus; no input object loading, linking or execution, no original kernel semantics, atomic HOLD unchanged.'}
 a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'rows':len(rows),'actual_HIA_calls':out['actual_HIA_calls'],'actual_C_calls':out['actual_C_calls'],'old_bound':out['old_relation_strict_bound'],'new_bound':stacks[0]['entries'][old.NAMES[2]]['old_engineering_formula_bytes']}))
