#!/usr/bin/env python3
"""Independent non-atomic staged anonymous metadata predicates on the same immutable view."""
import argparse,ctypes as C,hashlib,importlib.util,json,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_neutral_elf32_section_shape_native_v1 as base
import hia_neutral_elf32_section_shape_info_link_v1 as prior
R=Path(__file__).resolve().parents[1];F=R/'tests/fixtures/hia_neutral_elf32_info_link_staged_v1'
PHASES=('geometry','names','relations');NAMES=['native_hia_neutral_elf32_info_link_'+n+'_stage_v1' for n in PHASES]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.run(list(map(str,a)),check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**k).stdout
def corpus(call,data):
 # Exact previous full corpus order and bytes; prior receipt digest below is a
 # prerequisite, not just equivalent counts.
 rows=[('historic-'+k,b) for k,b in base.corpus()]
 b=base.make(5,False,1)
 for i in range(1,5):
  for v in list(range(256))+[256,512,1024,0x80000000,0xffffffff]:rows.append(('all_low_flags_per_kind',prior.flags(b,i,v)))
 rel=next(i for i,s in enumerate(prior.sections(b)) if s[1]==9)
 for mode in (0,64):
  val=prior.flags(b,rel,mode)
  for j in [1,3,4,5,6,7,8,9]:
   for v in [0,1,2,3,4,5,8,16,64,2048,0xffffffff]:rows.append(('REL_link_info_geometry',prior.field(val,rel,j,v)))
 for p,h in [(call,'2551c35d8e21f03b5bad34e2361c2966ffeddce3f85c315ccdf86d5e894f1f8d'),(data,'927530230f497b8dd2c0df5d867833edd7dd6e806d80761b36bce90ce4c09ad2')]:
  q=p.read_bytes();assert sha(q)==h;i=next(i for i,s in enumerate(prior.sections(q)) if s[1]==9)
  rows.append(('actual_fixed_object',q))
  for v in [0,1,64,65,128,192,0xffffffff]:rows.append(('actual_flag_mutation',prior.flags(q,i,v)))
  for j in [6,7]:
   for v in [0,1,len(prior.sections(q)),0xffffffff]:rows.append(('actual_index_mutation',prior.field(q,i,j,v)))
 return rows
def python_phases(b):
 # Separate independent reference; all phases re-check common header/table/null.
 if not 52<=len(b)<=2048:return (0,0,0)
 ident,ty,m,ver,entry,ph,t,fl,eh,pe,pn,se,n,s=base.HDR.unpack_from(b)
 if (ident,ty,m,ver,entry,ph,fl,eh,pe,pn,se)!=(base.IDENT,1,3,1,0,0,0,52,0,0,40) or not(52<=t and t%4==0 and 2<=n<=16 and 0<s<n and t+40*n<=len(b)):return(0,0,0)
 a=prior.sections(b)
 if any(a[0]):return (0,0,0)
 geom=names=rel=1;ranges=[(t,t+40*n)]
 for name,kind,f,addr,off,z,link,info,al,ent in a[1:]:
  if addr or off<52 or off+z>len(b) or al not in (0,1,2,4,8,16,32,64) or al and off%al:geom=0
  if z:ranges.append((off,off+z))
  if kind==2 and (not 0<link<n or a[link][1]!=3 or ent!=16 or z%16 or info>z//16):geom=0
  if not 0<name<a[s][5]:names=0
  if kind==1:
   if f not in (0,1,2,3,4,6) or link or info or ent:names=0
  elif kind==3:
   if f or link or info or ent or not z or off<52 or off+z>len(b) or b[off] or b[off+z-1]:names=0
  elif kind==2:
   if f:names=0
  elif kind==9:
   if f not in (0,64):names=0
   if not 0<link<n or a[link][1]!=2 or not 0<info<n or a[info][1]!=1 or ent!=8 or z%8:rel=0
  else:names=0
 ranges.sort()
 if any(a1>b0 for (_,a1),(b0,_) in zip(ranges,ranges[1:])):geom=0
 if a[s][1]!=3 or a[s][5]<2:names=0
 return geom,names,rel
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','known-call','known-dataref','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();prior.budget();assert sha(a.compiler.read_bytes())==base.COMP
 old_run=R/'tests/hia_neutral_elf32_section_shape_native_v1.py';info_run=R/'tests/hia_neutral_elf32_section_shape_info_link_v1.py'
 old_receipt=R/'validation/hia-neutral-elf32-section-shape-v1-20261224/report.json';info_receipt=R/'validation/hia-neutral-elf32-section-shape-info-link-v1-20261224/report.json'
 assert sha(old_receipt.read_bytes())=='24ad4ab3fb6a5a2a22682cbe1a0955792e142146d00ad242749f56334341960c'
 assert sha(info_receipt.read_bytes())=='eb8f14e96a9e0dce51a8ccaecfef3537a768646414e29d675bec747ffc7b7336'
 src=(R/'src/hia_neutral_elf32_info_link_staged_v1.hepta').read_bytes();assert sha(src)=='9cac29a9c9a70faeb65c7a1b0369580cf82e90776f037f164d62b59ff4203800'
 gen=R/'tools/author_hia_neutral_elf32_info_link_staged_v1.py';run(sys.executable,gen,'--check')
 with tempfile.TemporaryDirectory(prefix='neutral-elf32-staged-',dir='/tmp') as tmp:
  d=Path(tmp);run(sys.executable,old_run,'--compiler',a.compiler,'--report',d/'original.json')
  assert (d/'original.json').read_bytes()==old_receipt.read_bytes()
  run(sys.executable,info_run,'--compiler',a.compiler,'--known-call',a.known_call,'--known-dataref',a.known_dataref,'--report',d/'prior-info.json')
  assert (d/'prior-info.json').read_bytes()==info_receipt.read_bytes()
  # Recompile initial and final exact candidates, but only final staged code is
  # used for semantic checks. The initial static HOLD is retained.
  run(sys.executable,gen,'--initial','--output',d/'initial.hepta');initial=(d/'initial.hepta').read_bytes();assert sha(initial)=='8c362d040b61f151d55df254f82128deaec397436b3d6502fabeb640f618beaa'
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
  spec=importlib.util.spec_from_file_location('dec',dec);sm=importlib.util.module_from_spec(spec);spec.loader.exec_module(sm);sm.NAMES=set(NAMES);builds={}
  for k,s,h in [('initial',initial,'69e8872e412df1d982975813a9ad848cad566184526942a5d9a0b33aa14929de'),('balanced',src,'fedcc9e6cddce1b590c1a53743824f67409be7d9adcf82074f80749f9071a963')]:
   prior.budget();o=run(a.compiler,input=s,env={'PATH':''});assert sha(o)==h and o==run(a.compiler,input=s,env={'PATH':''});(d/(k+'.o')).write_bytes(o)
   run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/(k+'.o'),'-o',d/(k+'.so'))
   assert not run('nm','-u',d/(k+'.so')).strip() and b'There are no relocations' in run('readelf','-Wr',d/(k+'.so'))
   stat=sm.analyze(d/(k+'.so'),s.count(b'\nfn '))
   builds[k]={'source_sha256':sha(s),'object_sha256':sha(o),'object_bytes':len(o),'static_stack':stat}
  lib=C.CDLL(str(d/'balanced.so'));fs=[getattr(lib,n) for n in NAMES];cs=[];libs=[]
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   so=d/(name+'.so');run('cc','-shared','-fPIC',*opts,F/'oracle.c','-o',so);cl=C.CDLL(str(so));libs.append(cl);cs.append([getattr(cl,'phase_'+n) for n in PHASES])
  for f in fs+[f for arm in cs for f in arm]:f.argtypes=[C.c_void_p,C.c_uint64];f.restype=C.c_uint64
  rows=corpus(a.known_call,a.known_dataref);prior_stream=hashlib.sha256();stage_stream=hashlib.sha256();counts={};nonmonotone=0;actual_41=0
  for tag,b in rows:
   old,new=base.oracle(b),prior.new_oracle(b);prior_stream.update(struct.pack('<IBB',len(b),old,new)+b)
   want=python_phases(b);assert int(all(want))==new,(tag,want,new)
   w=C.create_string_buffer(b or b'\0');before=bytes(w)
   fwd=tuple(f(w,len(b)) for f in fs);rev=tuple(f(w,len(b)) for f in fs[::-1])[::-1]
   assert fwd==rev==want and all(tuple(f(w,len(b)) for f in arm)==want for arm in cs),(tag,want,fwd,rev)
   assert bytes(w)==before
   nonmonotone+=int(want[0]==0 and (want[1] or want[2]))
   mask=sum(v<<i for i,v in enumerate(want));counts[str(mask)]=counts.get(str(mask),0)+1
   stage_stream.update(struct.pack('<IB',len(b),mask)+b)
   if tag=='actual_flag_mutation' and any(s[1]==9 and s[2]==65 for s in prior.sections(b)):
    assert new==0 and want[1]==0;actual_41+=1
  assert len(rows)==6392 and prior_stream.hexdigest()=='645d9d1f9e95ec632e31d0dc522028c44de716c64bc22c2877780b508aab1398' and actual_41==2
  assert all(f(None,0)==0 for f in fs+[f for arm in cs for f in arm])
  # Independent read gate: malformed string range has no preceding trusted phase.
  good=base.make(16,1,3,2048);rel=next(i for i,s in enumerate(prior.sections(good)) if s[1]==9);good=prior.flags(good,rel,64)
  bad=prior.field(good,1,4,0xffffffff);assert python_phases(good)==(1,1,1) and python_phases(bad)==(0,0,1)
  for fn,want in zip(fs,(0,0,1)):
   w=C.create_string_buffer(bad);assert fn(w,len(bad))==want
  (d/'sample.inc').write_text(','.join(map(str,good)));(d/'bad.inc').write_text(','.join(map(str,bad)))
  run('cc','-std=gnu11','-O2','-pthread','-I'+str(d),F/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:balanced.so','-o',d/'guard')
  proc=subprocess.run([str(d/'guard')],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  guard=json.loads(proc.stdout) if proc.returncode==0 else {'exit':proc.returncode,'stdout':proc.stdout.decode(),'stderr':proc.stderr.decode()}
  # Compiled mutant only changes exact finite flag value, not safety checks.
  needle=b'infoflag:u64 = const() {"value":64}';assert src.count(needle)==1
  o=run(a.compiler,input=src.replace(needle,b'infoflag:u64 = const() {"value":65}'),env={'PATH':''});(d/'wrong.o').write_bytes(o)
  run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'wrong.o','-o',d/'wrong.so')
  wl=C.CDLL(str(d/'wrong.so'));wf=getattr(wl,NAMES[1]);wf.argtypes=fs[1].argtypes;wf.restype=C.c_uint64
  for flag,exp in [(64,(1,0)),(65,(0,1))]:
   w=C.create_string_buffer(prior.flags(good,rel,flag));assert (fs[1](w,len(good)),wf(w,len(good)))==exp
  prior.budget()
  report={'scope':'Three separate read-only anonymous ELF32 metadata stages; all independently validate bounded length, header, section-table range/null. Geometry+symbol, names/types+bounded string edges, REL links and target. No stage trusts previous result. Boolean host conjunction on one immutable byte view; non-atomic, no loader or input object execution/link, no arbitrary admission. Atomic prior HOLD retained; 4KiB reserve and 16KiB gate unchanged.','prior_commit':'ed0ee82a3807af059152c54fa9fd13ec85c0c921','prior_original_receipt_sha256':sha(old_receipt.read_bytes()),'prior_original_5140_actual_replay_exact':True,'prior_info_receipt_sha256':sha(info_receipt.read_bytes()),'prior_info_6392_actual_replay_exact':True,'prior_corpus_exact_sha256':prior_stream.hexdigest(),'stage_transcript_sha256':stage_stream.hexdigest(),'phase_mask_counts':counts,'phase_independence_negative_predecessor_fail':nonmonotone,'actual_0x41_reject_rows':actual_41,'rows':len(rows),'staged_forward_reverse_native_calls':6*len(rows),'staged_original_C_phase_calls':9*len(rows),'independent_null_calls':12,'actual_invalid_string_without_previous_stage':3,'compiled_wrong_0x41_object_sha256':sha(o),'actual_guard':guard,'initial_and_single_balance':builds,'source_of_actual_two_external_fixtures':'exact #436 joint target 37a23969 scenario0; --known-call, --known-dataref; raw objects not retained here','new_staged_ABI_exports':3,'same_shape_policy_not_new_original_coverage':True,'input_object_links':0,'input_object_executions':0,'whole_linux_acceptance':'HOLD'}
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({'rows':len(rows),'actual_guard':guard,'phase_masks':counts,'balanced_stack':builds['balanced']['static_stack']['entries']},sort_keys=True))
if __name__=='__main__':main()
