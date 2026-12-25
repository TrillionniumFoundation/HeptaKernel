#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original four copied anonymous integers, not actual bitmap/data or system state."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
import linux_copied_bitmap_weight_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
BASE=R/'docs/evidence/native-linux-copied-bitmap-weight-values-v1.json'
LOCK=R/'compatibility/native-linux-copied-bitmap-weight-values-v1-source-lock.json'
FIX=R/'tests/fixtures/linux_copied_bitmap_weight_values_v1'
PINS={
'old':('linux_hweight_values_v1','90ba58f5f3db3217b3b11627905c1312b5e986cd5860d65ab1d9f42bd6942614','9d27b4a270e5405255f41ab41a9b792fa713bc57c14b40a4bcd019b926cec7cc'),
'new':('linux_hweight_nibble8_v4','a2e6d70a951452c4a7458de577bb88b577e30c195527f933984abff7990c1eed','c1955d947a042054b912ffa96cf10ae9a2beec7f4b267cb3bb40915c0e228dbe'),
'caller':('linux_copied_bitmap_weight_values_v1','242539536e3aab81e627f462668bba4ff9cb7cdbca70e169b5f930833b52783b','cc95a985af481de987ab7aaaa6a73e28f365eb7bf79dd14f47cccaf359bcea85')}
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b)}
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','upstream-dir','report'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 raw=BASE.read_bytes();assert sha(raw)=='0a560c56088383da02f37d03460f7299a1a3b638e2269dc5960d8cabc8d69145';prior=json.loads(raw)
 lockraw=LOCK.read_bytes();assert ident(lockraw)==prior['source_lock'];lock=json.loads(lockraw);up=[]
 for path,row in lock['source_files'].items():
  b=(a.upstream_dir/row.get('local_name',Path(path).name)).read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256')} and git(b)==row['git_blob'];up.append(b)
 for name,row in lock['exact_excerpts'].items():
  b=(FIX/name).read_bytes();assert ident(b)==row and any(b in x for x in up)
 for path,row in prior['harnesses'].items():
  if path.endswith('_run.py'):continue # historical raw admission not rerun
  assert ident((R/path).read_bytes())==row
 sources={k:(R/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(v)==PINS[k][1] for k,v in sources.items());assert git(sources['old'])==lock['existing_provider']['git_blob']
 mid=(R/'src/linux_hweight_sum_product_v2.hepta').read_bytes();assert sha(mid)=='b770fb4fa9a9cc6bf5dcbf8694e3ec30ede3d9dfb69126f1aee9265177512506'
 assert mid.split(b'fn native_linux_hweight16_value_v1(')[1]==sources['new'].split(b'fn native_linux_hweight16_value_v1(')[1]
 lp=(R/'validation/native-linux-hweight-nibble8-v4-20261225/report.json').read_bytes();assert sha(lp)=='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'
 stack.NAMES={cmp.NAME,*[f'native_linux_hweight{w}_value_v1' for w in (8,16,32,64)]}
 with tempfile.TemporaryDirectory() as t:
  d=Path(t)
  def obj(tag,b,pin=None):
   o=run(compiler,input=b,env={'PATH':''});assert o==run(compiler,input=b,env={'PATH':''}) and (pin is None or sha(o)==pin)
   f=d/(tag+'.o');f.write_bytes(o);ab=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),f,d/(tag+'-copy.o'));assert f.read_bytes()==o
   return f,ab.read_bytes(),sha(o)
  objects={k:obj(k,b,PINS[k][2]) for k,b in sources.items()};assert objects['old'][1]==objects['new'][1]
  assert sha(objects['new'][1])==json.loads(lp)['exact_abi_sha256']
  rel=run('readelf','-Wr',objects['caller'][0]);assert rel.count(b'R_X86_64_PLT32')==1 and b'native_linux_hweight64_value_v1' in rel
  for k in ('old','new'):assert b'There are no relocations' in run('readelf','-Wr',objects[k][0])
  def link(tag,objs):
   so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so)
   assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
   st=stack.analyze(so,6);assert st['engineering_pass']==5 and st['engineering_hold']==0
   return so,st
  graphs={}
  for tag in ('old','new'):
   for order,oo in [('F',[objects[tag][0],objects['caller'][0]]),('R',[objects['caller'][0],objects[tag][0]])]:graphs[tag+order]=link(tag+order,oo)
  # Complete all four graphs strictly before any native or C oracle invocation.
  refs={}
  for tag,ext in [('slow',[]),('fast',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'])]:
   so=d/(tag+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',*ext,FIX/'oracle.c','-o',so);refs[tag]=so
  guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_copied_bitmap_weight_values_v1_stack.c','-o',guard,'-ldl')
  results={}
  for tag,(so,st) in graphs.items():
   out=d/(tag+'.json');corpus=d/(tag+'.bin')
   run(sys.executable,'-I','-S','-B',cmp.__file__,'--native',so,'--original-slow',refs['slow'],'--original-fast',refs['fast'],'--output',out,'--corpus',corpus)
   z=json.loads(out.read_bytes());assert z==prior['comparison']
   g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,corpus));assert g==prior['actual_protected_thread']
   results[tag]=dict(linked_sha256=sha(so.read_bytes()),static=st,comparison=z,guard=g)
  assert len({(d/(tag+'.bin')).read_bytes() for tag in graphs})==1
  muts={'wrong-prefix-limit':(b'compare.le(bits,max)',b'compare.lt(bits,max)'),'wrong-word1-threshold':(b'compare.gt(cbits,c64)',b'compare.gt(cbits,c128)'),'wrong-word2-threshold':(b'compare.gt(cbits,c128)',b'compare.gt(cbits,c192)'),'wrong-word3-value':(b'call(cd,rem3)',b'call(cc,rem3)'),'wrong-tail-mask':(b'int.shr.checked(all,shift)',b'int.shl.checked(all,shift)'),'wrong-tail-and':(b'bit.and(tw,mask)',b'bit.or(tw,mask)'),'wrong-sum':(b'int.add.wrap(sum01,sum23)',b'int.sub.wrap(sum01,sum23)'),'wrong-refusal':(b'no:u64 = const() {"value":18446744073709551615}',b'no:u64 = const() {"value":0}')}
  controls={};libs=[cmp.oracle(x) for x in refs.values()]
  def detect(tag,label,so,st,oh,analogue=False):
   f=cmp.native(so);good=cmp.native(graphs[tag+'F'][0])
   for row in cmp.cases():
    valid,want=cmp.model(row);got=f(*row)
    if got!=want:
     assert good(*row)==want and (not valid or all(c(*row)==want for c in libs))
     witness=dict(row=list(row),expected=want,observed=got)
     if not analogue:assert all(witness[k]==prior['semantic_mutants'][label][k] for k in witness)
     controls[tag+'-'+label]=dict(witness=witness,object_sha256=oh,strict_pass=st['engineering_pass'],analogue=analogue);return
   raise AssertionError(label)
  for tag in ('old','new'):
   for label,(aa,bb) in muts.items():
    b=sources['caller'];assert b.count(aa)==1;o,_,h=obj(tag+'-'+label,b.replace(aa,bb));so,st=link(tag+'-'+label,[objects[tag][0],o]);detect(tag,label,so,st,h)
   provider=sources[tag];i=provider.index(b'fn native_linux_hweight64_value_v1(');j=provider.index(b'\nend\n',i)+5;region=provider[i:j]
   aa,bb=(b'int.add.wrap(group16,sh32)',b'int.sub.wrap(group16,sh32)') if tag=='old' else (b'int.mul.wrap(counts8,byte_sum_factor)',b'int.add.wrap(counts8,byte_sum_factor)')
   assert region.count(aa)==1;o,_,h=obj(tag+'-wrong-provider',provider[:i]+region.replace(aa,bb)+provider[j:]);so,st=link(tag+'-wrong-provider',[o,objects['caller'][0]]);detect(tag,'accepted-wrong-hweight-provider',so,st,h,tag=='new')
  refusals=[]
  for tag in ('old','new'):
   for name,oo in [('missing',[objects['caller'][0]]),('duplicate',[objects[tag][0],objects[tag][0],objects['caller'][0]])]:
    z=subprocess.run(['ld','-shared','--no-undefined','-o',str(d/'refused.so'),*map(str,oo)],capture_output=True);assert z.returncode;refusals.append(dict(variant=tag,kind=name,exit=z.returncode))
  z=subprocess.run(['ld','-shared','--no-undefined','-o',str(d/'refused.so'),str(objects['old'][0]),str(objects['new'][0]),str(objects['caller'][0])],capture_output=True);assert z.returncode and b'multiple definition' in z.stderr
  report=dict(status='PASS_ORDINARY_FOUR_WORD_WEIGHT_HWEIGHT_V4',compiler_sha256=C,decoder_sha256=DEC,pins=PINS,prior_receipt_sha256=sha(raw),source_lock_sha256=sha(lockraw),prior_v4_receipt_sha256=sha(lp),provider_abi_sha256=sha(objects['new'][1]),unchanged_caller_abi_sha256=sha(objects['caller'][1]),caller_relocations=1,results=results,original_c_profiles={k:ident(v.read_bytes()) for k,v in refs.items()},compiled_source_controls=controls,ordinary_link_refusals=refusals,alternative_duplicate_refusal=z.returncode,scope='Only four original anonymous copied scalar words and bounded prefix size; actual HIA uses the 64-bit hweight provider body, retained from v2, and does not call isolated8. Full original two-object graph with five ordinary exports, static before calls, same source harness and original corpus. Original C fixture local copied array only. No actual bitmap/data/pointer/resource/system/kernel, no historical raw admission or production adoption.',full_linux='HOLD')
  a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
