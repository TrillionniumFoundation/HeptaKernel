#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact anonymous four scalar words; no actual bitmap/state/memory. Strict first."""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
PINS={
'old':('linux_hweight_values_v1','90ba58f5f3db3217b3b11627905c1312b5e986cd5860d65ab1d9f42bd6942614','9d27b4a270e5405255f41ab41a9b792fa713bc57c14b40a4bcd019b926cec7cc'),
'v4':('linux_hweight_nibble8_v4','a2e6d70a951452c4a7458de577bb88b577e30c195527f933984abff7990c1eed','c1955d947a042054b912ffa96cf10ae9a2beec7f4b267cb3bb40915c0e228dbe'),
'v5':('linux_hweight_width_projection_elided_v5','5af2a09c3f12a7ec8e5c303173640435d70d8a2790ec7e672520cff282ab816f','ce07a6307fbe638c74f1b139d7ce348013ad0b6eee83f8b0fa0dac10b7bf965a'),
'caller':('linux_copied_bitmap_weight_values_v1','242539536e3aab81e627f462668bba4ff9cb7cdbca70e169b5f930833b52783b','cc95a985af481de987ab7aaaa6a73e28f365eb7bf79dd14f47cccaf359bcea85')}
PINS['v6']=('linux_hweight_final_mask_elided_v6','7a6768d67512a4faf3abe91bfe4bf16f7b83bace34e62defc420688fa553e4a6','29a8e4736cfb7df8eb52faa50f823ea3aecc8920ac58f589a4cad9fe28b0aad7')
def sha(x):return hashlib.sha256(x).hexdigest()
def git(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('input-root','compiler','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();base=a.input_root.resolve();r=base/'original';uproot=base/'upstream';b=a.build.resolve();co=a.compiler.resolve();fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 assert sha(co.read_bytes())==COMP
 for manifest in ('inputs.json','current-inputs.json'):
  for e in json.loads((base/manifest).read_bytes()):
   x=(base/e['folder']/e.get('dest',e['path'])).read_bytes();assert (len(x),sha(x),git(x))==(e['bytes'],e['sha256'],e['blob'])
 sys.path.insert(0,str(r/'tests'));import linux_priority_arrays_stack_v1 as stack;import linux_copied_bitmap_weight_values_v1_compare as cmp
 assert sha((r/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 stack.NAMES={cmp.NAME,*[f'native_linux_hweight{w}_value_v1' for w in (8,16,32,64)]}
 b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());fix=r/'tests/fixtures/linux_copied_bitmap_weight_values_v1'
 raw=(r/'docs/evidence/native-linux-copied-bitmap-weight-values-v1.json').read_bytes();assert sha(raw)=='0a560c56088383da02f37d03460f7299a1a3b638e2269dc5960d8cabc8d69145';prior=json.loads(raw)
 lockraw=(r/'compatibility/native-linux-copied-bitmap-weight-values-v1-source-lock.json').read_bytes();assert ident(lockraw)==prior['source_lock'];lock=json.loads(lockraw);up=[]
 for path,row in lock['source_files'].items():
  x=(uproot/row.get('local_name',Path(path).name)).read_bytes();assert ident(x)=={k:row[k] for k in ('bytes','sha256')} and git(x)==row['git_blob'];up.append(x)
 for name,row in lock['exact_excerpts'].items():x=(fix/name).read_bytes();assert ident(x)==row and any(x in z for z in up)
 for path,row in prior['harnesses'].items():
  if path.endswith('_run.py'):continue
  assert ident((r/path).read_bytes())==row
 v4=(r/'validation/native-linux-hweight-nibble8-v4-20261225/report.json').read_bytes();assert sha(v4)=='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'
 joint=(r/'validation/native-linux-copied-word-weight-hweight-v4-joint-v1-20261225/report.json').read_bytes();pj=json.loads(joint);assert pj['status']=='PASS_ORDINARY_FOUR_WORD_WEIGHT_HWEIGHT_V4'
 v5=(r/'validation/native-linux-hweight-width-projection-elided-v5-20261225/receipt.json').read_bytes();p5=json.loads(v5);assert p5['status']=='PASS_ORDINARY_HWEIGHT_WIDTH_PROJECTION_ELIDED_V5' and p5['source_sha256']==PINS['v5'][1] and p5['object_sha256']==PINS['v5'][2]
 v6=(base/'current/validation/native-linux-hweight-final-mask-elided-v6-20261225/receipt.json').read_bytes();assert sha(v6)=='77e19d54d61f95d2231b3013eab425ca21ab3cd448670ad870f3b88511e6d2aa'
 hist=(base/'current/validation/native-linux-copied-word-weight-hweight-v5-joint-v1-20261225/report.json').read_bytes();assert sha(hist)=='53ef82ef40b18ce0c5d6b880e7418db8579a40057221033e76fc9cec610681ae';h5=json.loads(hist)
 sources={k:(base/'current/src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(sources[k])==v[1] for k,v in PINS.items());assert git(sources['old'])==lock['existing_provider']['git_blob']
 assert sources['v4'].split(b'fn native_linux_hweight16_value_v1(')[0]==sources['v5'].split(b'fn native_linux_hweight16_value_v1(')[0]
 def obj(tag,s,pin=None):
  o=run(co,input=s,env={'PATH':''});assert o==run(co,input=s,env={'PATH':''}) and (pin is None or sha(o)==pin)
  f=b/(tag+'.o');f.write_bytes(o);ab=b/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),f,b/(tag+'-copy.o'));assert f.read_bytes()==o;return f,ab.read_bytes(),sha(o)
 objects={k:obj(k,s,PINS[k][2]) for k,s in sources.items()};assert objects['old'][1]==objects['v4'][1]==objects['v5'][1]==objects['v6'][1];assert sha(objects['v5'][1])==p5['exact_abi_sha256']==json.loads(v4)['exact_abi_sha256']
 rel=run('readelf','-Wr',objects['caller'][0]);assert rel.count(b'R_X86_64_PLT32')==1 and b'native_linux_hweight64_value_v1' in rel
 for k in ('old','v5','v6'):assert b'There are no relocations' in run('readelf','-Wr',objects[k][0])
 def link(tag,oo):
  so=b/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*oo,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
  st=stack.analyze(so,6);return so,st,st['engineering_pass']==5 and st['engineering_hold']==0
 graphs={};tags=('old','v5','v6')
 for tag in tags:
  for order,oo in [('F',[objects[tag][0],objects['caller'][0]]),('R',[objects['caller'][0],objects[tag][0]])]:graphs[tag+order]=link(tag+order,oo)
 mutations={'wrong-prefix-limit':(b'compare.le(bits,max)',b'compare.lt(bits,max)'),'wrong-word1-threshold':(b'compare.gt(cbits,c64)',b'compare.gt(cbits,c128)'),'wrong-word2-threshold':(b'compare.gt(cbits,c128)',b'compare.gt(cbits,c192)'),'wrong-word3-value':(b'call(cd,rem3)',b'call(cc,rem3)'),'wrong-tail-mask':(b'int.shr.checked(all,shift)',b'int.shl.checked(all,shift)'),'wrong-tail-and':(b'bit.and(tw,mask)',b'bit.or(tw,mask)'),'wrong-sum':(b'int.add.wrap(sum01,sum23)',b'int.sub.wrap(sum01,sum23)'),'wrong-refusal':(b'no:u64 = const() {"value":18446744073709551615}',b'no:u64 = const() {"value":0}')}
 controls=[]
 for tag in tags:
  for label,(x,y) in mutations.items():
   src=sources['caller'];assert src.count(x)==1;o,ab,h=obj(tag+'-'+label,src.replace(x,y));assert ab==objects['caller'][1];controls.append((tag,label,h,link(tag+'-'+label,[objects[tag][0],o]),False))
  src=sources[tag];i=src.index(b'fn native_linux_hweight64_value_v1(');j=src.index(b'\nend\n',i)+5;s=src[i:j];x,y=(b'int.add.wrap(group16,sh32)',b'int.sub.wrap(group16,sh32)') if tag=='old' else (b'int.mul.wrap(counts8,byte_sum_factor)',b'int.add.wrap(counts8,byte_sum_factor)')
  assert s.count(x)==1;o,ab,h=obj(tag+'-wrong-provider',src[:i]+s.replace(x,y)+src[j:]);assert ab==objects[tag][1];controls.append((tag,'accepted-wrong-hweight-provider',h,link(tag+'-wrong-provider',[o,objects['caller'][0]]),tag!='old'))
 # Specific candidate width64 bad-mask analogue, all other source exact.
 for width_tag in ('v5','v6'):
  src=sources[width_tag];i=src.index(b'fn native_linux_hweight64_value_v1(');j=src.index(b'\nend\n',i)+5;s=src[i:j]
  m=b'  bad_mask:u64 = const() {"value":4294967295}\n  bad_word:u64 = bit.and(x,bad_mask)\n'
  assert s.count(b'  sh1:u64 = int.shr.checked(x,c1)')==1 and s.count(b'int.sub.wrap(x,paired)')==1
  s=s.replace(b'  sh1:u64 = int.shr.checked(x,c1)',m+b'  sh1:u64 = int.shr.checked(bad_word,c1)').replace(b'int.sub.wrap(x,paired)',b'int.sub.wrap(bad_word,paired)')
  o,ab,h=obj(width_tag+'-wrong-provider-width',src[:i]+s+src[j:]);assert ab==objects[width_tag][1];controls.append((width_tag,'wrong-hweight64-width-analogue',h,link(width_tag+'-wrong-provider-width',[o,objects['caller'][0]]),True))
 strict=all(v[2] for v in list(graphs.values())+[x[3] for x in controls])
 (b/'static.json').write_text(json.dumps(dict(status='PASS' if strict else 'HOLD',actual_invocations=0,graphs={k:v[1] for k,v in graphs.items()},controls=[dict(tag=t,label=l,object_sha256=h,strict=s[1],strict_pass=s[2]) for t,l,h,s,_ in controls]),sort_keys=True,indent=2)+'\n')
 if not strict:print('HOLD');return
 # All six complete original graphs and all 28 full negative graphs strict
 # before any actual native or original C oracle call.
 refs={}
 for tag,ext in [('slow',[]),('fast',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'])]:
  so=b/(tag+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',*ext,fix/'oracle.c','-o',so);refs[tag]=so
 guard=b/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',r/'tests/linux_copied_bitmap_weight_values_v1_stack.c','-o',guard,'-ldl');res={}
 for tag,(so,st,_) in graphs.items():
  out=b/(tag+'.json');corpus=b/(tag+'.bin');run(sys.executable,'-I','-S','-B',cmp.__file__,'--native',so,'--original-slow',refs['slow'],'--original-fast',refs['fast'],'--output',out,'--corpus',corpus)
  z=json.loads(out.read_bytes());assert z==prior['comparison'];g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,corpus));assert g==prior['actual_protected_thread']
  res[tag]=dict(linked_sha256=sha(so.read_bytes()),static=st,comparison=z,guard=g)
  if tag.startswith(('old','v5')):
   assert res[tag]==h5['results'][tag]
 assert len({(b/(tag+'.bin')).read_bytes() for tag in graphs})==1
 neg={};libs=[cmp.oracle(x) for x in refs.values()]
 for tag,label,h,(so,st,_),analogue in controls:
  f=cmp.native(so);good=cmp.native(graphs[tag+'F'][0]);witness=None
  for row in cmp.cases():
   valid,want=cmp.model(row);got=f(*row)
   if got!=want:
    assert good(*row)==want and (not valid or all(c(*row)==want for c in libs))
    witness=dict(row=list(row),expected=want,observed=got);break
  assert witness is not None
  if not analogue:assert all(witness[k]==prior['semantic_mutants'][label][k] for k in witness)
  if tag in ('old','v5'):
   expect=h5['compiled_source_controls'][tag+'-'+label];assert witness==expect['witness'] and h==expect['object_sha256']
  neg[tag+'-'+label]=dict(witness=witness,object_sha256=h,strict=st,analogue=analogue)
 refusals=[]
 for tag in tags:
  for name,oo in [('missing',[objects['caller'][0]]),('duplicate',[objects[tag][0],objects[tag][0],objects['caller'][0]])]:
   z=subprocess.run(['ld','-shared','--no-undefined','-o',str(b/'refused.so'),*map(str,oo)],capture_output=True);assert z.returncode;refusals.append(dict(variant=tag,kind=name,exit=z.returncode))
 for a0,a1 in [('old','v5'),('old','v6'),('v5','v6')]:
  z=subprocess.run(['ld','-shared','--no-undefined','-o',str(b/'refused.so'),str(objects[a0][0]),str(objects[a1][0]),str(objects['caller'][0])],capture_output=True);assert z.returncode and b'multiple definition' in z.stderr;refusals.append(dict(kind='alternative_duplicate',variant=a0+'/'+a1,exit=z.returncode))
 report=dict(status='PASS_ORDINARY_FOUR_WORD_WEIGHT_HWEIGHT_V6',compiler_sha256=COMP,decoder_sha256=DEC,pins=PINS,prior_receipt_sha256=sha(raw),source_lock_sha256=sha(lockraw),prior_v4_receipt_sha256=sha(v4),prior_v4_joint_receipt_sha256=sha(joint),prior_v5_receipt_sha256=sha(v5),prior_v5_joint_sha256=sha(hist),prior_v6_receipt_sha256=sha(v6),provider_abi_sha256=sha(objects['v5'][1]),unchanged_caller_abi_sha256=sha(objects['caller'][1]),caller_relocations=1,caller_only_reaches_hweight64=True,strict_all_graphs_and_mutants_before_invocation=True,results=res,original_c_profiles={k:ident(v.read_bytes()) for k,v in refs.items()},compiled_source_controls=neg,ordinary_link_refusals=refusals,scope='Four original anonymous scalar words and bounded prefix count, only original copy-based numerical C fixture; not actual bitmap/memory/resources/system/kernel. Only actual hweight64 import, no isolated8 claim. No default or production change.',full_linux='HOLD')
 (b/'semantic.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=report['status'],controls=len(neg),graphs=len(res))))
if __name__=='__main__':main()
