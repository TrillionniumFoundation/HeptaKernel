#!/usr/bin/env python3
"""Only ordinary caller-supplied unsigned rotation arithmetic, all eight fixed exports."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,random,re,statistics,struct,subprocess as S,sys,copy
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];F=ROOT/'tests/fixtures/linux_rotate_repeat_half_v2'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
OLD='716872a9a3e57e09a845016ebc177927702209e7f3b7f304a3b8c5aa8f0e2519';OLDOBJ='abf5dd4a01c884544091943d26b58601108ef5eb9d8b2a66661e6c1389678f02';MID='c4d14da942ae438f85d633cd649c5c6a2edb6532d6b75f5b67718b11fc30a955';MIDOBJ='5f45e70946ea630e36f302ab71ae5020785166578f7d6cb91900cd8314f2b404';V3='413546711eb04723fd64680c79b5d5477e36081fc6910eff0ef3313072094c17';V3OBJ='9aeed59b72eaef75962dbaa1a84ef16b6c363b3a968cb9b0247a178cda937aca';NEW='aeebbe152bf32e4d7e427d8085c44b5758f8f38e343b93b8e59425ee42c9a51b';NEWOBJ='4728194bc5f8c579b6d0ed1ca31aee5059d8ff67285082332f9eae123d30f0da'
def sha(x):return H.sha256(x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):
 q=S.run([str(x) for x in a],capture_output=True,**kw);assert q.returncode==0,(a,q.returncode,q.stderr);return q.stdout
def load(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser()
 for x in ('prior-root','compiler','analyzer','source-lock','original-summary','historical-observations','historical-negative','build'):p.add_argument('--'+x,type=Path,required=True)
 a=p.parse_args();r=a.prior_root.resolve();d=a.build.resolve();d.mkdir(exist_ok=False)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 old=r/'src/linux_rotate_v1.hepta';mid=r/'src/linux_rotate_repeat_half_v2.hepta';v3=r/'src/linux_rotate_repeat_both_v3.hepta';new=ROOT/'src/linux_rotate_repeat_mul_v4.hepta';raw=old.read_bytes();mr=mid.read_bytes();vr=v3.read_bytes();nr=new.read_bytes();assert sha(raw)==OLD and sha(mr)==MID and sha(vr)==V3 and sha(nr)==NEW
 run(sys.executable,ROOT/'tools/author_linux_rotate_repeat_mul_v4.py','--prior',v3,'--output',new,'--check')
 for direction in ('rol','ror'):
  pat=rb'^fn native_linux_'+direction.encode()+rb'64_v1\(.*?^end\n';assert re.search(pat,vr,re.M|re.S).group()==re.search(pat,nr,re.M|re.S).group()
 for w in (8,16,32):
  for direction in ('rol','ror'):
   pat=rb'^fn native_linux_'+direction.encode()+str(w).encode()+rb'_v1\(.*?^end\n';o=re.search(pat,vr,re.M|re.S).group();n=re.search(pat,nr,re.M|re.S).group()
   olddup=b'  upper:u64 = int.shl.checked(word,width)\n  duplicated:u64 = bit.or(upper,word)'
   newdup=f'  duplicate_factor:u64 = const() {{"value":{(1<<w)+1}}}\n  duplicated:u64 = int.mul.wrap(word,duplicate_factor)'.encode()
   assert o.count(olddup)==1 and o.replace(olddup,newdup)==n
 assert sha(a.original_summary.read_bytes())=='85621ec2a187b9e3b7b24e023c8f26da5ea8bc625b4e78800f53b8abe236e891';history=json.loads(a.original_summary.read_text())
 assert sha(a.historical_observations.read_bytes())==history['native_observations']['sha256']=='357264bbfa5a6ce1d6a2c5a3fcf6e7e3efab1958eca9fa030fcdc616dc2f750b'
 assert sha(a.historical_negative.read_bytes())=='f40467175d70f61f6cebf96aa41268b678d78f07d4923cb101d5bee89f1c8d81';oldneg=json.loads(a.historical_negative.read_text());assert oldneg['count']==17
 lk=json.loads(a.source_lock.read_text());row,=lk['files'];assert lk['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d' and row==history['locked_header']
 h=(r/row['local_path']).read_bytes();assert ident(h)=={k:row[k] for k in ('bytes','sha256')} and H.sha1(f'blob {len(h)}\0'.encode()+h).hexdigest()==row['git_blob']
 for n,digest in [('linux_rotate_v1_cases.py','7420c38d1b0e0986ab05007d9c26e33d0177bf337aa226941ffc678c57834f37'),('linux_rotate_v1_reference.py','0f21c41954f4ae6b7c19e795fb820358aae3337b569c2e14adb4b1779a3ef2b4')]:
  assert sha((r/'tests'/n).read_bytes())==digest
 sys.path.insert(0,str(r/'tests'));import linux_rotate_v1_cases as cases;import linux_rotate_v1_reference as ref
 dec=load('strict',a.analyzer);dec.NAMES=set(ref.EXPORTS)
 def source():
  line=b'#include <stdint.h>\n_Static_assert(sizeof(unsigned int)==4, "Linux unsigned int width");\n';defs=[];wrappers=[]
  for name,(w,_) in ref.WIDTHS.items():
   original=name.removeprefix('native_linux_').removesuffix('_v1');ut=f'__u{w}';pat=rf'^static inline {ut} {original}\({ut} word, unsigned int shift\)\n\{{\n[^{{}}]+\n\}}'.encode();m=re.findall(pat,h,re.M);assert len(m)==1;defs.extend(m);wrappers.append(f'uint64_t {name}(uint64_t v,uint64_t s) {{ return {original}(({ut})v,(unsigned int)s); }}'.encode())
  return line+b'\n'.join(f'typedef uint{w}_t __u{w};'.encode() for w in (8,16,32,64))+b'\n'+b'\n'.join(defs)+b'\n'+b'\n'.join(wrappers)+b'\n'
 original=source();assert ident(original)==history['original_extracted_source']
 def abi(o):
  q=d/(o.stem+'.abi-read');dup=d/(o.stem+'.copy');run('objcopy','--dump-section','.hia.abi='+str(q),o,dup);raw=q.read_bytes();q.unlink();dup.unlink()
  assert raw[:8]==b'HIALVW01';v,n,s=struct.unpack_from('<QQQ',raw,8);assert (v,n,s)==(1,8,320)
  records=[]
  for i in range(n):
   at=32+i*320;k,l,arity,t,e=struct.unpack_from('<5Q',raw,at);args=list(struct.unpack_from('<'+'Q'*arity,raw,at+40));name=raw[at+168:at+168+l].decode();assert (k,args,t,e)==(2,[1,1],1,8) and name in dec.NAMES;records.append(dict(name=name,kind=k,args=args,result=t,effects=e))
  return records,sha(raw)
 def build(tag,data,pin=None):
  o=d/(tag+'.o');o.write_bytes(run(a.compiler.resolve(),input=data,env={'PATH':''}));assert pin is None or sha(o.read_bytes())==pin
  so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',o) and b'There are no relocations' in run('readelf','-Wr',so)
  st=dec.analyze(so,8);assert st['engineering_pass']==8 and st['engineering_hold']==0
  ab,absha=abi(o);return so,dict(object=ident(o.read_bytes()),elf=ident(so.read_bytes()),strict=st,typed_abi=ab,abi_sha256=absha)
 def funcs(so):
  l=C.CDLL(str(so));f={}
  for n in ref.EXPORTS:
   z=getattr(l,n);z.argtypes=[C.c_uint64,C.c_uint64];z.restype=C.c_uint64;f[n]=z
  return f
 paths=[];meta={}
 for tag,data,pin in [('old',raw,OLDOBJ),('repeat',mr,MIDOBJ),('both',vr,V3OBJ),('mul',nr,NEWOBJ)]:
  pair=[]
  for i in (0,1):
   so,m=build(tag+str(i),data,pin);paths.append(so);pair.append(m)
  assert pair[0]==pair[1];meta[tag]=pair
 assert meta['old'][0]['typed_abi']==meta['repeat'][0]['typed_abi']==meta['both'][0]['typed_abi']==meta['mul'][0]['typed_abi'] and meta['old'][0]['abi_sha256']==meta['repeat'][0]['abi_sha256']==meta['both'][0]['abi_sha256']==meta['mul'][0]['abi_sha256']
 # Complete eight-export old/new full strict gates above occur before any target execution.
 fs=[funcs(so) for so in paths];cs=[];cm=[]
 for tag,flag in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
  c=d/(tag+'.c');c.write_bytes(original);so=c.with_suffix('.so');run('gcc','-std=gnu11',*flag,'-fPIC','-shared','-Wall','-Wextra','-Werror',c,'-o',so);cs.append(funcs(so));cm.append(ident(so.read_bytes()))
 def valid_observation(case,obs):
  w,s=case['args'];assert obs['id']==case['id'] and obs['entry']==case['entry'] and type(obs['alignment']) is int and obs['alignment']==0 and obs['roots']==[] and len(obs['arguments'])==2
  for x,y in zip(obs['arguments'],(w,s)):assert set(x)=={'word'} and type(x['word']) is int and x['word']==y
  assert type(obs['result']) is int and obs['result']==ref.evaluate(case['entry'],w,s)
 rows=list(cases.selected_cases());assert len(rows)==history['original_calls']==22548
 transcript=H.sha256();guardcorpus=d/'corpus.bin';counts={}
 with a.historical_observations.open() as obs,guardcorpus.open('wb') as co:
  for case,line in zip(rows,obs):
   row0=json.loads(line);valid_observation(case,row0);n=case['entry'];w,s=case['args'];value=ref.evaluate(n,w,s)
   assert all(f[n](w,s)==value for f in fs+cs)
   transcript.update((json.dumps(dict(id=case['id'],word=w,shift=s,linux=value,hia=value,python=value),sort_keys=True,separators=(',',':'))+'\n').encode())
   co.write(struct.pack('<4Q',ref.EXPORTS.index(n),w,s,value));counts[n]=counts.get(n,0)+1
  assert not obs.readline()
 assert transcript.hexdigest()==history['comparison_rows']['sha256'] and counts==history['counts_by_export']
 # Exhaust all raw byte values and shift residues at w=8 using the mathematical identity only;
 # At w=16/32, basis and complements sample the linear bit permutation for all residues.
 proof=[]
 for w in (8,16,32):
  vals=range(1<<w) if w==8 else [0,(1<<w)-1,*[1<<k for k in range(w)],*[((1<<w)-1)^(1<<k) for k in range(w)]]
  c=0
  for x in vals:
   assert ((x<<w)|x)==x*((1<<w)+1) and x*((1<<w)+1)<(1<<64)
   for a0 in range(w):
    assert (((x|(x<<w))>>a0)&((1<<w)-1))==ref.evaluate(f'native_linux_ror{w}_v1',x,a0);assert (((x|(x<<w))>>(w-a0))&((1<<w)-1))==ref.evaluate(f'native_linux_rol{w}_v1',x,a0);c+=1
  proof.append(dict(width=w,pure_model_rows=c,input_domain='all byte values' if w==8 else 'all basis and complements plus zero/max'))
 # Original saved observation defects are reproduced in independent ordinary value validation;
 # reference undefined adapter inputs refused (never pass them to native).
 case=rows[0]
 with a.historical_observations.open() as f:base=json.loads(f.readline())
 faults={'wrong_result':lambda x:x.update(result=(x['result']+1)%(1<<64)),'wrong_word':lambda x:x['arguments'][0].update(word=1),'wrong_shift':lambda x:x['arguments'][1].update(word=1),'wrong_id':lambda x:x.update(id='wrong'),'wrong_entry':lambda x:x.update(entry=ref.EXPORTS[-1]),'wrong_alignment':lambda x:x.update(alignment=1),'missing_argument':lambda x:x['arguments'].pop(),'bool_shift':lambda x:x['arguments'][1].update(word=False),'unexpected_root':lambda x:x.update(roots=[{}])}
 rejected=[]
 def refuse(n,f):
  try:f()
  except (AssertionError,ValueError):rejected.append(n)
  else:raise AssertionError(n)
 for n,m in faults.items():x=copy.deepcopy(base);m(x);refuse(n,lambda:valid_observation(case,x))
 for v in (-1,1<<64,True):refuse('invalid_word_'+str(v),lambda:ref.evaluate(ref.EXPORTS[0],v,1));refuse('invalid_shift_'+str(v),lambda:ref.evaluate(ref.EXPORTS[0],1,v))
 assert set(rejected)==set(oldneg['strict_refusals'])-{'abi_magic_corruption','object_text_not_linked_text'}
 guard=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',F/'guard.c','-o',guard,'-ldl');gs=[]
 for so in paths:
  g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,guardcorpus));assert g==dict(status='PASS',actual_native_calls=22548,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);gs.append(dict(variant=so.stem,result=g))
 # Three explicit source mutants; no raw ABI or machine byte modification.
 mutations=[]
 for direction in ('ror','rol'):
  for w in (8,16,32):
   n=f'native_linux_{direction}{w}_v1';pat=rb'^fn '+n.encode()+rb'\(.*?^end\n'
   for variant,source in (('both',vr),('mul',nr)):
    match=re.search(pat,source,re.M|re.S);reg=match.group()
    if variant=='both':old=b'width:u64 = const() {"value":'+str(w).encode()+b'}';bad=b'width:u64 = const() {"value":'+str(w-1).encode()+b'}'
    else:old=b'duplicate_factor:u64 = const() {"value":'+str((1<<w)+1).encode()+b'}';bad=b'duplicate_factor:u64 = const() {"value":'+str(1<<w).encode()+b'}'
    assert reg.count(old)==1;so,m=build(f'mut{variant}{direction}{w}',source[:match.start()]+reg.replace(old,bad)+source[match.end():]);z=funcs(so)[n];difs=0
    for case in rows:
     if case['entry']==n:
      x,s=case['args'];difs+=z(x,s)!=ref.evaluate(n,x,s)
    assert difs>0;mutations.append(dict(variant=variant,direction=direction,width=w,semantic_differences=difs,meta=m))
 dup=[]
 for tag in ('both','mul'):
  p=S.run(['ld','-shared','--no-undefined','-o',str(d/('duplicate-'+tag+'.so')),str(d/'old0.o'),str(d/(tag+'0.o'))],capture_output=True);assert p.returncode and b'multiple definition' in p.stderr;dup.append(p.returncode)
 report=dict(status='PASS_ORDINARY_FIXED_DUPLICATED_WORD_MULTIPLICATION',scope='All eight original anonymous supplied unsigned rotations; six narrow use exact masked duplicated-word multiplication instead of nonoverlap shift/OR; 64-bit v3 bodies unchanged. No actual bitmap, memory address, data, I/O, security, real system state or kernel replacement.',old_source=ident(raw),prior_repeat_source=ident(mr),prior_both_source=ident(vr),new_source=ident(nr),compiler_sha256=COMP,analyzer_sha256=DEC,prior_summary=ident(a.original_summary.read_bytes()),prior_lock=ident(a.source_lock.read_bytes()),original_locked_header=row,original_extracted_source=ident(original),original_c_profiles=cm,original_comparison_transcript_sha256=transcript.hexdigest(),original_rows_each=len(rows),actual_hia_values=8*len(rows),actual_original_c_values=3*len(rows),original_counts=counts,duplicate_word_math_basis_proof=proof,actual_complete_graphs=meta,guard=gs,original_observation_and_reference_rejections_reproduced=rejected,historical_raw_byte_negatives_NOT_REEXECUTED=['abi_magic_corruption','object_text_not_linked_text'],historical_negative_receipt=ident(a.historical_negative.read_bytes()),actual_source_mutations=mutations,duplicate_link_refusals=dup,raw_abi_mutations_this_run=0,actual_linux_replacements=0,old_default_unchanged=True)
 print(json.dumps(report,sort_keys=True,indent=2))
if __name__=='__main__':main()
