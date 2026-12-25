#!/usr/bin/env python3
"""Exact approved ordinary 131 plus exact three copied glyph metadata; no link/exec."""
import ctypes as C,hashlib,json,os,random,struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import elf,sha
from hia_link_views_support import bundle,gate_call_guarded
from test_hia_view_prelink64_ordinary import ident,records
from test_hia_view_prelink192_ordinary import oracle
from test_hia_view_prelink32 import raw_objects
import hia_view_prelink192_index as old
import hia_view_prelink192_index_two_exact_neutral_tail as new
import hia_view_prelink64 as small
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def budget(p,start=False):
 s=os.statvfs(p);assert s.f_bavail*s.f_frsize>=(5.3 if start else 5)*(1<<30) and s.f_favail>=70000
def gate(d,lock):
 b=(d/'gate.o').read_bytes();s=(d/'gate.so').read_bytes();src=(d/'gate.hepta').read_bytes()
 assert sha(b)==lock['object_sha256'] and sha(src)==lock['source_sha256']
 t=elf(b)['sections']['.text']['data'];assert sha(t)==lock['text_sha256'] and elf(s)['sections']['.text']['data']==t
 lib=C.CDLL(str((d/'gate.so').resolve()));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint32
 assert C.string_at(C.cast(f,C.c_void_p).value,len(t))==t
 return lib,f,{'source':ident(src),'object':ident(b),'loaded_text_sha256':sha(t),'shared':ident(s)}
def main():
 w=Path(sys.argv[1]).resolve();o=Path(sys.argv[2]).resolve();paths=list(map(Path,sys.argv[3:]));assert len(paths)==3 and not o.exists();budget(o.parent,True)
 base=w/'hk_bit_scan_20261224';q=base/'prelink192-index-two-tail-r1'
 a=(q/'receipt.json').read_bytes();ix=(HERE.parent/'native-hia-view-prelink192-index-two-exact-neutral-tail-v1-20261224/index.json').read_bytes();assert blob(ix)=='5c657c724349d748d54c1c0907a2c52ee4a095e3'
 i=json.loads(ix);assert ident(a)=={'bytes':i['receipt_bytes'],'sha256':i['receipt_sha256']};r=json.loads(a)
 b=(w/'hk_lib_string_20261224/metadata131-r3/report.json').read_bytes();assert sha(b)=='4b3e0594d5d2891a4b919eb1073ad79daaf45a7cbec18f2d536b383781e3ffcb';prior=json.loads(b)
 c=(base/'prelink192-approved-union-r1/receipt.json').read_bytes();assert sha(c)=='ccd499933b7017579b3779143441de4113089e694499311245f1dddabe41c8b0';old122=json.loads(c)
 raw=(q/'combined-replacement.bundle').read_bytes();subref={x['case']:x for x in r['substituted131']};assert ident(raw)==subref['combined-forward']['exact_dispatch_replacement_input']
 patched=raw_objects(raw);assert len(patched)==131 and bundle(patched)==raw
 for j,x in enumerate(patched):
  want=r['dispatcher_exact_replacement'] if j==128 else (old122['objects'][j]['object'] if j<122 else prior['objects'][j-122]['object'])
  assert ident(x)==want
 orig=(base/'prelink192-index-two-tail-cost-r1/original-dispatch.o').read_bytes();assert ident(orig)==r['dispatcher_original']
 original=patched.copy();original[128]=orig
 assert sum(x!=y for x,y in zip(original,patched))==1 and records(orig)==records(patched[128])
 # Three approved glyph source identities from exact root semantic receipt.
 glyph_root=w/'hk_root_20261224/font-glyph-values-stage'
 gh=(glyph_root/'validation/native-linux-font-glyph-rotate-optimized-cost-v1-20261225/cost_a.json').read_bytes()
 assert sha(gh)=='5d991f853bd81b8e579b71a13dbd695d0dd93462c065b605761a5635e5c5d9c2' and blob(gh)=='bda192f239f3f92b4be9d1b848a5dc1510062073'
 sem=json.loads(gh);assert sem['status']=='PASS_FULL_LOCAL_ALL_MODE_TYPED_COMPOSITION_STRICT_DISPATCH_HOLD'
 sourcepins={x[0]:x[1:] for x in sem['pins']};glyph=[];glyph_rows=[]
 gr=(base/'glyph-three-metadata-r1/receipt.json').read_bytes();published=(HERE.parent/'native-hia-ordinary-glyph-three-metadata-v1-20261225/receipt.json').read_bytes();assert gr==published;priorglyph=json.loads(gr)
 oldsources={x['source_blob'] for x in old122['objects']+prior['objects']};oldhash={sha(x) for x in original}
 for j,(tag,p) in enumerate(zip(('byte','tile','dispatch'),paths,strict=True)):
  name,sh,ob=sourcepins[tag];source=(glyph_root/'src'/(name+'.hepta')).read_bytes();assert sha(source)==sh and blob(source) not in oldsources
  x=p.read_bytes();assert sha(x)==ob and ob not in oldhash and ident(x)==priorglyph['roster'][j]['object']
  if tag=='dispatch':assert blob(source)=='076f746d8520b6a13e3aa6598a1a892a2cad0a94'
  glyph.append(x);glyph_rows.append({'ordinal':131+j,'kind':tag,'source_blob':blob(source),'source_sha256':sh,'object':ident(x)})
 assert len(set(sha(x) for x in original+glyph))==134 and len(set(x['source_blob'] for x in glyph_rows))==3
 # Exact typed closure, no duplicate exports and no cross-group provider/name
 # overlap. Do not resolve collisions or choose variants: assertion is refusal.
 def graph(rs):
  ex={};im=[];rels=0;total=0
  for j,x in enumerate(rs):
   rr,rl=records(x);rels+=rl;total+=len(rr)
   for k,n,s in rr:
    if k==2:assert n not in ex;ex[n]=(j,s)
    else:assert k==1;im.append((j,n,s))
  for j,n,s in im:assert n in ex and ex[n][1]==s
  return ex,im,rels,total
 ex1,im1,rel1,n1=graph(original);ex2,im2,rel2,n2=graph(glyph)
 assert not set(ex1)&set(ex2) and not set(ex1)&{n for _,n,_ in im2} and not set(ex2)&{n for _,n,_ in im1}
 orig134=original+glyph;ex,im,rel,n=graph(orig134);assert (len(ex),len(im),rel,n)==(301,231,521,532)
 # New E9 substitution is exactly the previously qualified same original 131
 # ordinal, never any new glyph tail object. Run only after E8 union qualifies.
 tail134=patched+glyph;assert sum(x!=y for x,y in zip(orig134,tail134))==1 and graph(tail134)==graph(orig134)
 o.mkdir();l0,f0,g0=gate(q/'old',old.load_lock());la,fa,ga=gate(q/'new-a',new.load_lock());lb,fb,gb=gate(q/'new-b',new.load_lock())
 l64,f64,g64=gate(base/'prelink192-approved-union-r1/old64',small.load_lock())
 assert ga==gb
 refs={x['name']:x for x in prior['observations'] if x['arm']=='index-a'}
 def call(f,data,out=1600,work=131072):
  code,ans,ws,mem=gate_call_guarded(f,data,output_size=out,scratch_size=work);assert all(v['complete_mapping_matches'] for v in mem.values());return code,ans,ws
 def ids(x):return {'actual':x[0],'output':ident(x[1]),'workspace':ident(x[2])}
 def check(name,rs,want,oldref=None):
  data=bundle(rs);a=call(f0,data);b=call(fa,data);c=call(fb,data);assert a==b==c and a[0]==want,(name,a[0],b[0],want)
  if want:assert a[1]==b'\xa5'*1600
  else:oracle(rs,a[1],a[2])
  if oldref:assert ident(data)==oldref['input'] and ident(a[1])==oldref['output'] and ident(a[2])==oldref['workspace']
  return {'name':name,'input':ident(data),**ids(a),'all_three_guards_and_workspace_exact':True},a
 full131=list(range(131));shuf131=full131.copy();random.Random(131192).shuffle(shuf131)
 oldobs=[]
 for tag,seq in [('forward',full131),('reverse',full131[::-1]),('shuffle',shuf131)]:
  x,_=check('prior131-'+tag,[original[i] for i in seq],0,refs['combined-'+tag]);oldobs.append(x)
 full=list(range(134));shuffle=full.copy();random.Random(134192).shuffle(shuffle)
 cases=[('forward',full,0),('reverse',full[::-1],0),('shuffle',shuffle,0),('missing-glyph-180',[i for i in full if i!=131],10),('missing-glyph-tile',[i for i in full if i!=132],10),('duplicate-glyph-180',full+[131],9),('duplicate-glyph-tile',full+[132],9),('missing-old-provider',[i for i in full if i!=126],10),('duplicate-old-provider',full+[126],9)]
 # Earlier multiple-fault precedence controls, preserving actual record order.
 gm=[i for i in full if i not in (131,132,133)]
 cases += [('glyph-missing-before-tile-dup',[133,132,132]+gm,10),('glyph-dup-before-tile-missing',[133,131,131]+gm,9),('tile-dup-before-glyph-missing',[132,132,133]+gm,9),('glyph-bound-first-then-missing',[133,131]+gm,10),('old-missing-before-glyph-dup',[i for i in full if i!=126]+[131],10),('old-dup-before-glyph-missing',[i for i in full if i!=131]+[126],9)]
 def mutate(idx,field):
  b=bytearray(orig134[idx]);at=elf(orig134[idx])['sections']['.hia.abi']['offset']+32+(56 if field=='type' else 32);v=3 if field=='type' else 6
  assert struct.unpack_from('<Q',b,at)[0]==(1 if field=='type' else 14);struct.pack_into('<Q',b,at,v);return bytes(b)
 mixed=[]
 for name,idx,field,seq in [('glyph-type-before-tile-dup',131,'type',[133,131,132,132]+gm),('glyph-first-binds-second-effect',132,'effect',[133,131,132]+gm)]:
  ls=orig134.copy();ls[idx]=mutate(idx,field);mixed.append((name,ls,seq,8))
 obs=[];expected={}
 for name,seq,want in cases:
  row,v=check(name,[orig134[i] for i in seq],want);obs.append(row);expected[name]=v
 for name,ls,seq,want in mixed:
  row,v=check(name,[ls[i] for i in seq],want);obs.append(row);expected[name]=v
 # Original 64 profile hard capacity refuses the same exact 134 positive orders
 # with unchanged output and entire workspace.
 refuse=[]
 for tag,seq in [('forward',full),('reverse',full[::-1]),('shuffle',shuffle)]:
  data=bundle([orig134[i] for i in seq]);a=call(f64,data,576,65536)
  assert a[0]==2 and a[1]==b'\xa5'*576 and a[2]==b'\x5a'*65536
  refuse.append({'name':tag,'input':ident(data),**ids(a),'both_roots_unchanged':True})
 # Now and only now that exact E8 union and precedence all passed, compare
 # replacing only prior reviewed dispatcher at same ordinal128 on same roster.
 tailobs=[]
 for name,seq,want in cases:
  rs=[tail134[i] for i in seq];data=bundle(rs);priorbad=call(f0,data);b=call(fa,data);c=call(fb,data)
  assert priorbad[0]==7 and priorbad[1]==b'\xa5'*1600 and b==c==expected[name]
  if not want:oracle(rs,b[1],b[2])
  tailobs.append({'case':name,'exact_one_dispatcher_replacement_input':ident(data),'old_index_E9_refusal':ids(priorbad),'new_tail_and_old_E8_exact':ids(b),'both_new_cold_exact':True})
 # Keep only glyph object archives: 17KB, all exact source pins independently
 # preserved and all 131 bytes reproducible from already existing archives.
 for row,x in zip(glyph_rows,glyph): (o/(row['kind']+'.o')).write_bytes(x)
 budget(o);receipt={'scope':'Exact already-approved 131 ordinary metadata plus separately approved three glyph values; one optional previously-reviewed dispatcher substitution only after E8 union success. No glyph tail conversion, no other input, no candidate linking/execution or kernel/production.','prior_131_commit':'24a99d82964b1605e67856c10f7875d96a783279','prior_131_receipt':{'sha256':'4b3e0594d5d2891a4b919eb1073ad79daaf45a7cbec18f2d536b383781e3ffcb'},'prior_glyph_metadata_commit':'61896af2a22e6658fb059ce9befaf648d0c936a4','prior_glyph_metadata_receipt':ident(gr),'glyph_semantic_commit':'15cbacc103591f48e37a9dded47c9e57c9905c24','glyph_semantic_receipt':ident(gh),'glyph_semantic_status':sem['status'],'glyph_objects':glyph_rows,'combined_objects':134,'combined_exports':len(ex),'combined_imports':len(im),'combined_records':n,'combined_PLT32':rel,'no_duplicate_sources_objects_or_exports':True,'no_cross_group_imports':True,'gates':{'old_index':g0,'new_exact':ga,'old64':g64},'both_new_cold_gate_bytes_exact':True,'original131':oldobs,'combined134_E8':obs,'old64_above_capacity':refuse,'same134_exact_E9_replacement':tailobs,'candidate_object_compiles':0,'candidate_object_links':0,'candidate_object_executions':0,'gate_compiles':0,'whole_linux_acceptance':'HOLD','giant_touched':False}
 (o/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({'objects':134,'records':n,'exports':len(ex),'imports':len(im),'relocations':rel,'old131':len(oldobs),'combined134_E8':len(obs),'old64_refusal':len(refuse),'same134_exact_E9':len(tailobs)},indent=2))
if __name__=='__main__':main()
