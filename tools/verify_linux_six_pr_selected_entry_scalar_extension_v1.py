#!/usr/bin/env python3
"""Direct ordinary scalar entry smoke on the two already verified exact 180-object ELF images."""
import argparse,ctypes as C,hashlib,json,os,pathlib as P,re,struct,sys,importlib,itertools
p=argparse.ArgumentParser()
for k in ('plan-receipt','actual-receipt','source-stage','model-stage','forward','reverse'):p.add_argument('--'+k,required=True,type=P.Path)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-six-pr-selected-entry-scalar-extension-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,e):assert all(e[k]==v for k,v in ident(b).items());return b
def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
 return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
plan=json.loads(check(a.plan_receipt.read_bytes(),lock['selected_plan_receipt']));parts={}
for n,x in plan['shards'].items():
 if n.startswith('selected_rows-') or n.startswith('held_rows-'):parts[n]=json.loads(check((a.plan_receipt.parent/n).read_bytes(),x))
selected=sum([v for n,v in sorted(parts.items()) if n.startswith('selected_rows-')],[])
held=sum([v for n,v in sorted(parts.items()) if n.startswith('held_rows-')],[])
assert len(selected)==180 and len(held)==103 and not {r['object_sha256'] for r in selected}&{r['object_sha256'] for r in held}
actual=json.loads(check(a.actual_receipt.read_bytes(),lock['actual_link_receipt']))['terminal_summary']
assert actual['selected_exports']==477 and actual['status']=='PASS_ORDINARY_SELECTED_LINK_ONLY'
for i,f in enumerate((a.forward,a.reverse)):assert hashlib.sha256(f.read_bytes()).hexdigest()==actual['ordered_link_images'][i]['sha256']
libs=[C.CDLL(str(f.resolve())) for f in (a.forward,a.reverse)]
for f in lock['prior_model_fixtures']:check((a.model_stage/str(f['pr'])/f['path']).read_bytes(),f)
sys.dont_write_bytecode=True;sys.path.insert(0,str(a.model_stage/'434/tests'))
v1=importlib.import_module('linux_ordinary_scalar_pack_v1_compare');v2=importlib.import_module('linux_ordinary_scalar_pack_v2_compare')
temp=importlib.import_module('linux_temperature_units_values_v1_compare');mem=importlib.import_module('linux_meminfo_display_values_v1_compare')
# Bind from the exact previously selected source ABI, not a common guessed ABI.
sig={};lanes={};obj={}
for r in selected:
 h=r['object_sha256'];v=r['source'];b=check((a.source_stage/str(v['pr'])/v['path']).read_bytes(),v['source_identity']);t=b.decode()
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',t,re.M)}
 for n in r['exports']:
  assert n not in sig and n in fs;sig[n]=fs[n];lanes[n]=r['approved_lane_occurrences'];obj[n]=h
assert len(sig)==477
T={'u64':C.c_uint64,'i64':C.c_int64,'u32':C.c_uint32,'i32':C.c_int32,'u8':C.c_uint8,'bool':C.c_bool};M=(1<<64)-1
baseline=set(lock['baseline_direct_exports']);assert baseline<=set(sig)
evidence={};positive=0;refusal=0;h=hashlib.sha256()
def call(n,row,want,kind):
 global positive
 ps,ret=sig[n];assert all(x in T for x in ps) and ret in T and len(ps)==len(row)
 for l in libs:
  f=getattr(l,n);f.argtypes=[T[x] for x in ps];f.restype=T[ret]
  got=f(*row);assert int(got)&M==int(want)&M,(n,row,got,want)
  positive+=1
 record={'args':list(row),'expected_raw_u64':int(want)&M,'fixture':kind}
 evidence.setdefault(n,dict(object_sha256=obj[n],parameters=ps,result=ret,rows=[],actual_positive_calls=0,actual_no_write_or_output_refusals=0))
 evidence[n]['rows'].append(record);evidence[n]['actual_positive_calls']+=2
 h.update((json.dumps([n,record],sort_keys=True,separators=(',',':'))+'\n').encode())
def sample(seq,limit=8):
 v=list(seq)
 if len(v)<=limit:return v
 return [v[i] for i in sorted({j*(len(v)-1)//(limit-1) for j in range(limit)})]
# Existing #434 ordinary model functions; choose a bounded deterministic subset
# of earlier corpus recipes and never call any name outside selected roster.
p1_names=sorted(n for n,ps in sig.items() if 434 in lanes[n])
for name in p1_names:
 ps,ret=sig[name]
 if name in (temp.VALID,temp.VALUE):
  rr=[(op,t&M,0) for op in range(13) for t in (0,-273150,(1<<63)-1)]
  for row in rr:
   valid,want=temp.model(row);call(name,row,int(valid) if name==temp.VALID else want,'fixed prior copied temperature model')
 elif name==mem.CACHE:
  for row in [(0,0,0),(7,1,2),(0,1,0),(M,1,0),(1<<63,0,0),(M,M,M),(0,M,1),(M,1<<63,0)]:
   call(name,row,mem.model(0,row)[1],'fixed prior copied display model')
 elif name==mem.KIB:
  for row in [(0,0),(1,12),(1,14),(M,16),(M,63),(1<<63,12),(7,13),(7,16)]:
   call(name,row,mem.model(1,row)[1],'fixed prior copied display model')
 elif name.startswith(('native_linux_mask_','native_linux_field_shape_','native_linux_ewma_','native_linux_temp_','native_linux_div')):
  cases=v2.rows([(name,{'params':ps,'result':ret})],[])
  for _,n,row,want in sample(cases):call(n,row,want,'fixed ordinary scalar pack v2 model')
 else:
  for _,n,row,want in sample(v1.cases([(name,len(ps))])):call(n,row,want,'fixed ordinary scalar pack v1 model')
# #442 original actual closure v11 scalar smoke receipt. No original corpus
# regeneration, no changes to fixtures, and no unselected symbols called.
mp=a.model_stage/'442/validation/native-linux-math-closure-v11-20261224';m=json.loads((mp/'receipt.json').read_text())
for row in m['smoke']:
 n=row['symbol'];assert n in sig
 if 'args' in row:assert row['actual']==row['expected'];call(n,row['args'],row['expected'],'fixed #442 actual closure v11 smoke row')
# The historical exact polynomial descriptor is synthetic supplied arithmetic.
# Reuse the documented shape and refusal, not a general buffer replay.
n='native_linux_polynomial_calc32_linked_v1';assert sig[n]==(['readbuf','mutbuf'],'u64')
text=(mp/'run.py').read_text();assert 'p=struct.pack("<2iI3iI3i",3,1,2,1,2,1,0,0,0,1)' in text
assert any(z['symbol']==n and z.get('case')=='output shape refusal' and z['no_write'] for z in m['smoke'])
packed=struct.pack('<2iI3iI3i',3,1,2,1,2,1,0,0,0,1)
for l in libs:
 f=getattr(l,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
 ib=C.create_string_buffer(packed);ob=C.create_string_buffer(b'x'*12)
 assert f(ib,len(packed),C.addressof(ob)+4,4)==0 and ob.raw==b'xxxx'+struct.pack('<i',1)+b'xxxx\0' and ib.raw==packed+b'\0'
 before=ob.raw;assert f(ib,len(packed),C.addressof(ob)+4,3)==M-21 and ob.raw==before;positive+=1;refusal+=1
evidence[n]=dict(object_sha256=obj[n],parameters=sig[n][0],result=sig[n][1],rows=[dict(synthetic_descriptor_hex=packed.hex(),output_value=1,fixture='fixed #442 exact ordinary polynomial descriptor'),dict(output_capacity=3,status=M-21,no_write=True)],actual_positive_calls=2,actual_no_write_or_output_refusals=2)
h.update(packed)
end=resource();tested=set(evidence);assert set(p1_names)<=tested and tested<=set(sig)
print(json.dumps(dict(scope=lock['scope'],actual_link_head=lock['actual_link_head'],same_exact_linked_images=[x['sha256'] for x in actual['ordered_link_images']],baseline_direct_exports=sorted(baseline),direct_unique_this_extension=len(tested),new_direct_unique=len(tested-baseline),cumulative_direct_unique=len(tested|baseline),selected_exports=477,remaining_not_directly_sampled=477-len(tested|baseline),held_objects=103,actual_positive_calls=positive,actual_no_write_refusal_calls=refusal,original_C_new_calls=0,prior_fixture_symbol_count={'434':len(p1_names),'442_scalar':len({x['symbol'] for x in m['smoke'] if 'args' in x}),'442_buffer':1},entries=evidence,transcript_sha256=h.hexdigest(),resource_before=start,resource_after=end,actual_rebuilds=0,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
