import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
history=json.loads((P/'original-receipt.json').read_text());caller,old,new=[(P/n).read_bytes() for n in ('caller.hepta','old.hepta','candidate.hepta')]
assert blob(caller)==history['source_blob']['caller'] and blob(old)==history['source_blob']['provider'] and blob(new)=='567c23f6232c62d83054fd104a74455097f2ec11' and sha(new)=='1db34b8a7b41a51d974cc774f8493cb0859d4afa048b5a048d289601fada8a26'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n.decode() for b in (caller,old) for n in re.search(rb'exports\(([^)]+)\)',b).group(1).split(b',')};assert len(st.NAMES)==5
lockp=repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json';stp=repo/'validation/native-linux-ordinary-math-v23-cold-20261224/static-forward.json';revp=repo/'validation/native-linux-ordinary-math-v23-cold-20261224/static-reverse.json'
lock=json.loads(lockp.read_text());prior=json.loads(stp.read_text());rev=json.loads(revp.read_text());oldproof={}
for n,b in [('caller',caller),('provider',old)]:
 x=next(x for x in lock['source_objects'] if x['object_sha256']==history['object_sha256'][n])
 assert x['source_blob']==blob(b)
 for f in x['exports']:
  a=3*(prior['actual_exports'][f]['conservative_call_stack_bytes']+8)+4096;z=3*(rev['actual_exports'][f]['conservative_call_stack_bytes']+8)+4096;assert a<=16384 and z<=16384;oldproof[f]=[a,z]
assert len(oldproof)==5
out=[]
# Only original graph first.
for cold in (1,2):
 d=P/f'cold{cold}';d.mkdir(exist_ok=True);co=d/'caller.o';po=d/'old.o'
 for o,b,n in ((co,caller,'caller'),(po,old,'provider')):
  o.write_bytes(run(cc,input=b,env={'PATH':''}));assert sha(o.read_bytes())==history['object_sha256'][n]
 lib=P/f'old{cold}.so';objs=[co,po];run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
 proof=st.analyze(lib,sum(len(re.findall(rb'^fn ',x,re.M)) for x in (caller,old)));out.append({'cold':cold,'arm':'old','elf_sha256':sha(lib.read_bytes()),'objects':[sha(o.read_bytes()) for o in objs],'static':proof})
print(json.dumps({'results':out,'strict_all':all(x['static']['engineering_pass']==5 for x in out),'prior_v23_selected_bounds':oldproof,'prior_v23_lock_blob':blob(lockp.read_bytes()),'prior_v23_static_forward_blob':blob(stp.read_bytes()),'prior_v23_static_reverse_blob':blob(revp.read_bytes())},indent=2))
