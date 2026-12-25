import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
history=json.loads((P/'original-receipt.json').read_text());old=(P/'old.hepta').read_bytes();assert blob(old)==history['source_blob'] and sha(old)==history['source_sha256']
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n.decode() for n in re.search(rb'exports\(([^)]+)\)',old).group(1).split(b',')};assert len(st.NAMES)==3
lockp=repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json';stp=repo/'validation/native-linux-ordinary-math-v23-cold-20261224/static-forward.json';revp=repo/'validation/native-linux-ordinary-math-v23-cold-20261224/static-reverse.json'
lock=json.loads(lockp.read_text());prior=json.loads(stp.read_text());rev=json.loads(revp.read_text());x=next(x for x in lock['source_objects'] if x['source']=='validation/native-linux-type-fit-stack-candidate-20261224/candidate.hepta');assert x['source_blob']==blob(old) and x['object_sha256']==history['object_sha256']
oldproof={}
for n in x['exports']:
 f=3*(prior['actual_exports'][n]['conservative_call_stack_bytes']+8)+4096;r=3*(rev['actual_exports'][n]['conservative_call_stack_bytes']+8)+4096;assert f<=16384 and r<=16384;oldproof[n]=[f,r]
assert len(oldproof)==3
out=[]
for cold in (1,2):
 d=P/f'cold{cold}';d.mkdir(exist_ok=True);o=d/'old.o';o.write_bytes(run(cc,input=old,env={'PATH':''}));assert sha(o.read_bytes())==history['object_sha256']
 lib=P/f'old{cold}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib);proof=st.analyze(lib,len(re.findall(rb'^fn ',old,re.M)))
 out.append({'cold':cold,'arm':'old','elf_sha256':sha(lib.read_bytes()),'object_sha256':sha(o.read_bytes()),'static':proof})
print(json.dumps({'results':out,'strict_all':all(x['static']['engineering_pass']==3 for x in out),'prior_v23_selected_bounds':oldproof,'prior_v23_lock_blob':blob(lockp.read_bytes()),'prior_v23_static_forward_blob':blob(stp.read_bytes()),'prior_v23_static_reverse_blob':blob(revp.read_bytes())},indent=2))
