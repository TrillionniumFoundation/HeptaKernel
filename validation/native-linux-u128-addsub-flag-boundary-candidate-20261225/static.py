import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
history=json.loads((P/'original-receipt.json').read_text())
names=['linux_wide_product_scalar_v1.hepta','linux_integer_overflow_scalar_v1.hepta','linux_integer_promotion_scalar_v1.hepta','linux_u128_addsub_scalar_v1.hepta'];srcs=[(P/n).read_bytes() for n in names]
assert all(blob(b)==history['source_blobs'][n] for n,b in zip(names,srcs))
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n.decode() for b in srcs for n in re.search(rb'exports\(([^)]+)\)',b).group(1).split(b',')};assert len(st.NAMES)==21
out=[]
for cold in (1,2):
 d=P/f'cold{cold}';d.mkdir(exist_ok=True)
 objs=[]
 for j,b in enumerate(srcs):
  o=d/f'{j}.o';o.write_bytes(run(cc,input=b,env={'PATH':''}));assert sha(o.read_bytes())==history['objects'][names[j]];objs.append(o)
 lib=P/f'old{cold}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(objs if cold==1 else objs[::-1]),'-o',lib)
 total=sum(len(re.findall(rb'^fn ',s,re.M)) for s in srcs);proof=st.analyze(lib,total)
 out.append({'cold':cold,'arm':'old','elf_sha256':sha(lib.read_bytes()),'objects':[sha(o.read_bytes()) for o in objs],'static':proof})
print(json.dumps({'results':out,'strict_all':all(x['static']['engineering_pass']==21 for x in out)},indent=2))
