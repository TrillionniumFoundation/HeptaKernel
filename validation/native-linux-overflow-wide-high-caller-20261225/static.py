import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
old,caller,adapter,new=[(P/p).read_bytes() for p in ('old0.hepta','caller.hepta','adapter.hepta','candidate.hepta')]
assert blob(old)=='ec2df22c80463928c674c00d177f62f324efaee5'
assert sha(caller)=='769508c20a9a0314b5fb17cf74d0451215a29a6923767d2c3118f994c2a9b0b3'
assert sha(adapter)=='d44055bb8875a7e84581706d94b9cd11e613054728590374cbb4769ff65d7a90'
assert blob(new)=='d00af6ce9e3ac858cdf5c6a5a3cf217e625436cf'
expected=['ad4cf63b8d9a345449651b9f1c1d15796bd653480d2cf8c9bd27d23105c30f33','62eac867a34d259ab327aa68ca88ff11fe9d3230a5dcfd396af7c6e6c28b42b2','403f469e6a8af03be31fb54da5c03951ee99f61b54fa0d40ec8507cb8615a004','a2842af49f0444e3839da3ebcc5e8ce0e0bcbf4d68fd14f2154041871b0acdb4']
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('stack',dec);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={n.decode() for b in (old,caller,adapter) for n in re.search(rb'exports\(([^)]+)\)',b).group(1).split(b',')};assert len(st.NAMES)==12
out=[]
for cold in (1,2):
 d=P/f'cold{cold}';d.mkdir(exist_ok=True)
 objs=[]
 for j,b in enumerate((old,caller,adapter,new)):
  o=d/f'{j}.o';o.write_bytes(run(cc,input=b,env={'PATH':''}));assert sha(o.read_bytes())==expected[j];objs.append(o)
 def abi(o):
  p=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(p),o,d/'copy.o');return p.read_bytes()
 assert abi(objs[0])==abi(objs[3])
 for arm,b,oo in [('old',old,objs[:3]),('new',new,[objs[3],objs[1],objs[2]])]:
  rel=[len(re.findall(rb'R_X86_64_PLT32',run('readelf','-Wr',x))) for x in oo];assert rel==[0,3,5]
  lib=P/f'{arm}{cold}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if cold==1 else oo[::-1]),'-o',lib)
  total=sum(len(re.findall(rb'^fn ',s,re.M)) for s in (b,caller,adapter)); proof=st.analyze(lib,total)
  out.append({'cold':cold,'arm':arm,'elf_sha256':sha(lib.read_bytes()),'objects':[sha(o.read_bytes()) for o in oo],'relocations':rel,'abi_sha256':[sha(abi(o)) for o in oo],'static':proof})
print(json.dumps({'results':out,'strict_all':all(x['static']['engineering_pass']==12 for x in out)},indent=2))
