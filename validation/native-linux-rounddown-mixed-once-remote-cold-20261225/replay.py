"""Run only remote-pinned ordinary graph semantic and guard replay. No benchmark."""
import pathlib,sys,subprocess as S,hashlib,json
P=pathlib.Path(__file__).resolve().parent;root=pathlib.Path(sys.argv[1]);historical=pathlib.Path(sys.argv[2])
sha=lambda b:hashlib.sha256(b).hexdigest();blob=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
pins=json.loads((P/'remote-pins.json').read_text())
for p in pins:
 raw=(P/p['download']).read_bytes();assert sha(raw)==p['sha256'] and blob(raw)==p['blob']
repo=root/'hk_math_values_20261224/repo'
assert (P/'historical-catalog.json').read_bytes()==(repo/'validation/native-linux-math-pack-v15-20261224/catalog.json').read_bytes()
assert (P/'historical-static.json').read_bytes()==(repo/'validation/native-linux-math-pack-stack-v15-20261224/static.json').read_bytes()
for script,out in [('static.py','old-static.json'),('new-static.py','new-static.json'),('verify.py','verify.json')]:
 b=S.check_output([sys.executable,str(P/script),str(root)]);(P/out).write_bytes(b);assert b==(P/('prior-'+out)).read_bytes()
cc=root/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
raw=(P/'candidate.hepta').read_bytes().replace(b'branch badmin refuse() compute(mk,mx,my)',b'branch badmin refuse() refuse()',1)
r=S.run([str(cc)],input=raw,env={'PATH':''},capture_output=True)
h=json.loads((P/'rejected-control.json').read_text());assert h['source_sha256']==sha(raw) and h['compiler_exit']==r.returncode==2 and h['output_bytes']==len(r.stdout) and h['stderr_sha256']==sha(r.stderr)
s=(P/'guard-cost.py').read_text();prefix=s.split("# Matched direct C four-argument wrapper")[0];assert len(prefix)<len(s)
(P/'guard-only.py').write_text(prefix+"print(json.dumps(results,indent=2))\n")
b=S.check_output([sys.executable,str(P/'guard-only.py')]);(P/'guard.json').write_bytes(b)
a=json.loads((P/'prior-guard-cost.json').read_text())['guard'];c=json.loads(b);assert len(a)==len(c)
for old,new in zip(a,c):assert {k:v for k,v in old.items() if k!='exe_sha256'}=={k:v for k,v in new.items() if k!='exe_sha256'}
w=P/'guard-old1';exe=w/'guard-mapped'
S.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-fno-omit-frame-pointer','-fstack-usage','-pthread',f'-ffile-prefix-map={P}={historical}',str(P/'guard.c'),'-L'+str(w),'-l:libnumbers.so','-Wl,-rpath,$ORIGIN','-o',str(exe)])
assert sha(exe.read_bytes())==a[0]['exe_sha256']
print(json.dumps({'static_and_semantic_byte_equal':True,'guard_observations_equal_except_exe_identity':True,'mapped_guard_exe_sha256':sha(exe.read_bytes()),'fresh_guard_exe_sha256':c[0]['exe_sha256'],'positive_scalar_invocations':sum(x['scalar_invocations'] for x in c if x['case']=='positive')},indent=2))
