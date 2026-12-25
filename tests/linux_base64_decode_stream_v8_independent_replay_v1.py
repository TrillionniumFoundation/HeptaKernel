"""Independently execute unchanged original anonymous copied-byte corpus."""
import argparse,sys,pathlib,hashlib,json
p=argparse.ArgumentParser();p.add_argument('--reference-root',required=True,type=pathlib.Path);p.add_argument('--source',required=True,type=pathlib.Path);p.add_argument('--compiler',required=True,type=pathlib.Path);p.add_argument('--report',required=True,type=pathlib.Path);a=p.parse_args()
root=a.reference_root.resolve();old=root/'tests/linux_base64_native_v1.py';src=a.source.resolve();compiler=a.compiler.resolve();hist=root/'validation/native-linux-base64-v1-20261224/report.json';out=a.report.resolve()
h=lambda b:hashlib.sha256(b).hexdigest()
assert h(compiler.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
assert h(hist.read_bytes())=='cad12beda89aba22eb4c0ae3fe99e5bbb8c12a5c3f02449d04ff4250c4f35204'
assert h(old.read_bytes())=='849f6d68f99c3c3b78e497e3e39f04be312a79c44317915ac4f70f56179cd592'
assert h(src.read_bytes())=='3f97d66689186b25ec2d6940ac1dd2c21c4383650bd2b2e1dbc0f919eeb012e4'
s=old.read_text()
a='SOURCE=ROOT/"src/linux_base64_v1.hepta"';b='SOURCE=Path('+repr(str(src))+')'
assert s.count(a)==1;s=s.replace(a,b)
a='tt_mask:u64 = const()';b='c_15:u64 = const()'
assert s.count(a)==2;s=s.replace(a,b)
# Use exact local helper modules without changing any original files.
sys.path.insert(0,str(old.parent))
sys.argv=[str(old),'--compiler',str(compiler),'--report',str(out)]
exec(compile(s,str(old),'exec'),{'__file__':str(old),'__name__':'__main__'})
r=json.loads(out.read_text());prev=json.loads(hist.read_text())
assert r['build']['object_sha256']=='74496a0f20a571b2620fb7a5e3b9a954d1330c79f88b62ade1172d0a7d9cb39d'
assert r['build']['abi']==prev['build']['abi'] and r['build']['linked_relocations']==prev['build']['linked_relocations']
different={'source_sha256','build','wrong_tail_object_sha256'}
assert {k:v for k,v in r.items() if k not in different}=={k:v for k,v in prev.items() if k not in different}
print(json.dumps({'historical_sha256':h(hist.read_bytes()),'modified_runner_sha256':h(s.encode()),'exact_old_values_match':sorted(set(prev)-different),'candidate_report_sha256':h(out.read_bytes()),'candidate_wrong_tail_object':r['wrong_tail_object_sha256'],'object':r['build']['object_sha256'],'elf':r['build']['linked_sha256']}))
