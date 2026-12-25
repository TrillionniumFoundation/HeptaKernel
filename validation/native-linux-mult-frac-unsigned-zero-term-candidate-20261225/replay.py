import pathlib,sys,hashlib,json
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();repo=R/'hk_math_values_20261224/repo'
orig=repo/'validation/native-linux-math-abs-frac-buffer-stack-candidate-20261224';base=orig/'run.py'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
src=base.read_text();a="PROVIDER=HERE/'scalar.hepta'";assert src.count(a)==1;src=src.replace(a,'PROVIDER=Path('+repr(str(P/'candidate.hepta'))+')')
for old,new in [('qprod:u64 = int.mul.wrap(q,n)','qprod:u64 = int.mul.wrap(q,dn)'),('qprod:u64 = int.add.wrap(q,n)','qprod:u64 = int.add.wrap(q,dn)')]:
 assert src.count(old)==1;src=src.replace(old,new)
out=pathlib.Path(sys.argv[2]);out.mkdir(exist_ok=True)
sys.argv=[str(base),'--compiler',str(C),'--build',str(out)]
exec(compile(src,str(base),'exec'),{'__file__':str(base),'__name__':'__main__'})
r=json.loads((out/'receipt.json').read_text());p=json.loads((orig/'receipt.json').read_text())
assert {k:v for k,v in r.items() if k not in ('provider_source_sha256','provider_object_sha256','linked_sha256','reverse_link_sha256')}=={k:v for k,v in p.items() if k not in ('provider_source_sha256','provider_object_sha256','linked_sha256','reverse_link_sha256')}
assert r['provider_object_sha256']=='a3fa1a551992a2f1b5c5ad8a9b48c53cb3dbbcdb0aa8abbb2cd07401c244d126'
