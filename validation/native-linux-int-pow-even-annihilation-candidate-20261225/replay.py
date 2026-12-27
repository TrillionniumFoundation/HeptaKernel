import pathlib,sys,hashlib,json,tempfile
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve()
repo=R/'hk_math_values_20261224/repo'
old=repo/'tests/test_linux_int_pow_v1_native.py';compiler=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
hist=json.loads((repo/'validation/native-linux-int-pow-v1-20261224/receipt.json').read_text())
out=pathlib.Path(sys.argv[2]).resolve()
src=old.read_text();a='SRC = ROOT / "src/linux_int_pow_v1.hepta"';assert src.count(a)==1;src=src.replace(a,'SRC = Path('+repr(str(P/'candidate.hepta'))+')')
# Preserve every original test including all three original mutants.
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 sys.argv=[str(old),'--compiler',str(compiler),'--build',tmp]
 exec(compile(src,str(old),'exec'),{'__file__':str(old),'__name__':'__main__'})
 receipt=json.loads((pathlib.Path(tmp)/'receipt.json').read_text());assert all(receipt[k]==v for k,v in hist.items() if k not in ('source_sha256','object_sha256','shared_object_sha256'))
 assert receipt['object_sha256']=='454e7d786da8a9998323afd7dc36b4488c7bdd1825de60b7ee76624d492db063'
 out.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
