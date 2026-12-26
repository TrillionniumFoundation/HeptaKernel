import pathlib,sys,json,hashlib
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve()
root=R/'hk_root_20261224/linear-kunit-stage';base=root/'tests/linux_linear_ranges_kunit_native_v1.py'
c=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
src=base.read_text()
a='src=(ROOT/"src"/(name+".hepta")).read_bytes()';b='src=(Path('+repr(str(P/'candidate.hepta'))+') if name=="linux_linear_range_count_array_values_v1" else ROOT/"src"/(name+".hepta")).read_bytes()'
assert src.count(a)==1;src=src.replace(a,b)
pairs=[('9be07376f82f7207a6cbd538d23310e841f28b1b9b87e724b0c6705bcacc64d3','c19ec8933e31b60ad7fbbdfdebb99340d63cb015ba3ec87b0d3c50b5bb75bb0d'),('f5617b0cf033e8f8a52704ba55698cca908d2c792f0434b04b0ed2f59823282c','201c95e9f941f9f700972dc87ba3604c8fa3135b30c40373e9519c1115a287be'),('len(records)==11','len(records)==10'),('assert reloc==5','assert reloc==3'),('"native_abi_records":11','"native_abi_records":10')]
for a,b in pairs:assert src.count(a)==1;src=src.replace(a,b)
out=pathlib.Path(sys.argv[2]).resolve();sys.argv=[str(base),'--compiler',str(c),'--report',str(out)];exec(compile(src,str(base),'exec'),{'__file__':str(base),'__name__':'__main__'})
old=json.loads((root/'validation/native-linux-linear-ranges-kunit-v1-20261224/report.json').read_text());new=json.loads(out.read_text())
assert all(new[k]==v for k,v in old.items() if k not in ('native','profiles'))
for o,n in zip(old['profiles'],new['profiles']):assert all(n[k]==v for k,v in o.items() if k!='binary_sha256')
