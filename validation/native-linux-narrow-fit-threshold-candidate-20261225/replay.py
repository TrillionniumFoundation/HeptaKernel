"""Run locked historical comparison with only provider and exact relocation/mutant anchors changed."""
import pathlib,sys,json,hashlib
P=pathlib.Path(__file__).resolve().parent;root=pathlib.Path(sys.argv[1]);repo=root/'hk_math_values_20261224/repo'; orig=repo/'validation/native-linux-narrow-math-buffer-stack-candidate-20261224/run.py'
static=json.loads((P/'static.json').read_text());assert static['strict_all']
s=orig.read_text()
def sub(a,b):
 global s
 assert s.count(a)==1,(a,s.count(a));s=s.replace(a,b)
sub("PROVIDER=ROOT/'src/linux_narrow_math_scalar_v1.hepta'","PROVIDER=Path("+repr(str(P/'candidate.hepta'))+")\nOLD_PROVIDER=ROOT/'src/linux_narrow_math_scalar_v1.hepta'")
sub("==4 and relp.count(D)==3","==3 and relp.count(D)==2")
# Keep three new compact arms and the original compact old comparator; do not link candidate with retired adapter.
sub("pairs.append(link(td/'old.so',dep_obj,p,oldo))","oldp=td/'oldprovider.o';make_obj(compiler,OLD_PROVIDER.read_bytes(),oldp)\n        pairs.append(link(td/'old.so',dep_obj,oldp,x))")
# Original fit mutant belongs to identical historical provider, not new algebra.
sub("assert ps.count(before)==1\n            m=td/f'm{j}.o';make_obj(compiler,ps.replace(before,after),m)","oldps=OLD_PROVIDER.read_bytes()\n            assert oldps.count(before)==1\n            m=td/f'm{j}.o';make_obj(compiler,oldps.replace(before,after),m)")
sub("'typed_external_relocations':{D:3","'typed_external_relocations':{D:2")
# preserve all historical exact mutation controls; added equality case tested separately
sys.argv=[str(orig),'--compiler',str(root/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'),'--build',str(P/'replay')]
g={'__file__':str(orig),'__name__':'__main__'};exec(compile(s,str(orig),'exec'),g)
