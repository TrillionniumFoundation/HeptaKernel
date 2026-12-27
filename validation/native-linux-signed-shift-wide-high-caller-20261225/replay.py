import pathlib,sys,json
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);remote=pathlib.Path(sys.argv[2]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
assert json.loads((P/'static.json').read_text())['strict_all']
# Safe fixed C headers only; original wide division lineage source is never opened.
sys.path.insert(0,str(P));import helper
orig=repo/'validation/native-linux-signed-mul-shift-buffer-stack-candidate-20261224/run.py';s=orig.read_text()
def sub(a,b):
 global s
 assert s.count(a)==1,a;s=s.replace(a,b)
sub('from test_linux_wide_mul_shift_v1_native import source_c','from helper import source_c')
sub("deps=[(ROOT/i['path']).read_bytes() for i in lock['hia_dependencies']]","deps=[(ROOT/i['path']).read_bytes() for i in lock['hia_dependencies']]\n        old_product=deps[0];deps[0]=Path("+repr(str(remote/'candidate.hepta'))+").read_bytes()")
sub("for obj,dep in zip([d0,d1],lock['hia_dependencies']):assert sha(obj.read_bytes())==dep['object_sha256']","assert sha(d0.read_bytes())=='a2842af49f0444e3839da3ebcc5e8ce0e0bcbf4d68fd14f2154041871b0acdb4'\n        assert sha(d1.read_bytes())==lock['hia_dependencies'][1]['object_sha256']")
sub("pairs.append(link(td/'old.so',d0,d1,oldp,olda))","oldprod=td/'oldprod.o';make_obj(compiler,old_product,oldprod);pairs.append(link(td/'old.so',oldprod,d1,p,x))")
build=P/('replay'+sys.argv[3]);sys.argv=[str(orig),'--compiler',str(cc),'--build',str(build)];exec(compile(s,str(orig),'exec'),{'__file__':str(orig),'__name__':'__main__'})
