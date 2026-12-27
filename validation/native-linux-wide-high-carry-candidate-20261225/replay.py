import pathlib,sys,json
P=pathlib.Path(__file__).resolve().parent
g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
repo,cc=[g[n] for n in ('repo','cc')]
assert json.loads((P/'static.json').read_text())['strict_all']
original=repo/'validation/native-linux-wide-mul-shift-buffer-stack-candidate-20261224/run.py';s=original.read_text()
def sub(a,b):
 global s
 assert s.count(a)==1,a;s=s.replace(a,b)
sub("PRODUCT=ROOT/'src/linux_wide_product_scalar_v1.hepta'","OLD_PRODUCT=ROOT/'src/linux_wide_product_scalar_v1.hepta'\nPRODUCT=Path("+repr(str(P/'candidate.hepta'))+")")
sub("new=PRODUCT.read_text().split","new=OLD_PRODUCT.read_text().split")
# Build legacy originals for recorded identity, but execute exact original strict compact objects with old provider rather than the retired legacy graph.
sub("pairs.append(link(td/'old.so',p,oldp,olda))","oldprod=td/'oldprod.o';make_obj(compiler,OLD_PRODUCT.read_bytes(),oldprod);pairs.append(link(td/'old.so',oldprod,s,x))")
build=P/('replay'+sys.argv[2]);sys.argv=[str(original),'--compiler',str(cc),'--build',str(build)];exec(compile(s,str(original),'exec'),{'__file__':str(original),'__name__':'__main__'})
