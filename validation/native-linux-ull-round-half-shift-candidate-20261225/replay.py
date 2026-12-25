import pathlib,sys,json,hashlib
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
repo,header,generic,x86,cc,qemu,lg=[g[n] for n in ('repo','header','generic','x86','cc','qemu','lg')]
assert json.loads((P/'static.json').read_text())['strict_all']
orig=repo/'validation/native-linux-ull-round-mixed-stack-candidate-20261224/run.py';s=orig.read_text()
def sub(a,b):
 global s
 assert s.count(a)==1,a;s=s.replace(a,b)
# Keep exact old v23 closure as old comparison and original missing-provider controls.
sub("oldpaths=paths[:];paths[-1]=root/'validation/native-linux-ull-round-mixed-stack-candidate-20261224/candidate.hepta';paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta'","paths[-1]=root/'validation/native-linux-ull-round-mixed-stack-candidate-20261224/candidate.hepta';paths[2]=root/'validation/native-linux-integer-normalize-stack-candidate-20261224/candidate.hepta';oldpaths=paths[:];paths[-1]=P("+repr(str(P/'candidate.hepta'))+")")
sub("for i in range(5):link(f'missing{i}',obs[:i]+obs[i+1:],False)", """for i in range(5):link(f'oldmissing{i}',oldobs[:i]+oldobs[i+1:],False)
 for i in range(5):
  if i!=3:link(f'newmissing{i}',obs[:i]+obs[i+1:],False)
  else:subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/'newmissing-unused.so'),*map(str,obs[:i]+obs[i+1:])])""")
sub("assert len(plt)==6 and all(plt.values())","assert len(plt)==5 and all(plt.values())")
# Original C/test bodies and controls unchanged; exact original i386 and strict UBSan retained.
sys.argv=[str(orig),str(header),str(generic),str(x86),str(repo),str(cc),str(qemu),str(lg)];exec(compile(s,str(orig),'exec'),{'__file__':str(orig),'__name__':'__main__'})
