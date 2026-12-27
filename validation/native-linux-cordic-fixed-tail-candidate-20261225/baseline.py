import pathlib,sys,subprocess as S,json,hashlib,random,struct,statistics,tempfile,re,importlib.util
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);H=R/'hk_math_values_20261224';repo=H/'repo'
sys.path.insert(0,str(repo/'tests'));import test_linux_cordic_v1_native as orig
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
table,gen=orig.verify_table();rng=random.Random(0xC0AD1C);vals=list(range(-32768,32768));vals.extend([orig.MIN32,orig.MIN32+1,orig.MAX32-1,orig.MAX32,1<<16,-(1<<16),32587,32588,32767,32768]);vals.extend(rng.randrange(orig.MIN32,orig.MAX32+1) for _ in range(50000))
rows=[(v,orig.model(v,table,gen)) for v in vals];hist=json.loads((repo/'validation/native-linux-cordic-stack-candidate-20261224/compare.json').read_text());assert len(rows)==hist['linux_gcc_wrap_profile_rows'];digest=sha(b''.join(struct.pack('<iii',v,*p) for v,p in rows));assert digest==hist['transcript_sha256']
data=b''.join(struct.pack('<2Q',v&orig.U64,orig.pack(*p)) for v,p in rows)
idx=(2,3);lock=json.loads((repo/'validation/native-linux-ordinary-math-v23-cold-20261224/source-lock.json').read_text());pins=[lock['source_objects'][i] for i in idx];srcs=[(H/'ordinary_math_v23_remote_sources'/p['source']).read_bytes() for p in pins];assert [sha(b) for b in srcs]==[p['source_sha256'] for p in pins]
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
# Existing exact v23 register-only sign-extension admission, not generic MOVSX.
admit=repo/'validation/native-linux-math-stack-alternate-v23cost-20261224/analyze.py'
assert "['48','0f','bf','c0']" in admit.read_text()
s=dec.read_text();anchor="        if m[3]=='cmovne':"
assert s.count(anchor)==1 and s.count("'movslq','movzbl'")==1
s=s.replace(anchor, "        if m[3]=='movswq': assert raw==bytes.fromhex('480fbfc0') and operand=='%ax,%rax'"+chr(10)+anchor).replace("'movslq','movzbl'","'movslq','movswq','movzbl'")
st=importlib.util.module_from_spec(importlib.util.spec_from_file_location('stack',dec));exec(compile(s,str(dec),'exec'),st.__dict__)
st.NAMES={n for p in pins for n in p['exports']};total=sum(len(re.findall(rb'^fn ',b,re.M)) for b in srcs)
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 t=pathlib.Path(t);orig.refs(t);run('gcc','-O2',P/'bench.c','-ldl','-o',t/'bench')
 costs=[];stat=[]
 for i,order in enumerate(('CHHC','HCCH'),1):
  oo=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{k:02d}.o' for k in idx];assert [sha(o.read_bytes()) for o in oo]==[p['object_sha256'] for p in pins];lib=P/f'old{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(oo if i==1 else oo[::-1]),'-o',lib);proof=st.analyze(lib,total);assert proof['engineering_pass']==2;stat.append({'cold':i,'elf_sha256':sha(lib.read_bytes()),'static':proof})
  obs=[]
  for arm in order:
   z=list(map(int,run(t/'bench',t/'kernel_O2.so' if arm=='C' else lib,'rec' if arm=='C' else orig.P,input=data).split()));assert z[0]==8*sum(orig.pack(*p) for _,p in rows)%2**64;obs.append([arm,*z])
  costs.append({'order':order,'observations':obs,'old_over_C':statistics.mean(z[2] for z in obs if z[0]=='H')/statistics.mean(z[2] for z in obs if z[0]=='C')})
 print(json.dumps({'pins':pins,'original_rows':len(rows),'digest':digest,'static':stat,'costs':costs,'timed_calls':len(rows)*8*8},indent=2))
