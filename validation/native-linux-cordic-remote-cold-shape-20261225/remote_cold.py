"""Exact remote fetched source replay and ordinary local instruction structure; not a kernel benchmark."""
import pathlib,sys,json,hashlib,subprocess as S,re,importlib.util,tempfile,random,struct,ctypes as C,collections,statistics,resource,shutil
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);H=R/'hk_math_values_20261224';repo=H/'repo'
sha=lambda b:hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**k):return S.check_output([str(x) for x in a],**k)
pins=json.loads((P/'remote-pins.json').read_text())
for q in pins:
 b=(P/q['name']).read_bytes();assert sha(b)==q['sha256'] and blob(b)==q['blob']
prev=json.loads((P/'prior-static.json').read_text());base=json.loads((P/'prior-baseline.json').read_text());oldreceipt=json.loads((P/'prior-receipt.json').read_text())
compiler=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';assert sha(compiler.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
dec=R/'hk_root_20261224/crc-t10-values-stage/tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
admit=repo/'validation/native-linux-math-stack-alternate-v23cost-20261224/analyze.py';assert "['48','0f','bf','c0']" in admit.read_text()
text=dec.read_text();anchor="        if m[3]=='cmovne':";assert text.count(anchor)==1 and text.count("'movslq','movzbl'")==1
text=text.replace(anchor,"        if m[3]=='movswq': assert raw==bytes.fromhex('480fbfc0') and operand=='%ax,%rax'"+chr(10)+anchor).replace("'movslq','movzbl'","'movslq','movswq','movzbl'")
st=importlib.util.module_from_spec(importlib.util.spec_from_file_location('stack',dec));exec(compile(text,str(dec),'exec'),st.__dict__)
st.NAMES={'native_linux_cordic_iq_packed_v1','native_linux_cordic_values_v1'}
srcs={n:(P/(n+'.hepta')).read_bytes() for n in ('old','candidate','buffer')}
expected={'old':base['pins'][0]['object_sha256'],'buffer':base['pins'][1]['object_sha256'],'candidate':prev['object_sha256']}
assert srcs['old'].split(b'fn cordic_atan(')[0]==srcs['candidate'].split(b'fn cordic_atan(')[0]
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def decode(b):
 out=[]
 for line in b.decode().splitlines():
  m=re.match(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} +)+)\s*\t(\S+)(?:\s+(.*))?$',line)
  if m:out.append((int(m[1],16),m[3],(m[4] or '').strip(),bytes.fromhex(m[2])))
  else:assert not re.match(r'^\s*[0-9a-f]+:',line),line
 return out
def metrics(ins):
 ops=collections.Counter(a[1] for a in ins)
 return {'static_instructions':len(ins),'static_bytes':sum(len(a[3]) for a in ins),'stack_operand_instructions':sum('%rbp' in a[2] or '%rsp' in a[2] for a in ins),'frame_memory_operand_instructions':sum('(%rbp)' in a[2] or '(%rsp)' in a[2] for a in ins),'mov_instructions':sum(v for k,v in ops.items() if k.startswith('mov')),'static_conditional_branches':sum(v for k,v in ops.items() if k.startswith('j') and k!='jmp'),'static_call_instructions':ops['call'],'ud2_trap_sites':ops['ud2'],'operations':dict(sorted(ops.items()))}
def hia_metrics(lib,proof):
 ins=decode(run('objdump','-d','-w','-z',lib));starts=[i for i,x in enumerate(ins) if x[1:3]==('push','%rbp')]
 frames=[ins[i:starts[k+1] if k+1<len(starts) else len(ins)] for k,i in enumerate(starts)];assert len(frames)==proof['frames']
 path=proof['entries']['native_linux_cordic_iq_packed_v1']['max_byte_path_frames'];assert len(path)==3
 wrap,body,helper=path
 b=frames[body];targets=[int(x[2].split()[0],16) for x in b if x[1]=='call'];assert frames[helper][0][0] in targets
 target_address=frames[helper][0][0];assert targets.count(target_address)==1
 return {'export_wrapper':metrics(frames[wrap]),'scalar_body':metrics(b),'private_atan_helper':metrics(frames[helper]),'original_source_loop_helper_call_sites':targets.count(target_address),'original_source_loop_iterations':18}
def c_metrics(lib):
 ins=decode(run('objdump','-d','-w','-z','--disassemble=cordic_calc_iq',lib));assert ins
 backs=[]
 for a,m,o,_ in ins:
  if m.startswith('j'):
   match=re.match(r'([0-9a-f]+)\b',o)
   if match and int(match[1],16)<a:
    dest=int(match[1],16);q=[x for x in ins if dest<=x[0]<=a];backs.append({'start':hex(dest),'end':hex(a),'branch':m,**metrics(q)})
 return {'body':metrics(ins),'backward_branch_intervals_static_only':backs}
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 t=pathlib.Path(tmp);actual=[];lrefs={}
 # Independent cold directories freshly compile all objects from downloaded bytes.
 for i in (1,2):
  d=t/f'cold{i}';d.mkdir();oo={}
  for n in srcs:
   o=d/(n+'.o');o.write_bytes(run(compiler,input=srcs[n],env={'PATH':''}));assert sha(o.read_bytes())==expected[n];oo[n]=o
  for n in ('old','candidate'):
   lib=d/(n+'.so');lst=[oo[n],oo['buffer']];run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(lst if i==1 else lst[::-1]),'-o',lib)
   count=sum(len(re.findall(rb'^fn ',srcs[k],re.M)) for k in (n,'buffer'));proof=st.analyze(lib,count);assert proof['engineering_pass']==2
   hist=base['static'][i-1] if n=='old' else prev['results'][i-1];assert sha(lib.read_bytes())==hist.get('elf_sha256',hist.get('sha256')) and proof==hist['static']
   lrefs[n,i]=lib;actual.append({'arm':n,'cold':i,'elf_sha256':sha(lib.read_bytes()),'object_sha256':[expected[n],expected['buffer']],'static':proof,'machine_structure':hia_metrics(lib,proof)})
 # Only now invoke any cold HIA ordinary numeric code.
 sys.path.insert(0,str(repo/'tests'));import test_linux_cordic_v1_native as orig
 ref=t/'ref';(ref/'lib/math').mkdir(parents=True);(ref/'include/linux').mkdir(parents=True)
 shutil.copyfile(P/'cordic.c',ref/'lib/math/cordic.c');shutil.copyfile(P/'cordic.h',ref/'include/linux/cordic.h');orig.REF=ref
 table,gen=orig.verify_table();assert all(((3754936>>(k-1))+1)>>1==table[k] for k in range(7,18))
 rng=random.Random(0xC0AD1C);vals=list(range(-32768,32768));vals.extend([orig.MIN32,orig.MIN32+1,orig.MAX32-1,orig.MAX32,1<<16,-(1<<16),32587,32588,32767,32768]);vals.extend(rng.randrange(orig.MIN32,orig.MAX32+1) for _ in range(50000))
 rows=[(v,orig.model(v,table,gen)) for v in vals];assert sha(b''.join(struct.pack('<iii',v,*p) for v,p in rows))==oldreceipt['original_transcript_sha256']
 corpus=t/'guard.bin';corpus.write_bytes(b''.join(struct.pack('<3q',v,*p) for v,p in rows));assert sha(corpus.read_bytes())==oldreceipt['guard_corpus_sha256']
 data=b''.join(struct.pack('<2Q',v&orig.U64,orig.pack(*p)) for v,p in rows);cs={};machine_c=[];guards=[];cost=[]
 for i in (1,2):
  d=t/f'C{i}';d.mkdir();refs=orig.refs(d);cs[i]=d/'kernel_O2.so';machine_c.append({'cold':i,'elf_sha256':sha(cs[i].read_bytes()),'structure':c_metrics(cs[i])})
  strict=0
  for v,p in rows:
   want=orig.pack(*p);assert all(refs[k](v)==want for k in ('kernel_O0','kernel_O2','kernel_ubsan'))
   if 0<=v<=32587:assert all(refs[k](v)==want for k in ('strict_O0','strict_O2','strict_ubsan'));strict+=1
  assert strict==32589
  for n in ('old','candidate'):
   lib=lrefs[n,i];L=C.CDLL(str(lib));f=getattr(L,orig.P);a=L.native_linux_cordic_values_v1;f.argtypes=[C.c_int32];f.restype=C.c_uint64;a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
   for j,(v,p) in enumerate(rows):assert f(v)==orig.pack(*p) and orig.checked(a,v,skew=j%8)==(0,p)
   refuses=0
   for v in [orig.MAX32+1,orig.MIN32-1,1<<40,-(1<<40),0xffffffff,0x80000000]:assert orig.checked(a,v)==(orig.ERR,None);refuses+=1
   for il in (0,1,4,7,8,9,16,24):
    for ol in (0,1,8,15,16,17,24,32):
     if (il,ol)!=(8,16):assert orig.checked(a,45,il,ol)==(orig.ERR,None);refuses+=1
   assert refuses==69
   exe=d/(n+'-guard');run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',P/'scalar_guard.c',lib,'-Wl,-z,now','-Wl,-rpath,'+str(lib.parent),'-o',exe)
   z=json.loads(run(exe,corpus));assert z==oldreceipt['guards'][0]['result'];guards.append({'arm':n,'cold':i,'rows':len(rows),'no_write':refuses,'actual_guard':z,'scalar_calls':len(rows),'buffer_calls':len(rows)+63})
 # Same original benchmark, independent cold code and reference, no new implementation.
 exe=t/'bench';run('gcc','-O2',P/'bench.c','-ldl','-o',exe)
 for pair in [('old','candidate'),('C','candidate')]:
  for i,order in enumerate([pair+pair[::-1],pair[::-1]+pair],1):
   rr=[]
   for arm in order:
    lib=cs[i] if arm=='C' else lrefs[arm,i];z=list(map(int,run(exe,lib,'rec' if arm=='C' else orig.P,input=data).split()));assert z[0]==8*sum(orig.pack(*p) for _,p in rows)%2**64;rr.append([arm,*z])
   cost.append({'pair':pair,'cold':i,'observations':rr,'candidate_ratio':statistics.mean(z[2] for z in rr if z[0]=='candidate')/statistics.mean(z[2] for z in rr if z[0]==pair[0])})
 print(json.dumps({'remote_pins':pins,'objects':expected,'cold_graphs':actual,'machine_original_O2':machine_c,'original_transcript_sha256':oldreceipt['original_transcript_sha256'],'original_wrap_rows':len(rows),'strict_defined_rows':32589,'actual_guards':guards,'per_full_corpus_helper_calls_by_source':len(rows)*18,'cost':cost,'timed_calls':len(rows)*8*16,'scope':'Static code-shape diagnostic only; not dynamic retired-instruction counts, cycle attribution, kernel operation or production.'},indent=2))
