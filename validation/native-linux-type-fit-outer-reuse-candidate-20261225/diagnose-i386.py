import pathlib,sys,re,hashlib,json,subprocess as S,itertools,random
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';cc=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';qemu=R/'hk_rlimit_abi_20261224/deps/usr/bin/qemu-i386'
sys.argv=[str(P/'original-run.py'),str(repo/'tests/linux_reference/overflow_values_locked/include/linux/overflow.h'),str(R/'hk_math_values_20261224/lcm_ref/include/linux/compiler.h'),str(R/'hk_math_values_20261224/type_fit_ref/compiler_types.h'),str(repo),str(P/'caller.hepta'),str(cc),str(qemu)]
orig={};origtext=(P/'original-run.py').read_text();exec(compile(origtext.split('\nwith tempfile.TemporaryDirectory()')[0],str(P/'original-run.py'),'exec'),orig)
M,base,lim,literals,names=[orig[x] for x in ('M','base','lim','literals','names')]
rows=0;digest=hashlib.sha256();rng=random.Random(901);target_rows=[]
for a,b in itertools.product(range(9),repeat=2):
 lo,hi=lim(a);dl,dh=lim(b);vals=[lo,hi,max(lo,min(hi,0)),max(lo,min(hi,1))]+[rng.randint(lo,hi) for _ in range(1200)]
 for i,v in enumerate(vals):
  bits=v&M;overflow=int(v<dl or v>dh);identity=int(a==b);rows+=1;digest.update(f'{a},{b},{v},{overflow},{identity}\n'.encode())
  if i%100==0:target_rows.append((a*9+b,bits,identity,overflow))
# Exactly extract original C target construction only; no original HIA source or native graph access.
a=origtext.index(' target=base+');b=origtext.index(' profiles=[]',a)
src='\n'.join(line[1:] if line.startswith(' ') else line for line in origtext[a:b].splitlines());g={'base':base,'names':names,'target_rows':target_rows,'itertools':itertools};exec(compile(src,'original-C-target-only','exec'),g)
target=g['target'];sha=lambda b:hashlib.sha256(b).hexdigest();history=json.loads((P/'original-receipt.json').read_text())
assert rows==history['rows'] and digest.hexdigest()==history['transcript_sha256'] and len(literals)==history['constant_literal_profiles'] and len(target_rows)==history['same_corpus_hia_i386_rows']
transcribed=target.replace('++i){const struct row*p=&rows[i];','i++){const struct row*p=rows+i;')
assert sha(transcribed.encode())=='3f1c36703f5f65c1998afb48c993b48b1aa204630cdbab8cb20a73138b766134'
assert sha(target.encode())=='547e5c58de34c9734b5020bbc49ed785912b54ac284a48339514946844a18b59'
out=[]
for cold in (1,2):
 d=P/f'c-only-{cold}';d.mkdir(exist_ok=True)
 for name in ('O2','bad'):
  p=d/(name+'.c');p.write_text(target if name=='O2' else target.replace('!=p->c','!=p->c+1U',1));exe=d/name
  S.check_call(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-O2','-fwrapv',str(p),'-o',str(exe)])
  # Actual pure original C only, no HIA invocation.
  ret=S.run([str(qemu),str(exe)],capture_output=True,timeout=30).returncode;assert ret==(name=='bad')
  out.append({'cold':cold,'name':name,'source_sha256':sha(p.read_bytes()),'elf_sha256':sha(exe.read_bytes()),'qemu_exit':ret,'historical_elf_sha256':next(r['actual_elf_sha256'] for r in history['actual_i386_profiles'] if r['name']==name)})
print(json.dumps({'original_C_target_bytes_exact_current_generated':False,'prior_transcription_source_sha256':sha(transcribed.encode()),'exact_historical_fixture_source_sha256':sha(target.encode()),'transcript_sha256':digest.hexdigest(),'original_rows':rows,'literal_profiles':len(literals),'i386_rows':len(target_rows),'fresh_pure_C_profiles':out,'both_colds_same_by_profile':all(out[i]['elf_sha256']==out[i+2]['elf_sha256'] for i in (0,1)),'positive_historical_identity':out[0]['elf_sha256']==out[0]['historical_elf_sha256'],'bad_historical_identity':out[1]['elf_sha256']==out[1]['historical_elf_sha256']},indent=2))
