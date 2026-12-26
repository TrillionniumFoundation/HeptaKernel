#!/usr/bin/env python3
"""Single approved pure CRC4 fold candidate; exact old public numeric inputs."""
import pathlib,hashlib
here=pathlib.Path(__file__).resolve().parent
prior=here.parent/'native-linux-crc4-public-scalar-paired-cost-20261225/run.py'
rawprior=prior.read_bytes();assert hashlib.sha1(b'blob '+str(len(rawprior)).encode()+b'\0'+rawprior).hexdigest()=='400c545a8dea23501b97b0dfc475bbd69790a768'
parts=rawprior.decode().split("with tempfile.TemporaryDirectory(dir='/tmp') as tmp:",1);assert len(parts)==2
# Only previously pinned cross-PR source and original CRC4 C/table, original
# scalar fixture and input controls. No prior benchmark execution.
exec(compile(parts[0],str(prior),'exec'),globals())
import resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
from proof import rows as proof_rows
groups=proof_rows();assert groups[0]==rows
oldrows=rows;allrows=sum(groups,[]);assert len(allrows)==208880
prior_receipt=here.parent/'native-linux-crc4-public-scalar-paired-cost-20261225/receipt.json';assert blob(prior_receipt.read_bytes())=='4dbba489edb0c5f0a80c073ba9ed97f1acca165d'
historic=json.loads(prior_receipt.read_bytes())
candidate=(here/'candidate.hepta').read_bytes()
old_path=stage/'src/linux_crc47_supplied_values_v1.hepta'
assert run(sys.executable,here/'author.py',old_path)==candidate and b'native_linux_crc7' not in candidate
old4=re.search(rb'^fn native_linux_crc4_supplied_values_v1\(.*?^end\n',source,re.M|re.S).group(0)
before=old4[:old4.index(b'  jump loop(s_crc,masked,aligned)')]
suffix=old4[old4.index(b'block invalid()'):]
assert before in candidate and candidate.endswith(suffix)
guard_source=here.parent/'native-linux-crc4-public-scalar-paired-cost-20261225/guard.c';assert blob(guard_source.read_bytes())=='9a59d402cbe144c7219227442914df90999db014'
bench_source=here.parent/'native-linux-crc4-public-scalar-paired-cost-20261225/bench.c';assert blob(bench_source.read_bytes())=='637dd65d687a48cff729c284503a0685f67d9023'
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=P(tmp);p=d/'original.c';p.write_bytes(csource);c_artifacts={};c_f=[];c_sos=[]
 for label,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  so=d/(label+'.so');run('gcc','-std=gnu11','-shared','-fPIC',*flags,p,'-o',so);l=C.CDLL(str(so));f=l.bench_crc4;f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64
  c_f.append(f);c_sos.append(so);c_artifacts[label]=sha(so.read_bytes())
 def build(src,name):
  o=d/(name+'.o');o.write_bytes(run(cc,input=src,env={'PATH':''}));assert not run('nm','-u',o).strip()
  so=d/(name+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o);assert not run('nm','-u',so).strip();return o,so
 oldbuilds=[build(source,n) for n in ('old0','old1')]
 assert all(sha(o.read_bytes())==old['object_sha256'] and sha(so.read_bytes())==old['elf_sha256'] for o,so in oldbuilds)
 scalarold=b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_crc4_supplied_values_v1)\n'+old4
 # This is the exact old CRC4 function body with no CRC7 definition, as
 # an isolated old-layout cost control; the full old archive cost is separate.
 old_single=build(scalarold,'old-isolated')
 newbuilds=[build(candidate,n) for n in ('new0','new1')]
 assert newbuilds[0][0].read_bytes()==newbuilds[1][0].read_bytes() and newbuilds[0][1].read_bytes()==newbuilds[1][1].read_bytes()
 stat=[]
 for o,so in newbuilds:
  s=json.loads(run(sys.executable,here/'static.py',so));ra=s['maximum_conservative_call_stack_bytes'];assert 3*(ra+8)+4096<=16384
  stat.append({'object_sha256':sha(o.read_bytes()),'elf_sha256':sha(so.read_bytes()),'raw':ra,'original_formula':3*(ra+8)+4096,'decoder_receipt':s})
 native=[]
 for _,so in oldbuilds+[old_single]+newbuilds:
  l=C.CDLL(str(so));f=l.native_linux_crc4_supplied_values_v1;f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;native.append((l,f))
 for c,x,b,w in allrows+badrows:
  assert all(f(c,x,b)==w for f in c_f) and all(f(c,x,b)==w for _,f in native)
 # Valid-operand compiled algebraic mutants, no invalid original C input.
 controls=[]
 for i,(a,b,args) in enumerate([(b'poly6:u64 = const() {"value":92}',b'poly6:u64 = const() {"value":88}',(0,4,7)),(b'poly4:u64 = const() {"value":23}',b'poly4:u64 = const() {"value":19}',(0,1,4))]):
  assert candidate.count(a)==1;o,so=build(candidate.replace(a,b),f'mutant{i}')
  l=C.CDLL(str(so));f=l.native_linux_crc4_supplied_values_v1;f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64
  c,x,bi=args;w=model(c,x,bi);wrong=f(c,x,bi);assert wrong!=w
  controls.append({'mutation':i,'valid_input':args,'expected':w,'wrong_actual':wrong,'object_sha256':sha(o.read_bytes())})
 corpus=d/'corpus.bin';data=b''.join(struct.pack('<4Q',*v) for v in allrows+badrows);corpus.write_bytes(data)
 bad=d/'bad.bin';c,x,b,w=oldrows[0];bad.write_bytes(struct.pack('<4Q',c,x,b,w^1));guards=[]
 for k,(o,so) in enumerate(newbuilds):
  exe=d/f'guard{k}';run('gcc','-std=gnu11','-O2','-pthread',guard_source,so,'-Wl,-rpath,'+str(d),'-o',exe)
  pos=json.loads(run(exe,corpus));assert pos=={'calls':len(allrows)+3,'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
  neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==1
  guards.append({'elf_sha256':sha(exe.read_bytes()),'positive':pos,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
 # Same exact old public scalar timing loop/corpus, direct paired old HIA
 # and original C O2 against candidate. Separate identity C baseline.
 bench=bench_source.read_text().replace('assert(argc==6);int reps','assert(argc==8);int reps').replace('fn c=bind(a,"bench_crc4"),h=bind(b,"native_linux_crc4_supplied_values_v1"),id=bind(a,"bench_id");','void*base=dlopen(argv[6],RTLD_NOW|RTLD_LOCAL);assert(base);\n fn c=bind(a,atoi(argv[7])?"native_linux_crc4_supplied_values_v1":"bench_crc4"),h=bind(b,"native_linux_crc4_supplied_values_v1"),id=bind(base,"bench_id");')
 assert 'void*base=' in bench
 bp=d/'bench.c';bp.write_text(bench);exe=d/'bench';run('gcc','-O2','-std=gnu11',bp,'-ldl','-o',exe)
 inp=d/'cost.bin';cost_data=b''.join(struct.pack('<4Q',*row) for row in oldrows);inp.write_bytes(cost_data)
 assert sha(cost_data)==historic['cost_input_and_expected_sha256']
 N=5120;reps=128;expected=historic['oracle_sum_u64'];costs=[]
 for label,firsts,first_native in [('old-exact-full-to-new',[x[1] for x in oldbuilds],1),('old-exact-scalar-body-to-new',[old_single[1]],1),('original-C-O2-to-new',[c_sos[1]],0)]:
  processes=[]
  for pp in range(4):
   first=firsts[pp%len(firsts)];second=newbuilds[pp%2][1]
   lines=run(exe,first,second,inp,reps,pp//2,c_sos[1],str(first_native),preexec_fn=pin,text=True).splitlines()
   assert len(lines)==10 and lines[0]==f'CHECK {N} {expected}'
   base=lines[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
   arms=[]
   for line in lines[2:]:
    tag,block,seq,who,t,checksum,c0,c1=line.split();assert tag=='ARM' and int(checksum)==(expected*reps)&M and int(c0)==int(c1)==cpu
    arms.append({'block':int(block),'position':int(seq),'provider':'first' if who=='C' else 'candidate','elapsed_ns':int(t),'checksum':int(checksum),'cpu':cpu})
   pairs=[]
   for block in range(2):
    z=[a for a in arms if a['block']==block];assert z[0]['provider']==z[3]['provider']!=z[1]['provider']==z[2]['provider']
    a=sum(v['elapsed_ns'] for v in z if v['provider']=='first');b=sum(v['elapsed_ns'] for v in z if v['provider']=='candidate')
    pairs.append({'block':block,'first_total_ns':a,'candidate_total_ns':b,'candidate_over_first':b/a})
   processes.append({'process':pp,'first_elf_sha256':sha(first.read_bytes()),'candidate_elf_sha256':sha(second.read_bytes()),'identity_baseline_ns':int(base[1]),'arms':arms,'paired':pairs})
  ratios=[q['candidate_over_first'] for p in processes for q in p['paired']]
  def median(label):return statistics.median(a['elapsed_ns'] for p in processes for a in p['arms'] if a['provider']==label)/(N*reps)
  costs.append({'label':label,'timed_calls_per_arm':N*reps,'median_ratio':statistics.median(ratios),'min_ratio':min(ratios),'max_ratio':max(ratios),'first_median_ns_per_call':median('first'),'candidate_median_ns_per_call':median('candidate'),'processes':processes})
 result={'scope':'Independent public CRC4 scalar arithmetic only, exact old guard/mask/padded semantics and BAD output preserved. Candidate has one CRC4 export only, no CRC7 compiled or executed in candidate. Old exact combined object reproduced solely to call its CRC4 scalar; no CRC7 or actual packet/file/network/security/kernel usage. No invalid original C input ever called, no compiler change, no production claim.',
 'old_cost_receipt_blob':blob(prior_receipt.read_bytes()),'old_source_remote_commit':commit,'old_source_blob':pins['src/linux_crc47_supplied_values_v1.hepta'],'old_fixed_object_sha256':old['object_sha256'],'old_CRC4_only_prefix_digest':digest,'fixed_compiler_sha256':sha(cc.read_bytes()),'candidate_source_sha256':sha(candidate),'new_unchanged_guard_and_mask_prefix_sha256':sha(before),'new_unchanged_invalid_BAD_suffix_sha256':sha(suffix),'candidate_static':stat,'old_static_bound':bounds if 'bounds' in globals() else old['static_stack']['entries']['native_linux_crc4_supplied_values_v1'],'proof_receipt_sha256':sha((here/'proof.json').read_bytes()),'all_rows':len(allrows),'original_rows':len(oldrows),'basis_rows':len(groups[1]),'exhaustive_small_rows':len(groups[2]),'boundary_rows':len(groups[3]),'full_corpus_sha256':sha(data),'original_C_profiles':c_artifacts,'old_native_profiles':3,'new_native_profiles':2,'invalid_original_C_calls':0,'actual_guard':guards,'compiled_mutants':controls,'cost_input_sha256':sha(cost_data),'cost_harness_sha256':sha(bp.read_bytes()),'cost_cpu':cpu,'costs':costs,'overhead':'Exact historical 5120 defined scalar input corpus and typed timed loop, direct first/candidate calls, C identity baseline separate not subtracted; four pinned independent processes, two symmetric ABBA blocks each. Original C O2 guarded wrapper; old exact combined object and exact isolated old scalar body separately. Setup/warmup/validation/IO excluded; no actual kernel inference.'}
 print(json.dumps(result,sort_keys=True,indent=2))
budget()
