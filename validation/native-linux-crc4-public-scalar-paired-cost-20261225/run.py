#!/usr/bin/env python3
"""Only approved public CRC4 scalar values; no CRC7, actual packet, device or security use."""
import ctypes as C,hashlib,json,pathlib,random,re,statistics,struct,subprocess,sys,tempfile,os,shutil
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
def budget():assert shutil.disk_usage(root).free>=5.3*(1<<30) and os.statvfs(root).f_favail>=70000
budget();stage,cc=[P(p).resolve() for p in sys.argv[1:3]]
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.check_output([str(v) for v in a],**kw)
commit='88b8fe5da2a96014d06a6b6a87323dfe430b8230'
pins={'src/linux_crc47_supplied_values_v1.hepta':'2a529d34ea7617a81df1324322934e846040591d','tests/linux_crc47_supplied_values_native_v1.py':'0dbf93f34a04214d8c30e1dd01d5dcbf5b7863db','tests/linux_reference/crc47_values_locked/lib/crc/crc4.c':'8e83fbe60bdc9929983bcb7961f9d7f02946e08a','validation/native-linux-crc47-supplied-values-v1-20261224/report.json':'2aeaf22e3f1ba36e201f2135632b70743339f29b'}
exact={}
for p,h in pins.items():
 b=(stage/p).read_bytes();assert blob(b)==h;exact[p]=b
 # Each selected stage file equals the exact Git object, not just a claimed pin.
 assert run('git','-C',root,'ls-tree',commit,'--',p).decode().split()[2]==h
source=exact['src/linux_crc47_supplied_values_v1.hepta'];original=exact['tests/linux_reference/crc47_values_locked/lib/crc/crc4.c']
assert sha(source)=='7f71d9216777e9a6698905c018dc3b269329fda1483f7644c4c3024c5a8d9299'
assert sha(cc.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
old=json.loads(exact['validation/native-linux-crc47-supplied-values-v1-20261224/report.json'])
assert old['additional_crc4_rows']==5120 and old['source_sha256']==sha(source)
prior=exact['tests/linux_crc47_supplied_values_native_v1.py'];assert b'rng=random.Random(20261224);rows4=[(c,bits,x) for c in range(16) for bits in range(64) for x in (0,1,(1<<64)-1,0x123456789abcdef0,rng.getrandbits(64))]' in prior
tab=original[original.index(b'static const uint8_t crc4_tab'):original.index(b'/**\n * crc4 -')]
i=original.index(b'uint8_t crc4(');exact4=tab+original[i:original.index(b'\n}',i)+2];assert sha(exact4)==old['exact_crc4_sha256']=='aea380cb3749754ba4b55b3cc658fef1db7db8dfddda1f6b3979b5f7c54452a4'
M=(1<<64)-1;BAD=1<<63
def model(c,x,bits):
 assert 0<=c<=15 and 0<=bits<=63;x&=(1<<bits)-1
 for i in range(((bits+3)&~3)-4,-1,-4):
  v=c^((x>>i)&15)
  for _ in range(4):v=((v<<1)&15)^(7 if v&8 else 0)
  c=v
 return c
rng=random.Random(20261224);rows=[(c,x,bits,model(c,x,bits)) for c in range(16) for bits in range(64) for x in (0,1,M,0x123456789abcdef0,rng.getrandbits(64))]
assert len(rows)==5120
# This is a separately labeled CRC4 prefix digest, not the prior combined
# CRC4+CRC7 transcript; no CRC7 value/body is executed to reconstruct it.
digest=sha(b''.join(struct.pack('<BBQB',c,b,x,w) for c,x,b,w in rows))
csource=b'#include <stdint.h>\n'+exact4+b'''
uint64_t bench_crc4(uint64_t c,uint64_t x,uint64_t bits){
 if(c>15 || bits>63)return UINT64_C(0x8000000000000000);
 return crc4((uint8_t)c,x,(int)bits);
}
uint64_t bench_id(uint64_t c,uint64_t x,uint64_t bits){return c;}
'''
assert b'crc7' not in csource
badrows=[(16,0,4,BAD),(0,0,64,BAD),(0,0,M,BAD)]
cpu=min(os.sched_getaffinity(0))
def pin():os.sched_setaffinity(0,{cpu})
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=P(tmp);p=d/'original.c';p.write_bytes(csource);c_artifacts={};c_f=[];c_sos=[]
 for label,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  so=d/(label+'.so');run('gcc','-std=gnu11','-shared','-fPIC',*flags,p,'-o',so)
  l=C.CDLL(str(so));f=l.bench_crc4;f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64
  c_f.append(f);c_sos.append(so);c_artifacts[label]=sha(so.read_bytes())
 # Reproduce exact archived combined object solely to call CRC4. The CRC7
 # export and all unrelated paths remain uncalled, and original C includes
 # only CRC4. No new implementation or actual system/dataset is accessed.
 obs=[];libs=[];fs=[];handles=[]
 for i in range(2):
  o=d/f'cold{i}.o';o.write_bytes(run(cc,input=source,env={'PATH':''}));assert sha(o.read_bytes())==old['object_sha256']=='c63d140b02d0a988aa8e8a91fa0ac0a7babdb73b919148ddeac78917c3bc8e30'
  so=d/f'cold{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o);assert sha(so.read_bytes())==old['elf_sha256']=='9af390e10662a7453e54d8ccc20a9816f8e7ab30b52733d5ea15cd04685be176'
  l=C.CDLL(str(so));f=l.native_linux_crc4_supplied_values_v1;f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64
  handles.append(l);fs.append(f);obs.append(o);libs.append(so)
 assert obs[0].read_bytes()==obs[1].read_bytes() and libs[0].read_bytes()==libs[1].read_bytes()
 for c,x,b,w in rows+badrows:
  assert all(f(c,x,b)==w for f in c_f+fs)
 # invalid operands only enter the C caller wrapper (which returns before
 # invoking original crc4); native supplied-value guards retain BAD.
 bounds=old['static_stack']['entries']['native_linux_crc4_supplied_values_v1'];assert bounds['old_16KiB_engineering_bound_pass'] and bounds['old_engineering_formula_bytes']==8200
 full=d/'full.bin';full.write_bytes(b''.join(struct.pack('<4Q',*r) for r in rows+badrows))
 bad=d/'bad.bin';c,x,b,w=rows[0];bad.write_bytes(struct.pack('<4Q',c,x,b,w^1));guards=[]
 for k,so in enumerate(libs):
  exe=d/f'guard{k}';run('gcc','-std=gnu11','-O2','-pthread',here/'guard.c',so,'-Wl,-rpath,'+str(d),'-o',exe)
  pos=json.loads(run(exe,full));assert pos=={'calls':5123,'mismatches':0,'stack_bytes':16384,'caller_reserve_verified':4096,'guard_faults':2,'read_only_corpus':True}
  neg=subprocess.run([str(exe),str(bad)],capture_output=True);assert neg.returncode==1 and json.loads(neg.stdout)['mismatches']==1
  guards.append({'elf_sha256':sha(exe.read_bytes()),'positive':pos,'wrong_expected':json.loads(neg.stdout),'wrong_expected_exit':neg.returncode})
 # Same exact defined 5120-row fixed numerical corpus in every ABBA block.
 bench=d/'bench';run('gcc','-std=gnu11','-O2',here/'bench.c','-ldl','-o',bench)
 inp=d/'rows.bin';data=b''.join(struct.pack('<4Q',*row) for row in rows);inp.write_bytes(data)
 expected=sum(row[3] for row in rows)&M;N=5120;reps=128;processes=[]
 for p0 in range(4):
  k=p0%2;lines=run(bench,c_sos[1],libs[k],inp,reps,p0//2,preexec_fn=pin,text=True).splitlines();assert len(lines)==10 and lines[0]==f'CHECK {N} {expected}'
  base=lines[1].split();assert base[0]=='BASE' and list(map(int,base[3:]))==[cpu,cpu]
  arms=[]
  for line in lines[2:]:
   tag,block,seq,who,t,checksum,c0,c1=line.split();assert tag=='ARM' and int(checksum)==(expected*reps)&M and int(c0)==int(c1)==cpu
   arms.append({'block':int(block),'position':int(seq),'provider':who,'elapsed_ns':int(t),'checksum':int(checksum),'cpu':cpu})
  pairs=[]
  for block in range(2):
   z=[a for a in arms if a['block']==block];assert z[0]['provider']==z[3]['provider']!=z[1]['provider']==z[2]['provider']
   a=sum(v['elapsed_ns'] for v in z if v['provider']=='C');b=sum(v['elapsed_ns'] for v in z if v['provider']=='H')
   pairs.append({'block':block,'order':''.join(v['provider'] for v in z),'C_total_ns':a,'HIA_total_ns':b,'HIA_over_C':b/a})
  processes.append({'process':p0,'cold_object_copy':k,'identity_baseline_ns':int(base[1]),'arms':arms,'paired':pairs})
 ratios=[z['HIA_over_C'] for p in processes for z in p['paired']]
 def median(label):return statistics.median(a['elapsed_ns'] for p in processes for a in p['arms'] if a['provider']==label)/(N*reps)
 badcost=d/'badcost.bin';bb=bytearray(data);struct.pack_into('<Q',bb,24,rows[0][3]^1);badcost.write_bytes(bb)
 neg=subprocess.run([str(bench),str(c_sos[1]),str(libs[0]),str(badcost),str(reps),'0'],capture_output=True,preexec_fn=pin);assert neg.returncode==1 and b'mismatch' in neg.stderr
 result={'scope':'Previously approved public numerical CRC4 over copied scalar values only. No CRC7 execution, packet, network, file contents, security, actual kernel or production. The original combined object is reproduced byte-for-byte solely to invoke CRC4. Original C contains only the fixed original CRC4 table/body and same-ABI range-check wrapper which never calls original C for bits64/out-of-domain. No implementation changed.',
 'remote_source_commit':commit,'exact_remote_file_blobs':pins,'old_source_sha256':sha(source),'old_object_sha256':old['object_sha256'],'old_elf_sha256':old['elf_sha256'],'old_original_crc4_source_sha256':sha(exact4),'original_combined_historical_transcript_sha256':old['additional_transcript_sha256'],'exact_CRC4_only_prefix_digest':digest,'original_defined_rows':len(rows),'original_invalid_native_guard_rows':badrows,'actual_invalid_original_C_calls':0,'prior_scalar_stack_bound':bounds,'C_profile_ELFs':c_artifacts,'actual_C_profiles':3,'actual_native_cold_profiles':2,'actual_guard':guards,'cost_input_and_expected_sha256':sha(data),'oracle_sum_u64':expected,'timed_calls_per_arm':N*reps,'cpu':cpu,'processes':processes,'ratio_median':statistics.median(ratios),'ratio_min':min(ratios),'ratio_max':max(ratios),'C_median_ns_per_call':median('C'),'HIA_median_ns_per_call':median('H'),'identity_median_ns_per_call':statistics.median(p['identity_baseline_ns'] for p in processes)/(N*reps),'wrong_expected_cost_exit':neg.returncode,'overhead':'Same existing public scalar ABI, same typed external call loop on identical 5120 original rows, C O2 wrapper enforces original range guard before calling exact original CRC4, HIA exact full old object. Loads, indirect calls, unsigned accumulator, CLOCK_MONOTONIC_RAW included; warm-up/validation/loader/IO excluded. Identity baseline separate and not subtracted. Four independent pinned processes, two ABBA/BAAB blocks each; no general Linux end-to-end comparison.'}
 print(json.dumps(result,sort_keys=True,indent=2))
budget()
