#!/usr/bin/env python3
"""Supplied numeric values only: original compiler-helper C, not toolchain adoption."""
import argparse,importlib.util,statistics,sys,re,ctypes as C,hashlib,json,pathlib as P,random,subprocess as S,itertools
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);p.add_argument('--qemu-i386',required=True,type=P.Path);p.add_argument('--prior',required=True,type=P.Path);p.add_argument('--analyzer',required=True,type=P.Path);p.add_argument('--benchmark',action='store_true');args=p.parse_args()
newroot=P.Path(__file__).resolve().parents[1];root=args.prior.resolve();build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(p):
 a=p.read_bytes();return dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(a)}\0'.encode()+a).hexdigest())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
qemu=args.qemu_i386.resolve();assert sha(qemu)=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
compiler=args.compiler.resolve();assert sha(compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
lock=json.loads((root/'compatibility/native-linux-libgcc-shift-compare-values-v1-source-lock.json').read_text())
for path,expected in lock['upstream'].items():assert ident(args.upstream/P.Path(path).name)==expected
fixture=root/lock['fixture']['path'];assert ident(fixture)=={k:v for k,v in lock['fixture'].items() if k!='path'}
def extract(t,m,e):
 i=t.index(m);return t[i:t.index(e,i)+len(e)]
h=(args.upstream/'libgcc.h').read_text();text=extract(h,'typedef int word_type','\n} DWunion;')+'\n'
for f,n in [('cmpdi2.c','word_type notrace __cmpdi2('),('ashldi3.c','long long notrace __ashldi3('),('ashrdi3.c','long long notrace __ashrdi3('),('lshrdi3.c','long long notrace __lshrdi3(')]:
 text+=extract((args.upstream/f).read_text(),n,'\n}')+'\n'
assert text==fixture.read_text()
reference='#define __LITTLE_ENDIAN 1\n#define notrace\ntypedef unsigned long long U;\n'+text+'''
U wrap_cmp(long long a,long long b){return __cmpdi2(a,b);}
U wrap_l(long long a,word_type b){return __ashldi3(a,b);}
U wrap_a(long long a,word_type b){return __ashrdi3(a,b);}
U wrap_r(long long a,word_type b){return __lshrdi3(a,b);}
'''
cfile=build/'original.c';cfile.write_text(reference+'\n_Bool ordinary_adapter_c(long long count){return count>=0 && count<=63;}\n')
profiles=[[] for _ in range(4)];adapter=[];c_id=[]
def typ(l,name,args,ret=C.c_uint64):
 f=getattr(l,name);f.argtypes=args;f.restype=ret;return f
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=build/f'original{i}.so';run(['gcc','-shared','-fPIC','-fno-builtin',*flags,cfile,'-o',so]);l=C.CDLL(str(so))
 for j,name in enumerate(('wrap_cmp','wrap_l','wrap_a','wrap_r')):profiles[j].append(typ(l,name,[C.c_int64,C.c_int64]))
 adapter.append(typ(l,'ordinary_adapter_c',[C.c_int64],C.c_bool));c_id.append(ident(so))
src=root/'src/linux_libgcc_shift_compare_values_v1.hepta';raw=src.read_bytes()
nsrc=newroot/'src/linux_libgcc_shift_count_direct_v2.hepta';nr=nsrc.read_bytes()
assert sha(src)=='1c1efbb4d47c680a0e4aca952eb526b1cc48b4d4ed29498e071a9be1fa90f266' and sha(nsrc)=='a56f35f2fdce58daac18db5538fcf1bb2735671b47b646324b82f2baa933c8d0'
cut=raw.index(b'fn native_linux_libgcc_shift_count_valid_v1');assert raw[:cut]==nr[:cut]
run([sys.executable,newroot/'tools/author_linux_libgcc_shift_count_direct_v2.py','--prior',src,'--check'])
assert sha(args.analyzer)=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
sp=importlib.util.spec_from_file_location('strict',args.analyzer);dec=importlib.util.module_from_spec(sp);sp.loader.exec_module(dec)
guard=build/'guard';run(['cc','-O2','-pthread',newroot/'tests/fixtures/linux_libgcc_shift_count_direct_v2/guard.c','-ldl','-o',guard]);strict=[];guard_out=[]
def abi(o):
 l=next(x for x in run(['readelf','-WS',o]).decode().splitlines() if re.search(r'\] +\.hia.abi +PROGBITS',x));_,off,sz=map(lambda x:int(x,16),l.split('PROGBITS',1)[1].split()[:3]);return o.read_bytes()[off:off+sz]

def native(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);dec.NAMES={l.split()[-1] for l in run(['nm','-D','--defined-only',so]).decode().splitlines()};st=dec.analyze(so,5);assert st['engineering_hold']==0 and st['engineering_pass']==5;strict.append(dict(tag=tag,static=st))
 l=C.CDLL(str(so))
 fs=[typ(l,'native_linux_libgcc_cmpdi2_v1',[C.c_int64,C.c_int64]),typ(l,'native_linux_libgcc_ashldi3_v1',[C.c_uint64,C.c_uint64]),typ(l,'native_linux_libgcc_ashrdi3_v1',[C.c_int64,C.c_int64]),typ(l,'native_linux_libgcc_lshrdi3_v1',[C.c_uint64,C.c_uint64]),typ(l,'native_linux_libgcc_shift_count_valid_v1',[C.c_int64],C.c_bool)]
 return fs,dict(object_sha256=sha(obj),elf_sha256=sha(so),nm=run(['nm','-g','--defined-only',obj]).decode())
n1,w1=native('old0',raw);n2,w2=native('old1',raw);assert w1==w2 and w1['object_sha256']=='82e21f260458180bc88adb77e311ab805c5551edef826470f4e10b9f4a69ed8a'
n3,w3=native('new0',nr);n4,w4=native('new1',nr);assert w3==w4 and w3['object_sha256']=='78eb1ca339f5a9797226809863750e59e9ed2342ef35a5a4694642cbcef4dd8c'
assert abi(build/'old0.o')==abi(build/'new0.o')
# Every mapped ordinary graph passed the exact strict screen; now real guard.
for tag in ('old0','old1','new0','new1'):
 g=json.loads(run([guard,build/(tag+'.so')]));assert g==dict(status='PASS',calls=327,actual_guard_faults=2,stack_bytes=16384,reserve_bytes=4096);guard_out.append(dict(tag=tag,actual_guard=g))

M=(1<<64)-1
def signed(v):return v-2**64 if v>>63 else v
def model(k,a,b):
 if k==0:return 0 if signed(a)<signed(b) else 2 if signed(a)>signed(b) else 1
 if k==1:return (a*2**b)&M
 if k==2:return (signed(a)//2**b)&M
 return a//2**b
edges={0,M,0x5555555555555555,0xaaaaaaaaaaaaaaaa}
for bit in range(64):
 v=1<<bit;edges.update((v,v-1,v+1,M^v))
edges=sorted(edges);rng=random.Random(0x1b6cc)
cmprows=list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(16384)]
shiftrows=list(itertools.product(edges,range(64)))+[(rng.getrandbits(64),rng.randrange(64)) for _ in range(16384)]
h=hashlib.sha256();rows_by_kind=[];selected=[]
for k in range(4):
 rows=cmprows if k==0 else shiftrows
 for ix,(a,b) in enumerate(rows):
  y=model(k,a,b);assert all(f(a,b)==y for f in profiles[k]+[n1[k],n2[k],n3[k],n4[k]]),(k,a,b,y,[f(a,b) for f in profiles[k]+[n1[k],n2[k],n3[k],n4[k]]])
  h.update(bytes([k])+a.to_bytes(8,'little')+b.to_bytes(8,'little')+y.to_bytes(8,'little'))
  if ix%113==0 or (k and a in (0,1,M,1<<63)):selected.append((k,a,b,y))
 rows_by_kind.append(len(rows))
valid=list(range(-128,129))+[-2**63,-2**31,2**31-1,2**63-1]
for v in valid:assert all(f(v)==(0<=v<=63) for f in [n1[4],n2[4],n3[4],n4[4],*adapter])
rr=random.Random(20261224);extra=[signed(rr.getrandbits(64)) for _ in range(16384)]
for v in extra:assert all(f(v)==(0<=v<=63) for f in [n1[4],n2[4],n3[4],n4[4],*adapter])

# Verify ordinary original 32-bit compiler-helper word_type in an independent
# freestanding process. The sole assembly operation is normal process exit;
# no file, device, system data, kernel adoption or privileged behavior.
i386=build/'original32.c';table='\n'.join('{'+f'{k},{a}ULL,{b}ULL,{y}ULL'+'},' for k,a,b,y in selected)
i386.write_text(reference+'''
_Static_assert(sizeof(word_type)==4,"32-bit word_type");
struct row{unsigned k; U a,b,y;};static const struct row rows[]={
'''+table+'''
};
void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;U v;
switch(p->k){case 0:v=wrap_cmp(p->a,p->b);break;case 1:v=wrap_l(p->a,p->b);break;case 2:v=wrap_a(p->a,p->b);break;default:v=wrap_r(p->a,p->b);}
if(v!=p->y){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}
''')
target=[]
for opt in ('-O0','-O2'):
 exe=build/('original32'+opt);run(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,i386,'-o',exe]);run([qemu,exe]);target.append(dict(profile=opt,rows=len(selected),elf_sha256=sha(exe),machine='actual ELF32 QEMU user-mode process, word_type 32'))
badref=build/'original32_wrong_expected.c';badref.write_text(i386.read_text().replace('if(v!=p->y)','if(v!=p->y+1ULL)',1));badexe=build/'original32_wrong_expected';run(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-O2',badref,'-o',badexe]);bad_status=S.run([str(qemu),str(badexe)]).returncode;assert bad_status==1

rp=root/'validation/native-linux-libgcc-shift-compare-values-v1-20261224/receipt.json';assert sha(rp)=='17307940ad250d6043a8d417d1f2b690142413d640f8eb2c08edbc56d4a7bc2e';pr=json.loads(rp.read_text());assert rows_by_kind==pr['rows_by_kind'] and h.hexdigest()==pr['transcript_sha256'] and len(valid)==pr['validity_rows']
tok=b'max:u64 = const() {"value":63}';assert nr.count(tok)==1
mf,mw=native('mutant',nr.replace(tok,b'max:u64 = const() {"value":62}'));assert mf[4](63)==False and n3[4](63)==True and abi(build/'mutant.o')==abi(build/'new0.o')
dup=build/'duplicate.so';rr=S.run(['ld','-shared','--no-undefined','-o',str(dup),str(build/'old0.o'),str(build/'new0.o')],capture_output=True);assert rr.returncode and not dup.exists() and b'multiple definition' in rr.stderr
print(json.dumps(dict(schema='native-linux-libgcc-shift-count-direct-v2',status='PASS_EXISTING_ANONYMOUS_ADAPTER_ONLY',scope='Existing checked anonymous shift-count precondition only, not original compiler helper output: signed count valid exactly 0..63, raw unsigned compare <=63. Four original numeric helper candidate bodies entirely unchanged, original C only called in its defined domain. No actual compiler/runtime/OS adoption.',source=ident(src),candidate_source=ident(nsrc),prior_receipt=ident(rp),old_witnesses=[w1,w2],new_witnesses=[w3,w4],strict_screens=strict,actual_guard=guard_out,rows_by_kind=rows_by_kind,original_transcript_sha256=h.hexdigest(),original_c_profiles=c_id,original_c_defined_calls=3*sum(rows_by_kind),native_defined_calls=4*sum(rows_by_kind),original_adapter_rows=len(valid),additional_adapter_rows=len(extra),actual_hia_adapter_calls=4*(len(valid)+len(extra)),actual_c_independent_adapter_calls=3*(len(valid)+len(extra)),original_c_outside_defined_calls=0,original_i386_profiles=target,original_i386_wrong_expected_exit=bad_status,actual_wrong_guard_mutation=mw,duplicate_link_rejected=rr.returncode,old_default_unchanged=True,actual_linux_replacements=0),indent=2,sort_keys=True))
if args.benchmark:
 bench=build/'bench';run(['cc','-O2',newroot/'tests/fixtures/linux_libgcc_shift_count_direct_v2/bench.c','-ldl','-o',bench]);obs=[]
 for order in (0,1):
  lines=run([bench,build/'old0.so',build/'new0.so',build/'original1.so',order]).decode().splitlines();assert len(lines)==72
  for line in lines:
   r,p,i,k,ns,checksum=map(int,line.split());obs.append(dict(process=order,round=r,permutation=p,slot=i,provider=('old','new','independent_c_adapter')[k],elapsed_ns=ns,checksum=checksum))
 assert len({x['checksum'] for x in obs})==1
 times={k:statistics.median(x['elapsed_ns'] for x in obs if x['provider']==k) for k in ('old','new','independent_c_adapter')}
 ratios=[{k:statistics.median(x['elapsed_ns'] for x in obs if x['provider']=='new' and x['process']==p)/statistics.median(x['elapsed_ns'] for x in obs if x['provider']==k and x['process']==p) for k in ('old','independent_c_adapter')} for p in (0,1)]
 (build/'performance.json').write_text(json.dumps(dict(scope='Host ordinary count-predicate same-caller only. C independent adapter predicate, not original Linux helper cost. No kernel/adoption.',calls_per_sample=65536,balanced_all_six_permutations=True,median_ns=times,process_new_over_other_medians=ratios,samples=obs,bench_elf=ident(bench)),indent=2,sort_keys=True)+'\n')
