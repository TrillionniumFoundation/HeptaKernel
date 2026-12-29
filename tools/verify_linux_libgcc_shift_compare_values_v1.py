#!/usr/bin/env python3
"""Supplied numeric values only: original compiler-helper C, not toolchain adoption."""
import argparse,ctypes as C,hashlib,json,pathlib as P,random,subprocess as S,itertools
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);p.add_argument('--qemu-i386',required=True,type=P.Path);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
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
cfile=build/'original.c';cfile.write_text(reference)
profiles=[[] for _ in range(4)]
def typ(l,name,args,ret=C.c_uint64):
 f=getattr(l,name);f.argtypes=args;f.restype=ret;return f
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=build/f'original{i}.so';run(['gcc','-shared','-fPIC','-fno-builtin',*flags,cfile,'-o',so]);l=C.CDLL(str(so))
 for j,name in enumerate(('wrap_cmp','wrap_l','wrap_a','wrap_r')):profiles[j].append(typ(l,name,[C.c_int64,C.c_int64]))
src=root/'src/linux_libgcc_shift_compare_values_v1.hepta';raw=src.read_bytes()
def native(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);l=C.CDLL(str(so))
 fs=[typ(l,'native_linux_libgcc_cmpdi2_v1',[C.c_int64,C.c_int64]),typ(l,'native_linux_libgcc_ashldi3_v1',[C.c_uint64,C.c_uint64]),typ(l,'native_linux_libgcc_ashrdi3_v1',[C.c_int64,C.c_int64]),typ(l,'native_linux_libgcc_lshrdi3_v1',[C.c_uint64,C.c_uint64]),typ(l,'native_linux_libgcc_shift_count_valid_v1',[C.c_int64],C.c_bool)]
 return fs,dict(object_sha256=sha(obj),elf_sha256=sha(so),nm=run(['nm','-g','--defined-only',obj]).decode())
n1,w1=native('cold_a',raw);n2,w2=native('cold_b',raw);assert w1==w2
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
  y=model(k,a,b);assert all(f(a,b)==y for f in profiles[k]+[n1[k],n2[k]]),(k,a,b,y,[f(a,b) for f in profiles[k]+[n1[k],n2[k]]])
  h.update(bytes([k])+a.to_bytes(8,'little')+b.to_bytes(8,'little')+y.to_bytes(8,'little'))
  if ix%113==0 or (k and a in (0,1,M,1<<63)):selected.append((k,a,b,y))
 rows_by_kind.append(len(rows))
valid=list(range(-128,129))+[-2**63,-2**31,2**31-1,2**63-1]
for v in valid:assert n1[4](v)==n2[4](v)==(0<=v<=63)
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
mutants={}
for desc,needle,replacement,k,rows in [
 ('cmp_order',b'compare.lt(a,b)',b'compare.lt(b,a)',0,cmprows[:8192]),
 ('lshift_direction',b'int.shl.checked(a,count)',b'int.shr.checked(a,count)',1,shiftrows[:8192]),
 ('arithmetic_as_logical',b'res:i64 = int.shr.checked(a,count)',b'bits:u64 = int.cast(a) {"mode":"wrap"}\n  ucount:u64 = int.cast(count) {"mode":"wrap"}\n  ur:u64 = int.shr.checked(bits,ucount)\n  res:i64 = int.cast(ur) {"mode":"wrap"}',2,[(M,v) for v in range(64)]),
 ('count_bound',b'{"value":63}',b'{"value":62}',4,valid)]:
 altered=raw.replace(needle,replacement,1);assert altered!=raw
 fs,w=native(desc,altered)
 bad=sum(fs[k](v)!=(0<=v<=63) for v in rows) if k==4 else sum(fs[k](a,b)!=model(k,a,b) for a,b in rows)
 assert bad;mutants[desc]=dict(w,disagreements=bad)
receipt=dict(scope=lock['scope']+'; ordinary supplied scalar only, no toolchain or actual Linux adoption',linux_commit=lock['linux_commit'],compiler_sha256=sha(compiler),source=ident(src),witnesses=[w1,w2],rows_by_kind=rows_by_kind,native_defined_calls=2*sum(rows_by_kind),original_lp64_calls=3*sum(rows_by_kind),original_lp64_profiles=['O0','O2','O2 UBSan fatal'],i386_target_profiles=target,i386_qemu_sha256=sha(qemu),i386_wrong_expected_exit=bad_status,validity_rows=len(valid),validity_invalid_rows=sum(not 0<=v<=63 for v in valid),original_outside_domain_calls=0,independent_model='Python signed ordering, modulo 2^64 multiply-by-2^b, floor division for signed arithmetic shift',transcript_sha256=h.hexdigest(),mutants=mutants,actual_linux_replacements=0)
print(json.dumps(receipt,indent=2,sort_keys=True))
