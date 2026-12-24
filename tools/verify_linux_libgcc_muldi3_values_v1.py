#!/usr/bin/env python3
"""Ordinary supplied low-64 product; exact original fallback C (no toolchain binding)."""
import argparse,ctypes as C,hashlib,json,pathlib as P,random,subprocess as S,itertools
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);p.add_argument('--qemu-i386',required=True,type=P.Path);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(p):
 a=p.read_bytes();return dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(a)}\0'.encode()+a).hexdigest())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
compiler=args.compiler.resolve();assert sha(compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
qemu=args.qemu_i386.resolve();assert sha(qemu)=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
lock=json.loads((root/'compatibility/native-linux-libgcc-muldi3-values-v1-source-lock.json').read_text())
for path,expected in lock['upstream'].items():assert ident(args.upstream/P.Path(path).name)==expected
fixture=root/lock['fixture']['path'];assert ident(fixture)=={k:v for k,v in lock['fixture'].items() if k!='path'}
def extract(t,m,e):
 i=t.index(m);return t[i:t.index(e,i)+len(e)]
a=(args.upstream/'muldi3.c').read_text();h=(args.upstream/'libgcc.h').read_text()
text=extract(h,'typedef int word_type','\n} DWunion;')+'\n'+extract(a,'#define W_TYPE_SIZE','\nEXPORT_SYMBOL(__muldi3);').removesuffix('\nEXPORT_SYMBOL(__muldi3);')+'\n';assert text==fixture.read_text()
reference='#define __LITTLE_ENDIAN 1\n#define notrace\ntypedef unsigned long long U;\n'+text+'\nU wrap_mul(long long a,long long b){return __muldi3(a,b);}\n'
cfile=build/'original.c';cfile.write_text(reference+'\n_Static_assert(sizeof(word_type)==8 && sizeof(unsigned long)==8,"LP64");\n')
def typ(l,name,args):
 f=getattr(l,name);f.argtypes=args;f.restype=C.c_uint64;return f
profiles=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 so=build/f'original{i}.so';run(['gcc','-shared','-fPIC','-fno-builtin',*flags,cfile,'-o',so]);profiles.append(typ(C.CDLL(str(so)),'wrap_mul',[C.c_int64,C.c_int64]))
src=root/'src/linux_libgcc_muldi3_values_v1.hepta';raw=src.read_bytes()
def native(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);l=C.CDLL(str(so))
 return typ(l,'native_linux_libgcc_muldi3_v1',[C.c_uint64,C.c_uint64]),dict(object_sha256=sha(obj),elf_sha256=sha(so),nm=run(['nm','-g','--defined-only',obj]).decode())
n1,w1=native('cold_a',raw);n2,w2=native('cold_b',raw);assert w1==w2
M=(1<<64)-1;edges={0,M,0x5555555555555555,0xaaaaaaaaaaaaaaaa,0xffffffff00000000,0x00000000ffffffff,0xffff0000ffff0000,0x0000ffff0000ffff}
for bit in range(64):
 v=1<<bit;edges.update((v,v-1,v+1,M^v))
edges=sorted(edges);rng=random.Random(0xd13)
rows=list(itertools.product(edges,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(32768)]
h=hashlib.sha256();selected=[];high_raw=0;wide=0;carry=0
for ix,(a,b) in enumerate(rows):
 y=(a*b)&M;assert all(f(a,b)==y for f in profiles+[n1,n2]),(hex(a),hex(b),hex(y),[hex(f(a,b)) for f in profiles+[n1,n2]])
 h.update(a.to_bytes(8,'little')+b.to_bytes(8,'little')+y.to_bytes(8,'little'));high_raw+=bool((a|b)>>63);wide+=a*b>M;carry+=bool((a&0xffffffff)*(b&0xffffffff)>>32)
 if ix%97==0 or (a in (0,1,M,0xffffffff,1<<63,0xffff0000ffff0000) and b in edges):selected.append((a,b,y))
i386=build/'original32.c';rows_text='\n'.join('{'+','.join(str(v)+'ULL' for v in row)+'},' for row in selected)
target_c=reference+'''
_Static_assert(sizeof(word_type)==4 && sizeof(unsigned long)==4,"ILP32");
struct row{U a,b,y;};static const struct row rows[]={
'''+rows_text+'''
};
void _start(void){unsigned status=0;for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row *p=rows+i;if(wrap_mul(p->a,p->b)!=p->y){status=1;break;}}__asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();}
'''
target=[]
for tag,opt,body in [('O0','-O0',target_c),('O2','-O2',target_c),('wrong_expected','-O2',target_c.replace('!=p->y','!=p->y+1ULL',1))]:
 cp=build/('original32_'+tag+'.c');cp.write_text(body);exe=build/('original32_'+tag);run(['gcc','-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,cp,'-o',exe])
 machine=run(['readelf','-h',exe]).decode();assert 'ELF32' in machine and 'Intel 80386' in machine
 status=S.run([str(qemu),str(exe)]).returncode;assert status==(tag=='wrong_expected');target.append(dict(profile=tag,rows=len(selected) if not status else 0,elf_sha256=sha(exe),exit=status))
mutants={}
for tag,op in [('add','int.add.wrap'),('sub','int.sub.wrap')]:
 altered=raw.replace(b'int.mul.wrap',op.encode(),1);f,w=native(tag,altered);bad=sum(f(a,b)!=a*b&M for a,b in rows[:8192]);assert bad;mutants[tag]=dict(w,disagreements=bad)
# A distinct same-width implementation deliberately ignores upper input halves.
altered=raw.replace(b'  product:u64 = int.mul.wrap(a,b)',b'  mask:u64 = const() {"value":4294967295}\n  al:u64 = bit.and(a,mask)\n  bl:u64 = bit.and(b,mask)\n  product:u64 = int.mul.wrap(al,bl)')
f,w=native('low_halves_only',altered);bad=sum(f(a,b)!=a*b&M for a,b in rows[:8192]);assert bad;mutants['low_halves_only']=dict(w,disagreements=bad)
receipt=dict(scope=lock['scope'],linux_commit=lock['linux_commit'],compiler_sha256=sha(compiler),source=ident(src),witnesses=[w1,w2],boundary_input_count=len(edges),boundary_crossproduct_rows=len(edges)**2,random_rows=32768,rows=len(rows),upper_raw_sign_operand_rows=high_raw,wide_product_rows=wide,low32_product_carry_rows=carry,native_calls=2*len(rows),original_lp64_calls=3*len(rows),original_lp64_profiles=['O0','O2','O2 UBSan fatal'],i386_qemu_sha256=sha(qemu),i386_target_profiles=target,independent_model='arbitrary precision product modulo 2^64',transcript_sha256=h.hexdigest(),mutants=mutants,actual_linux_replacements=0)
print(json.dumps(receipt,indent=2,sort_keys=True))
