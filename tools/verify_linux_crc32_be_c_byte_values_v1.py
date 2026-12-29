#!/usr/bin/env python3
"""Pure supplied scalar byte arithmetic: two new generic polynomials only."""
import argparse,ctypes as C,hashlib,json,pathlib as P,random,subprocess as S
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(p):
 a=p.read_bytes();return dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(a)}\0'.encode()+a).hexdigest())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
compiler=args.compiler.resolve();assert sha(compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
lock=json.loads((root/'compatibility/native-linux-crc32-be-c-byte-values-v1-source-lock.json').read_text())
for path,expected in lock['upstream'].items():assert ident(args.upstream/P.Path(path).name)==expected
fixture=root/lock['fixture']['path'];assert ident(fixture)=={k:v for k,v in lock['fixture'].items() if k!='path'}
def extract(t,m,e):
 i=t.index(m);return t[i:t.index(e,i)+len(e)]
a=(args.upstream/'crc32-main.c').read_text();b=(args.upstream/'gen_crc32table.c').read_text();c=(args.upstream/'crc32poly.h').read_text()
text=''.join(extract(c,m,'\n') for m in ['#define CRC32_POLY_BE','#define CRC32C_POLY_LE'])+''.join(extract(b,m,'\n}')+'\n' for m in ['static void crc32init_le_generic(','static void crc32cinit_le(','static void crc32init_be('])+''.join(extract(a,'static inline u32 __maybe_unused\n'+m,'\n}')+'\n' for m in ['crc32_be_base(','crc32c_base('])
assert text==fixture.read_text()
cfile=build/'original.c';cfile.write_text('#include <stdint.h>\n#include <stddef.h>\ntypedef uint32_t u32;typedef uint8_t u8;\n#define __maybe_unused\nstatic u32 crc32table_be[256],crc32ctable_le[256];\n'+text+'''
void init_tables(void){crc32init_be();crc32cinit_le();}
u32 wrap_be(u32 s,u8 x){return crc32_be_base(s,&x,1);}
u32 wrap_c(u32 s,u8 x){return crc32c_base(s,&x,1);}
''')
def typ(l,name):
 f=getattr(l,name);f.argtypes=[C.c_uint32,C.c_uint8];f.restype=C.c_uint32;return f
profiles=[[],[]]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 out=build/f'original{i}.so';run(['gcc','-shared','-fPIC',*flags,cfile,'-o',out]);l=C.CDLL(str(out));l.init_tables()
 for j,name in enumerate(('wrap_be','wrap_c')):profiles[j].append(typ(l,name))
src=root/'src/linux_crc32_be_c_byte_values_v1.hepta';raw=src.read_bytes()
def native(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);l=C.CDLL(str(so))
 return [typ(l,name) for name in ('native_linux_crc32_be_byte_value_v1','native_linux_crc32c_byte_value_v1')],dict(object_sha256=sha(obj),elf_sha256=sha(so),nm=run(['nm','-g','--defined-only',obj]).decode())
n1,w1=native('cold_a',raw);n2,w2=native('cold_b',raw);assert w1==w2
def rev(v,n):return int(f'{v:0{n}b}'[::-1],2)
def rem(s,x,poly):
 v=(s^(x<<24))<<8;poly|=1<<32
 for bit in range(39,31,-1):
  if v&(1<<bit):v^=poly<<(bit-32)
 return v
def model(s,x,k):
 return rem(s,x,0x04c11db7) if k==0 else rev(rem(rev(s,32),rev(x,8),0x1edc6f41),32)
max32=(1<<32)-1;seeds={0,max32,0xaaaaaaaa,0x55555555,0x01010101,0x80808080}
for bit in range(32):
 v=1<<bit;seeds.update((v,v-1,v+1,max32^v))
rows=[(s,x) for s in sorted(seeds) for x in range(256)]
rng=random.Random(0x32bc);rows.extend((rng.getrandbits(32),rng.getrandbits(8)) for _ in range(32768))
h=hashlib.sha256()
for s,x in rows:
 for k in range(2):
  y=model(s,x,k);assert all(f(s,x)==y for f in profiles[k]+[n1[k],n2[k]])
  h.update(s.to_bytes(4,'little')+bytes([x,k])+y.to_bytes(4,'little'))
mutants={}
for desc,needle,replacement,k in [('ieee_poly',b'79764919',b'79764917',0),('castagnoli_poly',b'2197175160',b'2197175161',1),('ieee_top',b'2147483648',b'1073741824',0)]:
 altered=raw.replace(needle,replacement,1);assert altered!=raw
 fs,w=native(desc,altered);bad=sum(fs[k](s,x)!=model(s,x,k) for s,x in rows[:4096]);assert bad;mutants[desc]=dict(w,disagreements=bad)
receipt=dict(scope=lock['scope']+'; not actual devices/security decisions/kernel replacement',linux_commit=lock['linux_commit'],compiler_sha256=sha(compiler),source=ident(src),witnesses=[w1,w2],boundary_seeds=len(seeds),boundary_rows_per_algorithm=len(seeds)*256,random_rows_per_algorithm=32768,rows_per_algorithm=len(rows),algorithms=2,highbit_seed_rows_per_algorithm=sum(bool(s>>31) for s,x in rows),native_calls=4*len(rows),original_c_calls=6*len(rows),original_c_profiles=['O0','O2','O2 UBSan fatal'],independent_model='GF(2) long division 40-bit dividend and reflected Castagnoli bit reversal',transcript_sha256=h.hexdigest(),mutants=mutants,actual_linux_replacements=0)
print(json.dumps(receipt,indent=2,sort_keys=True))
