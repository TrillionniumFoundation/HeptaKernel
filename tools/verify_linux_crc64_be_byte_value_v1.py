#!/usr/bin/env python3
"""Single-octet, ordinary supplied-value generic ECMA polynomial trial."""
import argparse,ctypes as C,hashlib,json,pathlib as P,random,subprocess as S
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(p):
 a=p.read_bytes();return dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(a)}\0'.encode()+a).hexdigest())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
compiler=args.compiler.resolve();assert sha(compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
lock=json.loads((root/'compatibility/native-linux-crc64-be-byte-value-v1-source-lock.json').read_text())
for path,expected in lock['upstream'].items():assert ident(args.upstream/P.Path(path).name)==expected
fixture=root/lock['fixture']['path'];assert ident(fixture)=={k:v for k,v in lock['fixture'].items() if k!='path'}
def extract(t,m,e):
 i=t.index(m);return t[i:t.index(e,i)+len(e)]
a=(args.upstream/'crc64-main.c').read_text();b=(args.upstream/'gen_crc64table.c').read_text()
text=extract(b,'#define CRC64_ECMA182_POLY','\n')+extract(b,'static void generate_crc64_table(','\n}')+'\n'+extract(a,'static inline u64 __maybe_unused\ncrc64_be_generic(','\n}')+'\n'
assert text==fixture.read_text()
cfile=build/'original.c';cfile.write_text('#include <stdint.h>\n#include <stddef.h>\ntypedef uint64_t u64;typedef uint8_t u8;\n#define __maybe_unused\nstatic u64 crc64table[256];\n'+text+'''
void init_table(void){generate_crc64_table(crc64table,CRC64_ECMA182_POLY);}
u64 wrap64(u64 s,u8 x){return crc64_be_generic(s,&x,1);}
''')
def typ(l,name):
 f=getattr(l,name);f.argtypes=[C.c_uint64,C.c_uint8];f.restype=C.c_uint64;return f
profiles=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 out=build/f'original{i}.so';run(['gcc','-shared','-fPIC',*flags,cfile,'-o',out]);l=C.CDLL(str(out));l.init_table();profiles.append(typ(l,'wrap64'))
src=root/'src/linux_crc64_be_byte_value_v1.hepta';raw=src.read_bytes()
def native(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
 l=C.CDLL(str(so));return typ(l,'native_linux_crc64_be_byte_value_v1'),dict(object_sha256=sha(obj),elf_sha256=sha(so),nm=run(['nm','-g','--defined-only',obj]).decode())
native_a,w1=native('cold_a',raw);native_b,w2=native('cold_b',raw);assert w1==w2
poly=(1<<64)|0x42F0E1EBA9EA3693;max64=(1<<64)-1
def model(s,x):
 v=(s^(x<<56))<<8
 for bit in range(71,63,-1):
  if (v>>bit)&1:v^=poly<<(bit-64)
 return v
seeds={0,max64,0xaaaaaaaaaaaaaaaa,0x5555555555555555,0x0101010101010101,0x8080808080808080}
for b in range(64):
 v=1<<b;seeds.update((v,v-1,v+1,max64^v))
rows=[(s,x) for s in sorted(seeds) for x in range(256)]
rng=random.Random(0x64ec182);rows.extend((rng.getrandbits(64),rng.getrandbits(8)) for _ in range(32768))
h=hashlib.sha256();high=0
for s,x in rows:
 y=model(s,x)
 assert all(f(s,x)==y for f in profiles+( [native_a,native_b] ))
 h.update(s.to_bytes(8,'little')+bytes([x])+y.to_bytes(8,'little'))
 high+=bool(s>>63)
mutants={}
for desc,needle,replacement in [('polynomial',b'4823603603198064275',b'4823603603198064273'),('topbit',b'9223372036854775808',b'4611686018427387904'),('octetshift',b'{"value":56}',b'{"value":55}')]:
 changed=raw.replace(needle,replacement,1);assert changed!=raw
 f,w=native(desc,changed);bad=sum(f(s,x)!=model(s,x) for s,x in rows[:4096]);assert bad;mutants[desc]=dict(w,disagreements=bad)
receipt=dict(scope=lock['scope']+'; no buffer API, devices, security decisions, or actual kernel replacement',linux_commit=lock['linux_commit'],compiler_sha256=sha(compiler),source=ident(src),witnesses=[w1,w2],deterministic_boundary_seeds=len(seeds),boundary_crossproduct_rows=len(seeds)*256,random_rows=32768,rows=len(rows),highbit_seed_rows=high,native_calls=2*len(rows),original_c_calls=3*len(rows),original_c_profiles=['O0','O2','O2 UBSan fatal'],independent_model='GF(2) long division of 72-bit dividend',transcript_sha256=h.hexdigest(),mutants=mutants,actual_linux_replacements=0)
print(json.dumps(receipt,indent=2,sort_keys=True))
