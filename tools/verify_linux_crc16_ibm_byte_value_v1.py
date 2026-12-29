#!/usr/bin/env python3
"""Generic 0x8005 polynomial single supplied numeric byte."""
import argparse,ctypes as C,hashlib,json,pathlib as P,random,subprocess as S
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(p):
 a=p.read_bytes();return dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(a)}\0'.encode()+a).hexdigest())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
compiler=args.compiler.resolve();assert sha(compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
lock=json.loads((root/'compatibility/native-linux-crc16-ibm-byte-value-v1-source-lock.json').read_text())
for path,expected in lock['upstream'].items():assert ident(args.upstream/P.Path(path).name)==expected
fixture=root/lock['fixture']['path'];assert ident(fixture)=={k:v for k,v in lock['fixture'].items() if k!='path'}
def extract(t,m,e):
 i=t.index(m);return t[i:t.index(e,i)+len(e)]
a=(args.upstream/'crc16.c').read_text()
text=extract(a,'static const u16 crc16_table','\n};')+'\n'+extract(a,'u16 crc16(','\n}')+'\n';assert text==fixture.read_text()
cfile=build/'original.c';cfile.write_text('#include <stdint.h>\n#include <stddef.h>\ntypedef uint16_t u16;typedef uint8_t u8;\n'+text+'\nu16 wrap16(u16 s,u8 x){return crc16(s,&x,1);}\n')
def typ(l,name):
 f=getattr(l,name);f.argtypes=[C.c_uint16,C.c_uint8];f.restype=C.c_uint16;return f
profiles=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 out=build/f'original{i}.so';run(['gcc','-shared','-fPIC',*flags,cfile,'-o',out]);profiles.append(typ(C.CDLL(str(out)),'wrap16'))
src=root/'src/linux_crc16_ibm_byte_value_v1.hepta';raw=src.read_bytes()
def native(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
 return typ(C.CDLL(str(so)),'native_linux_crc16_ibm_byte_value_v1'),dict(object_sha256=sha(obj),elf_sha256=sha(so),nm=run(['nm','-g','--defined-only',obj]).decode())
n1,w1=native('cold_a',raw);n2,w2=native('cold_b',raw);assert w1==w2
def rev(v,n):return int(f'{v:0{n}b}'[::-1],2)
def model(s,x):
 v=(rev(s,16)^(rev(x,8)<<8))<<8
 for bit in range(23,15,-1):
  if v&(1<<bit):v^=0x18005<<(bit-16)
 return rev(v,16)
max16=65535;seeds={0,max16,0xaaaa,0x5555,0x0101,0x8080}
for bit in range(16):
 v=1<<bit;seeds.update((v,v-1,v+1,max16^v))
rows=[(s,x) for s in sorted(seeds) for x in range(256)]
rows.extend((s,((s>>8)^s^0xa5)&255) for s in range(65536))
rng=random.Random(0x8005);rows.extend((rng.getrandbits(16),rng.getrandbits(8)) for _ in range(32768))
h=hashlib.sha256()
for s,x in rows:
 y=model(s,x);assert all(f(s,x)==y for f in profiles+[n1,n2])
 h.update(s.to_bytes(2,'little')+bytes([x])+y.to_bytes(2,'little'))
mutants={}
for desc,needle,replacement in [('poly',b'40961',b'40963'),('input',b'bit.xor(s,b)',b'bit.or(s,b)'),('direction',b'int.shr.checked(sv,one)',b'int.shl.checked(sv,one)')]:
 altered=raw.replace(needle,replacement,1);assert altered!=raw
 f,w=native(desc,altered);bad=sum(f(s,x)!=model(s,x) for s,x in rows[:8192]);assert bad;mutants[desc]=dict(w,disagreements=bad)
receipt=dict(scope=lock['scope']+'; only abstract values; actual Linux replacement HOLD',linux_commit=lock['linux_commit'],compiler_sha256=sha(compiler),source=ident(src),witnesses=[w1,w2],boundary_seeds=len(seeds),boundary_crossproduct_rows=len(seeds)*256,all_raw_seeds_one_varying_octet_rows=65536,random_rows=32768,rows=len(rows),highbit_seed_rows=sum(bool(s>>15) for s,x in rows),native_calls=2*len(rows),original_c_calls=3*len(rows),original_c_profiles=['O0','O2','O2 UBSan fatal'],independent_model='GF(2) long division of reflected 24-bit dividend',transcript_sha256=h.hexdigest(),mutants=mutants,actual_linux_replacements=0)
print(json.dumps(receipt,indent=2,sort_keys=True))
