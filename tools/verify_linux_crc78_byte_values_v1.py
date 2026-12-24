#!/usr/bin/env python3
"""Pure supplied-byte arithmetic trial; no actual buffer API or kernel calls."""
import argparse, ctypes as C, hashlib, json, os, pathlib as P, re, subprocess as S
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(p):
 a=p.read_bytes();return dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(a)}\0'.encode()+a).hexdigest())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
compiler=args.compiler.resolve();assert sha(compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
lock=json.loads((root/'compatibility/native-linux-crc78-byte-values-v1-source-lock.json').read_text())
for path,expected in lock['upstream'].items():assert ident(args.upstream/P.Path(path).name)==expected
fixture=root/lock['fixture']['path'];assert ident(fixture)=={k:v for k,v in lock['fixture'].items() if k!='path'}
def extract(t,marker,end):
 i=t.index(marker);return t[i:t.index(end,i)+len(end)]
a=(args.upstream/'crc7.c').read_text(); b=(args.upstream/'crc8.c').read_text()
text=extract(a,'static const u8 crc7_be_syndrome_table','\n};')+'\n'+extract(a,'u8 crc7_be(','\n}')+'\n'+''.join(extract(b,m,'\n}')+'\n' for m in ['void crc8_populate_msb(','void crc8_populate_lsb(','u8 crc8('])
assert fixture.read_text()==text
cfile=build/'original.c';cfile.write_text('#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;\n#define CRC8_TABLE_SIZE 256\n'+text+'''
u8 wrap7(u8 s,u8 x){ return crc7_be(s,&x,1); }
void tables(u8 p,u8 *a,u8 *b){crc8_populate_msb(a,p);crc8_populate_lsb(b,p);}
u8 wrap8(const u8 *table,u8 s,u8 x){return crc8(table,&x,1,s);}
''')
profiles=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 out=build/f'original{i}.so';run(['gcc','-shared','-fPIC',*flags,cfile,'-o',out]);profiles.append(C.CDLL(str(out)))
src=root/'src/linux_crc78_byte_values_v1.hepta';raw=src.read_bytes()
def native(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
 return C.CDLL(str(so)),sha(obj),sha(so),run(['nm','-g','--defined-only',obj]).decode()
libs=[]; witnesses=[]
for tag in ('cold_a','cold_b'):
 l,o,s,n=native(tag,raw);libs.append(l);witnesses.append(dict(object_sha256=o,elf_sha256=s,nm=n))
assert witnesses[0]==witnesses[1]
u8=C.c_uint8; T=u8*256
def typ(l,name,n):
 f=getattr(l,name);f.argtypes=[u8]*n;f.restype=u8;return f
n7=[typ(l,'native_linux_crc7_be_byte_value_v1',2) for l in libs]
n8=[[typ(l,'native_linux_crc8_'+k+'_byte_value_v1',3) for l in libs] for k in ('msb','lsb')]
for l in profiles:
 l.wrap7.argtypes=[u8,u8];l.wrap7.restype=u8;l.tables.argtypes=[u8,C.POINTER(u8),C.POINTER(u8)];l.wrap8.argtypes=[C.POINTER(u8),u8,u8];l.wrap8.restype=u8
def rem(index,p):
 v=index<<8
 for i in range(15,7,-1):
  if v&(1<<i):v^=(256|p)<<(i-8)
 return v
rev=lambda x:int(f'{x:08b}'[::-1],2)
transcript=hashlib.sha256();count7=0;count8=0;alt8=0
for s in range(256):
 for x in range(256):
  expect=rem(s^x,18)
  assert not expect&1
  assert all(l.wrap7(s,x)==expect for l in profiles)
  assert all(f(s,x)==expect for f in n7)
  transcript.update(bytes([s,x,expect]));count7+=1
for p in range(256):
 ts=[]
 for l in profiles:
  a,b=T(),T();l.tables(p,a,b);ts.append((a,b))
 for ix in range(256):
  for order in range(2):
   expect=rem(ix,p) if order==0 else rev(rem(rev(ix),rev(p)))
   # Every polynomial/index plus distinct nonzero supplied seed per index.
   for seed in (0,(p*17+ix*31)&255):
    x=ix^seed
    for l,t in zip(profiles,ts):assert l.wrap8(t[order],seed,x)==expect
    assert all(f(seed,x,p)==expect for f in n8[order])
    transcript.update(bytes([p,ix,order,seed,expect]));count8+=1
    alt8+=bool(seed)
mutants={}
for desc,needle,replacement,name,n,args0 in [
 ('crc7_polynomial',b'{"value":18}',b'{"value":20}','native_linux_crc7_be_byte_value_v1',2,(0,1)),
 ('crc8_msb_top',b'{"value":128}',b'{"value":64}','native_linux_crc8_msb_byte_value_v1',3,(0,128,7)),
 ('crc8_lsb_top',b'{"value":1}\n  mask:u64',b'{"value":2}\n  mask:u64','native_linux_crc8_lsb_byte_value_v1',3,(0,1,0x8c))]:
 if desc=='crc8_msb_top':
  start=raw.index(b'fn native_linux_crc8_msb'); altered=raw[:start]+raw[start:].replace(needle,replacement,1)
 elif desc=='crc8_lsb_top':
  start=raw.index(b'fn native_linux_crc8_lsb');altered=raw[:start]+raw[start:].replace(needle,replacement,1)
 else:altered=raw.replace(needle,replacement,1)
 assert altered!=raw
 l,o,s,nm=native(desc,altered);f=typ(l,name,n);ref=typ(libs[0],name,n)
 discrepancies=0
 for x in range(256):
  args1=(0,x) if n==2 else (0,x,args0[-1])
  discrepancies+=f(*args1)!=ref(*args1)
 assert discrepancies
 mutants[desc]=dict(object_sha256=o,discrepancies=discrepancies)
receipt=dict(scope='ordinary single-byte noncryptographic arithmetic only; no actual buffer API or system state; full-kernel replacement HOLD',linux_commit=lock['linux_commit'],compiler_sha256=sha(compiler),source=ident(src),witnesses=witnesses,crc7_raw_seed_octet_rows=count7,crc8_polynomial_index_seed_order_rows=count8,crc8_nonzero_seed_rows=alt8,native_calls=2*(count7+count8),original_c_calls=3*(count7+count8),original_c_profiles=['O0','O2','O2 UBSan fatal'],independent_model='GF(2) polynomial long division, bit reversal for reflected CRC8',transcript_sha256=transcript.hexdigest(),mutants=mutants,actual_linux_replacements=0)
print(json.dumps(receipt,sort_keys=True,indent=2))
