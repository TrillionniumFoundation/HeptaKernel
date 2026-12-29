#!/usr/bin/env python3
"""Pure supplied-byte arithmetic trial; no actual buffer API or kernel calls."""
import argparse, ctypes as C, hashlib, json, os, pathlib as P, re, subprocess as S, importlib.util, statistics
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);p.add_argument("--prior",required=True,type=P.Path);p.add_argument("--analyzer",required=True,type=P.Path);args=p.parse_args()
pub=P.Path(__file__).resolve().parents[1];root=args.prior.resolve();build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(p):
 a=p.read_bytes();return dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(a)}\0'.encode()+a).hexdigest())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
compiler=args.compiler.resolve();assert sha(compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
assert sha(args.analyzer)=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
spec=importlib.util.spec_from_file_location("strict",args.analyzer); dec=importlib.util.module_from_spec(spec);spec.loader.exec_module(dec)
dec.NAMES={'native_linux_crc7_be_byte_value_v1','native_linux_crc8_msb_byte_value_v1','native_linux_crc8_lsb_byte_value_v1'}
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
new=pub/'src/linux_crc7_closed_v2.hepta'; nr=new.read_bytes()
assert sha(src)=='fb7cab08e09a55c9fb887094ea9b404ff7b2fee8ffddaf1e5b13d21f20d9e8e3' and sha(new)=='5cdb5d07b9b0e60ec4d752c42ee0a38398c3a0e2cf23eabf5de59baf1dc90ce5'
needle=b'fn native_linux_crc8_msb'
assert raw[raw.index(needle):]==nr[nr.index(needle):]
old_receipt=root/'validation/native-linux-crc78-byte-values-v1-20261224/receipt.json'
assert sha(old_receipt)=='9f1b5df435a659c50558a8ac18b1070d8cab8c13668f635cdc31efebdda08581'
def native_build(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
 assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so])
 st=dec.analyze(so,3);assert st['engineering_pass']==3 and st['engineering_hold']==0
 return so,dict(object_sha256=sha(obj),elf_sha256=sha(so),nm=run(['nm','-g','--defined-only',obj]).decode(),static=st)
def native(tag,data):
 so,meta=native_build(tag,data);return C.CDLL(str(so)),meta['object_sha256'],meta['elf_sha256'],meta['nm']
# Full original 3-export graph on each variant, both cold, before any HIA call.
libs=[]; witnesses=[];paths=[]
for tag,data,expected in [('old',raw,'69e37ee7300508723d26702847a77ff6b248442e0a21a0bbf89ccd359364a922'),('closed',nr,'5f17a70464a85ba6af8e6a5bd5c9d91fe344565a8416b1e5907e471d7494b62e')]:
 pair=[]
 for i in range(2):
  so,meta=native_build(tag+str(i),data);assert meta['object_sha256']==expected;pair.append(meta);paths.append(so)
 assert pair[0]==pair[1];witnesses.append(dict(variant=tag,builds=pair))
fixture=pub/'tests/fixtures/linux_crc7_closed_v2'
guard=build/'guard';run(['cc','-O2','-pthread',fixture/'guard.c','-ldl','-o',guard])
guards=[]
for so in paths:
 g=json.loads(run([guard,so]));assert g==dict(status='PASS',calls=768,actual_guard_faults=2,stack_bytes=16384,reserve_bytes=4096);guards.append(dict(variant=so.stem,**g));libs.append(C.CDLL(str(so)))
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
  a=((s^x)<<1)^((s^x)<<4);h=a>>8;assert ((a^(h<<1)^(h<<4))&255)==expect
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
assert transcript.hexdigest()==json.loads(old_receipt.read_text())['transcript_sha256'] and (count7,count8)==(65536,262144)
so,meta=native_build('wrong_closed',nr.replace(b'h4:u64 = int.shl.checked(h,four)',b'h4:u64 = int.shl.checked(h,one)'));wrong=typ(C.CDLL(str(so)),'native_linux_crc7_be_byte_value_v1',2)
diff=sum(wrong(0,b)!=rem(b,18) for b in range(256));assert diff==240
dupe=build/'duplicate.so';q=S.run(['ld','-shared','--no-undefined','-o',str(dupe),str(build/'old0.o'),str(build/'closed0.o')],capture_output=True);assert q.returncode and not dupe.exists() and b'multiple definition' in q.stderr
receipt=dict(guards=guards,new_source=ident(new),old_receipt=ident(old_receipt),fixed_abstract_remainder_identity_all_256=True,wrong_closed=meta,wrong_closed_differences=diff,duplicate_link_refusal=q.returncode,actual_original_c_object_profiles=[ident(build/f'original{i}.so') for i in range(3)],scope='ordinary single-byte noncryptographic arithmetic only; no actual buffer API or system state; full-kernel replacement HOLD',linux_commit=lock['linux_commit'],compiler_sha256=sha(compiler),source=ident(src),witnesses=witnesses,crc7_raw_seed_octet_rows=count7,crc8_polynomial_index_seed_order_rows=count8,crc8_nonzero_seed_rows=alt8,native_calls=4*(count7+count8),original_c_calls=3*(count7+count8),original_c_profiles=['O0','O2','O2 UBSan fatal'],independent_model='GF(2) polynomial long division, bit reversal for reflected CRC8',transcript_sha256=transcript.hexdigest(),mutants=mutants,actual_linux_replacements=0)
print(json.dumps(receipt,sort_keys=True,indent=2))
bench=build/'bench';run(['cc','-O2',fixture/'bench.c','-ldl','-o',bench]);obs=[]
for order in (0,1):
 lines=run([bench,build/'old0.so',build/'closed0.so',build/'original1.so',order]).decode().splitlines();assert len(lines)==72
 for line in lines:
  r,p,i,k,ns,checksum=map(int,line.split());obs.append(dict(process=order,round=r,permutation=p,slot=i,provider=('old','closed','original_c')[k],elapsed_ns=ns,checksum=checksum))
assert len({x['checksum'] for x in obs})==1
ratio=[{k:statistics.median(x['elapsed_ns'] for x in obs if x['provider']=='closed' and x['process']==p)/statistics.median(x['elapsed_ns'] for x in obs if x['provider']==k and x['process']==p) for k in ('old','original_c')} for p in (0,1)]
(build/'performance.json').write_text(json.dumps(dict(scope='same ordinary CRC7 scalar caller; NOT actual kernel or security or device',calls_per_sample=65536,ratios=ratio,samples=obs),indent=2,sort_keys=True)+'\n')

