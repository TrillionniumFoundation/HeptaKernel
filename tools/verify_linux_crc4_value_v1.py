#!/usr/bin/env python3
"""Pure abstract CRC4 values; never call original outside defined shift/index domain."""
import argparse,ctypes as C,hashlib,json,pathlib as P,random,subprocess as S
p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=P.Path);p.add_argument('--build',required=True,type=P.Path);p.add_argument('--upstream',required=True,type=P.Path);args=p.parse_args()
root=P.Path(__file__).resolve().parents[1];build=args.build.resolve();build.mkdir(parents=True,exist_ok=False)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def ident(p):
 a=p.read_bytes();return dict(bytes=len(a),sha256=hashlib.sha256(a).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(a)}\0'.encode()+a).hexdigest())
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
compiler=args.compiler.resolve();assert sha(compiler)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
lock=json.loads((root/'compatibility/native-linux-crc4-value-v1-source-lock.json').read_text())
for path,expected in lock['upstream'].items():assert ident(args.upstream/P.Path(path).name)==expected
fixture=root/lock['fixture']['path'];assert ident(fixture)=={k:v for k,v in lock['fixture'].items() if k!='path'}
def extract(t,m,e):
 i=t.index(m);return t[i:t.index(e,i)+len(e)]
a=(args.upstream/'crc4.c').read_text()
text=extract(a,'static const uint8_t crc4_tab[]','\n};')+'\n'+extract(a,'uint8_t crc4(','\n}')+'\n'
assert text==fixture.read_text()
cfile=build/'original.c';cfile.write_text('#include <stdint.h>\n'+text)
def typ(l,name,ret):
 f=getattr(l,name);f.argtypes=[C.c_uint8,C.c_uint64,C.c_int32];f.restype=ret;return f
profiles=[]
for i,flags in enumerate([['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=all']]):
 out=build/f'original{i}.so';run(['gcc','-shared','-fPIC',*flags,cfile,'-o',out]);profiles.append(typ(C.CDLL(str(out)),'crc4',C.c_uint8))
src=root/'src/linux_crc4_value_v1.hepta';raw=src.read_bytes()
def native(tag,data):
 obj=build/(tag+'.o');so=build/(tag+'.so');obj.write_bytes(run([compiler],input=data,env={'PATH':''}));run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
 return typ(C.CDLL(str(so)),'native_linux_crc4_checked_value_v1',C.c_uint64),dict(object_sha256=sha(obj),elf_sha256=sha(so),nm=run(['nm','-g','--defined-only',obj]).decode())
n1,w1=native('cold_a',raw);n2,w2=native('cold_b',raw);assert w1==w2
def model(s,x,n):
 if n==0:return s
 rounded=(n+3)&~3
 v=(s<<rounded)^((x&((1<<n)-1))<<4)
 for b in range(rounded+3,3,-1):
  if v&(1<<b):v^=0x17<<(b-4)
 return v
max64=(1<<64)-1;rng=random.Random(0x4c04)
rows=[(s,x,0) for s in range(256) for x in (0,1,max64,1<<63)]
for n in range(1,64):
 mask=(1<<n)-1
 vals={0,1,mask,mask-1,1<<(n-1),1<<n,max64,0xaaaaaaaaaaaaaaaa,0x5555555555555555}
 vals.update((1<<b) for b in range(64))
 vals.update((max64^(1<<b)) for b in range(64))
 rows.extend((s,x,n) for s in range(16) for x in sorted(vals))
 rows.extend((rng.randrange(16),rng.getrandbits(64),n) for _ in range(256))
h=hashlib.sha256();ignored=0;zeros=0
for s,x,n in rows:
 y=model(s,x,n);assert all(f(s,x,n)==y for f in profiles+[n1,n2]),(s,x,n,y,[f(s,x,n) for f in profiles+[n1,n2]])
 h.update(bytes([s,n,y])+x.to_bytes(8,'little'));ignored+=bool(x>>n);zeros+=n==0
invalid=[(s,x,n) for s in (0,15,16,127,255) for x in (0,max64) for n in (-2147483648,-64,-1,64,65,2147483647)]
invalid += [(s,x,n) for s in (16,17,128,255) for x in (0,max64) for n in range(1,64)]
for row in invalid: assert n1(*row)==256 and n2(*row)==256
mutants={}
for desc,needle,replacement in [('poly',b'tpoly:u64 = const() {"value":7}',b'tpoly:u64 = const() {"value":3}'),('align',b'three:u64 = const() {"value":3}',b'three:u64 = const() {"value":4}'),('refusal',b'{"value":256}',b'{"value":257}')]:
 changed=raw.replace(needle,replacement,1);assert changed!=raw
 f,w=native(desc,changed)
 if desc=='refusal':bad=sum(f(*row)!=256 for row in invalid)
 else:bad=sum(f(*row)!=model(*row) for row in rows[1024:1024+12000])
 assert bad;mutants[desc]=dict(w,disagreements=bad)
receipt=dict(scope=lock['scope']+'; no actual devices or buffer API; full Linux HOLD',linux_commit=lock['linux_commit'],compiler_sha256=sha(compiler),source=ident(src),witnesses=[w1,w2],defined_rows=len(rows),zero_width_raw_seed_rows=zeros,ignored_highbits_rows=ignored,undefined_domain_rejected_rows=len(invalid),native_defined_calls=2*len(rows),native_rejected_calls=2*len(invalid),original_c_defined_calls=3*len(rows),original_c_profiles=['O0','O2','O2 UBSan fatal'],independent_model='GF(2) long division of padded abstract integer',transcript_sha256=h.hexdigest(),mutants=mutants,actual_linux_replacements=0)
print(json.dumps(receipt,indent=2,sort_keys=True))
