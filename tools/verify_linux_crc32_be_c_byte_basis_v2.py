#!/usr/bin/env python3
"""Exact original generic BE/CRC32C u32/u8 scalar value replay and GF(2) alternative."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,random,struct,subprocess as S,sys,statistics
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/linux_crc32_be_c_byte_basis_v2"
NAMES=("native_linux_crc32_be_byte_value_v1","native_linux_crc32c_byte_value_v1");MASK=(1<<32)-1
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
OLD_SRC="b547a847a704a09c8fdb4675447080e72e2f4dba8eb228b29ac66db2dad15a49";OLD_OBJ="886ed74a92d549299003f3dbff20ec8b414097150485d741ec4575bc6a9b42cc"
NEW_SRC="bf9f5bc76c3392ed79ed2a70a5e06527bd27fcec093b7a30f0753325846c2a5f";NEW_OBJ="64a455a9d59a0f919bf1067a34c5fadbd37536b670132146958bba79a0aa0d46"
OLD_REC="e0a606ab92e4f18095fde37cebd1da2c8b708c5f67da06f02beae81bf8dea397";LOCK="2e72246dc0f924cf29ed2d0147a284b152a3e2516a98f3a2117b02154935b166"
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {"bytes":len(b),"sha256":sha(b),"git_blob_sha1":H.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()}
def run(*a,**kw):
 p=S.run([str(x) for x in a],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((a,p.returncode,p.stderr.decode(errors="replace")))
 return p.stdout
def rev(v,n):return int(f'{v:0{n}b}'[::-1],2)
def rem(s,x,poly):
 v=(s^(x<<24))<<8;poly|=1<<32
 for bit in range(39,31,-1):
  if v&(1<<bit):v^=poly<<(bit-32)
 return v
def model(s,x,k):return rem(s,x,0x04c11db7) if k==0 else rev(rem(rev(s,32),rev(x,8),0x1edc6f41),32)
def recurrence(s,x,k):
 if k==0:
  v=s^(x<<24)
  for _ in range(8):v=((v<<1)&MASK)^(0x04c11db7 if v>>31 else 0)
 else:
  v=s^x
  for _ in range(8):v=(v>>1)^(0x82f63b78 if v&1 else 0)
 return v
def typ(l,n):
 f=getattr(l,n);f.argtypes=[C.c_uint32,C.c_uint8];f.restype=C.c_uint32;return f
def oracle(prior,up):
 lock=prior/"compatibility/native-linux-crc32-be-c-byte-values-v1-source-lock.json";assert sha(lock.read_bytes())==LOCK
 q=json.loads(lock.read_text());assert q["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
 files={}
 for path,exp in q["upstream"].items():
  raw=(up/path).read_bytes();assert ident(raw)==exp;files[Path(path).name]=raw.decode()
 fi=(prior/q["fixture"]["path"]).read_bytes();assert ident(fi)=={k:v for k,v in q["fixture"].items() if k!="path"}
 def extract(t,m,e):i=t.index(m);return t[i:t.index(e,i)+len(e)]
 a,b,c=[files[x] for x in ("crc32-main.c","gen_crc32table.c","crc32poly.h")]
 text=''.join(extract(c,m,'\n') for m in ['#define CRC32_POLY_BE','#define CRC32C_POLY_LE'])+''.join(extract(b,m,'\n}')+'\n' for m in ['static void crc32init_le_generic(','static void crc32cinit_le(','static void crc32init_be('])+''.join(extract(a,'static inline u32 __maybe_unused\n'+m,'\n}')+'\n' for m in ['crc32_be_base(','crc32c_base('])
 assert text.encode()==fi
 code=('#include <stdint.h>\n#include <stddef.h>\ntypedef uint32_t u32;typedef uint8_t u8;\n#define __maybe_unused\nstatic u32 crc32table_be[256],crc32ctable_le[256];\n'+text+'''
void init_tables(void){crc32init_be();crc32cinit_le();}
u32 wrap_be(u32 s,u8 x){return crc32_be_base(s,&x,1);}
u32 wrap_c(u32 s,u8 x){return crc32c_base(s,&x,1);}
u32 table_be(u8 x){return crc32table_be[x];}
u32 table_c(u8 x){return crc32ctable_le[x];}
''').encode()
 return code,q
def main():
 p=argparse.ArgumentParser()
 for k in ("compiler","stack-decoder","prior","upstream","build"):p.add_argument("--"+k,type=Path,required=True)
 p.add_argument("--benchmark",action="store_true");a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.stack_decoder.read_bytes())==DEC
 old=a.prior/"src/linux_crc32_be_c_byte_values_v1.hepta";new=R/"src/linux_crc32_be_c_byte_basis_v2.hepta";rec=a.prior/"validation/native-linux-crc32-be-c-byte-values-v1-20261224/receipt.json"
 assert ident(old.read_bytes())["git_blob_sha1"]=="186471a1e6a7a863a354871e8baa240952ee92b9" and sha(old.read_bytes())==OLD_SRC
 assert ident(rec.read_bytes())["git_blob_sha1"]=="d5f2f0182453a376f24831aaa426abcd93939048" and sha(rec.read_bytes())==OLD_REC
 prior=json.loads(rec.read_text())
 assert sha(new.read_bytes())==NEW_SRC;run(sys.executable,R/"tools/author_linux_crc32_be_c_byte_basis_v2.py","--check")
 spec=importlib.util.spec_from_file_location("strict",a.stack_decoder);dec=importlib.util.module_from_spec(spec);spec.loader.exec_module(dec);dec.NAMES=set(NAMES)
 algorithms=("be","c");guards={};guard_reports=[];providers={};stack={};native=[[],[]]
 for k,name in enumerate(algorithms):
  gp=d/f"guard_{name}";run("cc","-O2","-pthread",*(["-DCRC_BE"] if k==0 else []),F/"guard.c","-ldl","-o",gp);guards[name]=gp
 for name,src,objsha in (("old",old,OLD_OBJ),("basis",new,NEW_OBJ)):
  ds=[];st=[]
  for cold in (0,1):
   o=d/f"{name}{cold}.o";o.write_bytes(run(a.compiler,input=src.read_bytes(),env={"PATH":""}));assert sha(o.read_bytes())==objsha
   so=d/f"{name}{cold}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o);assert not run("nm","-u",so).strip()
   assert sorted(line.split()[-1] for line in run("nm","-D","--defined-only",so).decode().splitlines())==sorted(NAMES)
   assert b"There are no relocations" in run("readelf","-Wr",so)
   st.append(dec.analyze(so,2));assert st[-1]["engineering_pass"]==2 and st[-1]["engineering_hold"]==0
   lib=C.CDLL(str(so));ds.append(ident(so.read_bytes()))
   for k,alg in enumerate(algorithms):
    native[k].append(typ(lib,NAMES[k]));g=json.loads(run(guards[alg],so));assert g=={"status":"PASS","calls":256,"actual_guard_faults":2,"stack_bytes":16384,"reserve_bytes":4096};guard_reports.append({"provider":name,"algorithm":alg,"cold":cold,**g})
  assert ds[0]==ds[1] and st[0]==st[1];providers[name]=ds;stack[name]=st[0]
 code,lock=oracle(a.prior,a.upstream);cs=[[],[]];tab=[[],[]];cobjs=[]
 for lab,flags in (("O0",["-O0"]),("O2",["-O2"]),("UBSan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined"])):
  c=d/(lab+".c");c.write_bytes(code);so=c.with_suffix(".so");run("cc","-Wall","-Wextra","-Werror",*flags,"-fPIC","-shared",c,"-o",so)
  lib=C.CDLL(str(so));lib.init_tables();cobjs.append(ident(so.read_bytes()))
  for k,alg in enumerate(algorithms):
   cs[k].append(typ(lib,"wrap_"+alg));f=getattr(lib,"table_"+alg);f.argtypes=[C.c_uint8];f.restype=C.c_uint32;tab[k].append(f)
 oldh=H.sha256();newh=H.sha256();counts=[0,0]
 def check(s,b,k,h):
  y=model(s,b,k);assert recurrence(s,b,k)==y and all(f(s,b)==y for f in native[k]) and all(f(s,b)==y for f in cs[k]),(s,b,k,y)
  h.update(s.to_bytes(4,"little")+bytes([b,k])+y.to_bytes(4,"little"));counts[k]+=1;return y
 # Exact prior ordering and full original corpus.
 seeds={0,MASK,0xaaaaaaaa,0x55555555,0x01010101,0x80808080}
 for bit in range(32):
  v=1<<bit;seeds.update((v,v-1,v+1,MASK^v))
 rows=[(s,x) for s in sorted(seeds) for x in range(256)]
 rng=random.Random(0x32bc);rows.extend((rng.getrandbits(32),rng.getrandbits(8)) for _ in range(32768))
 assert len(rows)==prior["rows_per_algorithm"]==65792
 for seed,b in rows:
  for k in (0,1):check(seed,b,k,oldh)
 assert oldh.hexdigest()==prior["transcript_sha256"]
 basis=[];tables=[];per=[]
 for k in (0,1):
  T=[check(0,b,k,newh) for b in range(256)];assert all(f(b)==T[b] for f in tab[k] for b in range(256))
  cols=[T[1<<j] for j in range(8)];basis.append(cols);tables.append(sha(struct.pack("<256I",*T)))
  for b in range(256):
   z=0
   for j,col in enumerate(cols):
    if b>>j&1:z^=col
   assert z==T[b]
  for index in range(256):
   for b in range(256):assert check(index<<24 if k==0 else index,b,k,newh)==T[index^b]
  # Non-index 24 bits' affine shift; each basis and its complement, and both extremes.
  hi=0xffffff if k==0 else 0xffffff00
  positions=range(24) if k==0 else range(8,32)
  for index in range(256):
   for other in [0,hi]+[1<<j for j in positions]+[hi^(1<<j) for j in positions]:
    s=((index<<24) if k==0 else index)|other
    expected=(((other<<8)&MASK) if k==0 else other>>8)^T[index]
    assert check(s,0,k,newh)==expected
  rr=random.Random(20261224+k)
  for _ in range(8192):check(rr.randrange(1<<32),rr.randrange(256),k,newh)
  per.append(counts[k]-len(rows))
 # One basis mutation per function, other function remains unchanged.
 mutate=[]
 raw=new.read_bytes()
 for k,name in enumerate(algorithms):
  start=raw.index(("fn "+NAMES[k]).encode());end=raw.index(b"\nend\n",start)+5
  needle=f'basis0:u64 = const() {{"value":{basis[k][0]}}}'.encode();piece=raw[start:end];assert piece.count(needle)==1
  bad=raw[:start]+piece.replace(needle,f'basis0:u64 = const() {{"value":{basis[k][0]^1}}}'.encode())+raw[end:]
  ob=d/f"mutated_{name}.o";ob.write_bytes(run(a.compiler,input=bad,env={"PATH":""}));so=ob.with_suffix(".so");run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,ob)
  lib=C.CDLL(str(so));f=[typ(lib,n) for n in NAMES];diff=[sum(f[j](0,b)!=model(0,b,j) for b in range(256)) for j in (0,1)];assert diff==([128,0] if k==0 else [0,128]);mutate.append({"algorithm":name,"object":ident(ob.read_bytes()),"disagreements_by_algorithm":diff})
 dup=d/"duplicate.so";rr=S.run(["ld","-shared","--no-undefined","-o",str(dup),str(d/"old0.o"),str(d/"basis0.o")],capture_output=True);assert rr.returncode and not dup.exists() and b"multiple definition" in rr.stderr
 result={"schema":"native-linux-crc32-be-c-byte-basis-v2","status":"PASS_ALTERNATIVE_TWO_SCALAR_VALUES_ONLY","scope":"Generic BE IEEE and reflected Castagnoli supplied u32/u8 single-byte arithmetic. Fixed anonymous GF(2) 8 columns each, no HIA table, no actual storage/device/communication/security/kernel, default preserved.","original_remote":{"commit":"e812b57a4045f0ae18d45bef8bcd0baf9529c672","source_blob":"186471a1e6a7a863a354871e8baa240952ee92b9","receipt_blob":"d5f2f0182453a376f24831aaa426abcd93939048","source_sha256":OLD_SRC,"object_sha256":OLD_OBJ,"receipt_sha256":OLD_REC,"source_lock_sha256":LOCK},"new_source_sha256":NEW_SRC,"new_object_sha256":NEW_OBJ,"compiler_sha256":COMP,"stack_decoder_sha256":DEC,"c_exact_original_extraction":lock["fixture"],"c_exact_upstream":lock["upstream"],"c_profiles":["O0","O2","UBSan"],"c_objects":cobjs,"c_oracle_source_sha256":sha(code),"actual_stack_reports":stack,"actual_guard_reports":guard_reports,"providers":providers,"gf2_basis_columns":basis,"table_sha256_each":tables,"actual_table_reads_per_algorithm":768,"original_rows_each":len(rows),"original_transcript_sha256":oldh.hexdigest(),"original_transcript_exact":True,"fresh_rows_each":per,"fresh_transcript_sha256":newh.hexdigest(),"complete_index_octet_each":65536,"nonindex_basis_complement_each":12800,"fixed_random_each":8192,"all_scalar_sites_each_algorithm":counts,"actual_four_hia_calls":sum(counts)*4,"actual_three_c_calls":sum(counts)*3,"actual_compiled_mutants":mutate,"actual_duplicate_link_refusal":rr.returncode,"new_default_selected":False,"actual_linux_replacements":0}
 print(json.dumps(result,indent=2,sort_keys=True))
 if a.benchmark:
  reports=[]
  for k,name in enumerate(algorithms):
   bench=d/f"bench_{name}";run("cc","-O2",*(["-DCRC_BE"] if k==0 else []),F/"bench.c","-ldl","-o",bench);raw=[]
   for order in (0,1):
    out=run(bench,d/"old0.so",d/"basis0.so",order).decode().splitlines();assert len(out)==24
    for line in out:
     r,ix,kind,ns,checkv=map(int,line.split());raw.append({"process":order,"round":r,"slot":ix,"provider":("old","basis")[kind],"elapsed_ns":ns,"checksum":checkv})
   assert len({x["checksum"] for x in raw})==1
   med={n:statistics.median(x["elapsed_ns"] for x in raw if x["provider"]==n) for n in ("old","basis")}
   ratios=[statistics.median(x["elapsed_ns"] for x in raw if x["provider"]=="basis" and x["process"]==p)/statistics.median(x["elapsed_ns"] for x in raw if x["provider"]=="old" and x["process"]==p) for p in (0,1)]
   reports.append({"algorithm":name,"bench_elf":ident(bench.read_bytes()),"calls_per_sample":65536,"processes":2,"pairs_order":"ABBA and BAAB","samples":raw,"median_ns":med,"process_basis_over_old_median_ratios":ratios})
  (d/"performance.json").write_text(json.dumps({"schema":"native-linux-crc32-be-c-byte-basis-host-cost-v2","scope":"Host ordinary same-caller scalar cost only; no kernel acceleration or adoption.","fixture_sha256":sha((F/"bench.c").read_bytes()),"algorithms":reports,"new_default_selected":False},indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
