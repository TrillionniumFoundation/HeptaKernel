#!/usr/bin/env python3
"""Scalar-only GF(2) variant; exact prior numeric reference and old immutable provider."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,random,struct,subprocess as S,sys,zlib,statistics
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/linux_crc32_le_byte_basis_v2"
NAME="native_linux_blk_crc32_le_byte_scalar_v1";MASK=(1<<32)-1;POLY=0xedb88320
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
OLD_SRC="8f7a3610827c5d93cb7dc2c8716be076479070448a96e0ecbfb6990369cfc20e";OLD_OBJ="1b2c4f5ee1371b287f2c2ffad10d6e5bbf6ceda15106d31ac0f9b711d5680e53"
NEW_SRC="1a3d1f607a510ce3696e9ed0888e2797868b8cff084a2879a6c4d171d61158a8";NEW_OBJ="65552f5b112d00d92aea052159b9bc88b807ebabddb25c57548ca1851cce17f8"
OLD_RECEIPT="e8634d14f7ecabaa46c9b809ec3d67d16d6015f5f117b09fc8255e3fa6621a16";LOCK="8668b64e8df7a0e877db8f76458c75dbc7fe5a6863d0bc9c8994756d20dabac0"
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {"bytes":len(b),"sha256":sha(b),"git_blob_sha1":H.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()}
def run(*a,**kw):
 p=S.run([str(x) for x in a],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((a,p.returncode,p.stderr.decode(errors="replace")))
 return p.stdout
def bitstep(seed,b):
 v=seed^b
 for _ in range(8):v=(v>>1)^(POLY if v&1 else 0)
 return v
def oracle_source(prior,upstream):
 lock=prior/"compatibility/native-linux-blk-efi-crc-v1-source-lock.json";assert sha(lock.read_bytes())==LOCK
 x=json.loads(lock.read_text());assert x["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
 fixture=(prior/x["fixture"]["path"]).read_bytes();assert ident(fixture)=={k:v for k,v in x["fixture"].items() if k!="path"}
 # Extract only the public generic arithmetic table and byte-loop, not EFI or any disk operation.
 parts=[];sources={}
 for name,start,end,include in x["extraction_rules"][:6]:
  assert name in ("include/linux/crc32poly.h","lib/crc/gen_crc32table.c","lib/crc/crc32-main.c")
  raw=(upstream/name).read_bytes();assert ident(raw)==x["upstream"][name];sources[name]=ident(raw)
  i=raw.index(start.encode());j=raw.index(end.encode(),i)
  parts.append(raw[i:j+len(end.encode()) if include else j])
 raw=b"\n\n".join(parts)+b"\n";assert fixture.startswith(raw)
 code=b"#include <stdint.h>\n#include <stddef.h>\n#define __maybe_unused __attribute__((unused))\ntypedef uint32_t u32;typedef uint8_t u8;\n"+raw+b"\nvoid setup(void){crc32init_le();}\nuint32_t scalar(uint32_t seed,uint8_t b){return crc32_le_base(seed,&b,1);}\n"
 return code,sources,ident(raw)
def main():
 p=argparse.ArgumentParser()
 for k in ("compiler","stack-decoder","prior","upstream","build"):p.add_argument("--"+k,type=Path,required=True)
 p.add_argument("--benchmark",action="store_true");a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.stack_decoder.read_bytes())==DEC
 prior=a.prior.resolve();old=prior/"src/linux_blk_crc32_le_byte_scalar_v1.hepta";new=R/"src/linux_crc32_le_byte_basis_v2.hepta";rec=prior/"validation/native-linux-blk-efi-crc-v1-20261224/receipt.json"
 assert ident(old.read_bytes())["git_blob_sha1"]=="b0f344c3d8df6a55280b976fb74d62fef462f762" and sha(old.read_bytes())==OLD_SRC
 assert ident(rec.read_bytes())["git_blob_sha1"]=="d497b1af7520f914159bff1c4aa04f194b8c4dff" and sha(rec.read_bytes())==OLD_RECEIPT
 assert sha(new.read_bytes())==NEW_SRC;run(sys.executable,R/"tools/author_linux_crc32_le_byte_basis_v2.py","--check")
 spec=importlib.util.spec_from_file_location("strict",a.stack_decoder);dec=importlib.util.module_from_spec(spec);spec.loader.exec_module(dec);dec.NAMES={NAME}
 guard=d/"guard";run("cc","-O2","-pthread",F/"guard.c","-ldl","-o",guard)
 funcs=[];stack={};providers={};guards=[]
 for name,src,objsha in (("old",old,OLD_OBJ),("basis",new,NEW_OBJ)):
  ds=[];st=[]
  for cold in (0,1):
   o=d/f"{name}{cold}.o";o.write_bytes(run(a.compiler,input=src.read_bytes(),env={"PATH":""}));assert sha(o.read_bytes())==objsha
   so=d/f"{name}{cold}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o);assert not run("nm","-u",so).strip()
   assert run("nm","-D","--defined-only",so).decode().split()[-1]==NAME and b"There are no relocations" in run("readelf","-Wr",so)
   st.append(dec.analyze(so,1));assert st[-1]["engineering_pass"]==1 and st[-1]["engineering_hold"]==0
   lib=C.CDLL(str(so));f=getattr(lib,NAME);f.argtypes=[C.c_uint32,C.c_uint8];f.restype=C.c_uint32;funcs.append((lib,f))
   g=json.loads(run(guard,so));assert g=={"status":"PASS","calls":256,"actual_guard_faults":2,"stack_bytes":16384,"reserve_bytes":4096};guards.append({"provider":name,"cold":cold,**g});ds.append(ident(so.read_bytes()))
  assert ds[0]==ds[1] and st[0]==st[1];providers[name]=ds;stack[name]=st[0]
 # Full original direct and original synthetic row byte trajectories, identical RNG advancement.
 code,up,extracted=oracle_source(prior,a.upstream.resolve());cs=[];cso=[]
 for lab,flags in (("O0",["-O0"]),("O2",["-O2"]),("UBSan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined"])):
  c=d/(lab+".c");c.write_bytes(code);so=c.with_suffix(".so");run("cc","-Wall","-Wextra","-Werror",*flags,"-fPIC","-shared",c,"-o",so)
  lib=C.CDLL(str(so));lib.setup();f=lib.scalar;f.argtypes=[C.c_uint32,C.c_uint8];f.restype=C.c_uint32;cs.append((lib,f));cso.append(ident(so.read_bytes()))
 models=[f for _,f in cs];native=[f for _,f in funcs]
 dig=H.sha256();count=0
 def check(seed,b):
  nonlocal count
  exp=bitstep(seed,b)
  assert all(f(seed,b)==exp for f in native) and all(f(seed,b)==exp for f in models),(seed,b,exp)
  dig.update(struct.pack("<IBI",seed,b,exp));count+=1;return exp
 basis=[bitstep(0,1<<i) for i in range(8)]
 table=tuple(check(0,b) for b in range(256))
 assert sha(struct.pack("<256I",*table))==json.loads(rec.read_text())["original_table_sha256"]
 for b in range(256):
  assert table[b]==__import__("functools").reduce(lambda x,j:x^(basis[j] if b>>j&1 else 0),range(8),0)
  for h in [0,MASK&~255]+[1<<j for j in range(8,32)]+[(MASK&~255)^(1<<j) for j in range(8,32)]:
   expected=check(h|b,0);assert expected==(h>>8)^table[b]
 # Every low-seed/octet mapping; addition of arbitrary high seed proved by fixed GF(2) columns.
 for low in range(256):
  for b in range(256):assert check(low,b)==table[low^b]
 newrng=random.Random(20261224)
 for i in range(8192):check(newrng.randrange(1<<32),newrng.randrange(256))
 fresh=count
 rng=random.Random(0xC322);seeds=(0,1,2,0x80000000,0x12345678,MASK-1,MASK)
 rows=[(seed,bytes([b])) for seed in seeds for b in range(256)]
 rows.extend((seed,data) for seed in seeds for data in (b"",b"123456789",bytes(512),bytes([255])*512,bytes(range(256)),bytes(range(255,-1,-1))))
 for length in range(513):rows.append((rng.randrange(1<<32),rng.randbytes(length)))
 rows.extend((rng.randrange(1<<32),rng.randbytes(rng.randrange(513))) for _ in range(4000))
 def fold(seed,data):
  v=seed
  for b in data:v=check(v,b)
  assert v==(zlib.crc32(data,seed^MASK)^MASK)
  return v
 before=count
 for seed,data in rows:fold(seed,data);fold(MASK,data)
 rowsites=count-before
 assert len(rows)==6347
 before=count
 for seed in (*seeds,*[rng.randrange(1<<32) for _ in range(30)]):
  for octet in range(256):check(seed,octet)
 direct=count-before;assert direct==9472
 before=count;chains=0
 for data in (b"",b"123456789",bytes(range(256)),rng.randbytes(512)):
  for pos in range(len(data)+1):
   seed=rng.randrange(1<<32);assert fold(fold(seed,data[:pos]),data[pos:])==(zlib.crc32(data,seed^MASK)^MASK);chains+=1
 assert chains==781;chainsites=count-before
 # Wrong one-column constant, same callable shape, actual independent compiled normal user-mode object.
 bad=new.read_bytes();needle=f'basis0:u64 = const() {{"value":{basis[0]}}}'.encode();assert bad.count(needle)==1
 bad=bad.replace(needle,f'basis0:u64 = const() {{"value":{basis[0]^1}}}'.encode());ob=d/"mutated.o";ob.write_bytes(run(a.compiler,input=bad,env={"PATH":""}));so=d/"mutated.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,ob)
 lib=C.CDLL(str(so));f=getattr(lib,NAME);f.argtypes=[C.c_uint32,C.c_uint8];f.restype=C.c_uint32;mut_diffs=sum(f(0,b)!=table[b] for b in range(256));assert mut_diffs==128
 dup=d/"duplicate.so";rr=S.run(["ld","-shared","--no-undefined","-o",str(dup),str(d/"old0.o"),str(d/"basis0.o")],capture_output=True);assert rr.returncode and not dup.exists() and b"multiple definition" in rr.stderr
 result={"schema":"native-linux-crc32-le-byte-basis-v2","status":"PASS_ALTERNATIVE_SCALAR_VALUE_ONLY","scope":"Explicit u32 seed/u8 byte reflected IEEE CRC numeric recurrence only. Fixed eight GF(2) basis scalar selections, no table in HIA, no actual storage/device/communication/security/kernel or old wrapper execution. No old default/adoption change.","original_remote":{"commit":"3f1d6c52bf98a131af8e067c30315ccb435c4b4e","source_blob":"b0f344c3d8df6a55280b976fb74d62fef462f762","receipt_blob":"d497b1af7520f914159bff1c4aa04f194b8c4dff","source_sha256":OLD_SRC,"object_sha256":OLD_OBJ,"receipt_sha256":OLD_RECEIPT,"source_lock_sha256":LOCK},"new_source_sha256":NEW_SRC,"new_object_sha256":NEW_OBJ,"compiler_sha256":COMP,"stack_decoder_sha256":DEC,"c_exact_original_extraction":extracted,"c_exact_original_upstream":up,"c_profiles":["O0","O2","UBSan"],"c_objects":cso,"c_oracle_source_sha256":sha(code),"prior_stack_unchanged":True,"actual_stack_reports":stack,"actual_guard_reports":guards,"providers":providers,"gf2_basis_columns":basis,"table_sha256":sha(struct.pack("<256I",*table)),"complete_low_seed_octet_pairs":65536,"high_basis_and_complements_per_low":50,"high_basis_checks":12800,"fixed_random_scalars":8192,"fresh_rows":fresh,"prior_rows":len(rows),"prior_rows_scalar_sites":rowsites,"prior_direct_scalar_rows":direct,"prior_incremental_split_cases":chains,"prior_split_scalar_sites":chainsites,"all_scalar_sites":count,"actual_four_hia_calls":count*4,"actual_three_c_calls":count*3,"unique_site_transcript_sha256":dig.hexdigest(),"mutated_basis_object":ident(ob.read_bytes()),"actual_same_abi_mutation_diffs":mut_diffs,"actual_duplicate_link_refusal":rr.returncode,"new_default_selected":False,"actual_linux_replacements":0}
 print(json.dumps(result,indent=2,sort_keys=True))
 if a.benchmark:
  bench=d/"bench";run("cc","-O2",F/"bench.c","-ldl","-o",bench)
  raw=[]
  for order in (0,1):
   out=run(bench,d/"old0.so",d/"basis0.so",order).decode().splitlines();assert len(out)==24
   for line in out:
    r,ix,kind,ns,checkv=map(int,line.split());assert kind in (0,1)
    raw.append({"process":order,"round":r,"slot":ix,"provider":("old","basis")[kind],"elapsed_ns":ns,"checksum":checkv})
  assert len({x["checksum"] for x in raw})==1
  med={k:statistics.median(x["elapsed_ns"] for x in raw if x["provider"]==k) for k in ("old","basis")}
  ratios=[statistics.median(x["elapsed_ns"] for x in raw if x["provider"]=="basis" and x["process"]==p)/statistics.median(x["elapsed_ns"] for x in raw if x["provider"]=="old" and x["process"]==p) for p in (0,1)]
  br={"schema":"native-linux-crc32-le-byte-basis-host-cost-v2","scope":"Host ordinary same-caller indirect scalar cost only; no kernel acceleration claim; old default not changed.","fixture_sha256":sha((F/"bench.c").read_bytes()),"bench_elf":ident(bench.read_bytes()),"calls_per_sample":65536,"processes":2,"pairs_order":"ABBA and BAAB","samples":raw,"median_ns":med,"process_basis_over_old_median_ratios":ratios,"new_default_selected":False}
  (d/"performance.json").write_text(json.dumps(br,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
