#!/usr/bin/env python3
"""Existing abstract CRC4 supplied integer contract, exact prior rows and fixed nibble recurrence."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,random,subprocess as S,sys,statistics
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/linux_crc4_nibble_v2"
NAME="native_linux_crc4_checked_value_v1";COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
OLD_SRC="d44f39f178322e3f296c38301029a03ce9fd4010dffb83e2058ced8503dc2ea3";OLD_OBJ="7150df2bb948c206f0c6456a1852a518d22760445a91211f78c768906586296a"
NEW_SRC="2ad3593b1eb6a6df514ce83982f7dbe40609257aa95e7294b1740a18b1638bce";NEW_OBJ="be2509ce8d452715eed41304c749167f11bf99f4ff000560e5ce70a915e04746"
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {"bytes":len(b),"sha256":sha(b),"blob":H.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()}
def run(*a,**kw):
 q=S.run([str(x) for x in a],capture_output=True,**kw)
 if q.returncode:raise RuntimeError((a,q.returncode,q.stderr.decode(errors="replace")))
 return q.stdout
def model(s,x,n):
 if n==0:return s
 rounded=(n+3)&~3;v=(s<<rounded)^((x&((1<<n)-1))<<4)
 for b in range(rounded+3,3,-1):
  if v&(1<<b):v^=0x17<<(b-4)
 return v
def oracle_source(prior,up):
 lock=json.loads((prior/"compatibility/native-linux-crc4-value-v1-source-lock.json").read_text());assert lock["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
 for path,exp in lock["upstream"].items():
  raw=(up/Path(path).name).read_bytes();i=ident(raw);assert i["bytes"]==exp["bytes"] and i["sha256"]==exp["sha256"] and i["blob"]==exp["git_blob_sha1"]
 raw=(prior/lock["fixture"]["path"]).read_bytes();i=ident(raw);assert i["sha256"]==lock["fixture"]["sha256"] and i["blob"]==lock["fixture"]["git_blob_sha1"]
 def extract(t,m,e):i=t.index(m);return t[i:t.index(e,i)+len(e)]
 a=(up/"crc4.c").read_text();text=extract(a,"static const uint8_t crc4_tab[]","\n};")+"\n"+extract(a,"uint8_t crc4(","\n}")+"\n";assert text.encode()==raw
 code=("#include <stdint.h>\n"+text+"\nuint64_t ordinary_original_crc4(uint8_t seed,uint64_t x,int32_t bits){return crc4(seed,x,bits);}\nuint8_t ordinary_original_nibble(uint8_t v){return crc4_tab[v];}\n").encode()
 return code,lock
def main():
 p=argparse.ArgumentParser()
 for k in ("compiler","analyzer","prior","upstream","build"):p.add_argument("--"+k,type=Path,required=True)
 p.add_argument("--benchmark",action="store_true");a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 old=a.prior/"src/linux_crc4_value_v1.hepta";new=R/"src/linux_crc4_nibble_v2.hepta";rp=a.prior/"validation/native-linux-crc4-value-v1-20261224/receipt.json"
 raw=old.read_bytes();nr=new.read_bytes();assert sha(raw)==OLD_SRC and sha(nr)==NEW_SRC
 assert ident(rp.read_bytes())["blob"]=="8ca9d1e4e7d3fa60ac2a6c295988b8464182a21d" and sha(rp.read_bytes())=="53402949138fe022964592c7dc3719eb4bcb489d4dbba3c24e104f3bcff318c7"
 assert raw[:raw.index(b"block step(")]==nr[:nr.index(b"block step(")] and raw[raw.index(b"block finish("):]==nr[nr.index(b"block finish("):]
 run(sys.executable,R/"tools/author_linux_crc4_nibble_v2.py","--prior",old,"--check")
 spec=importlib.util.spec_from_file_location("strict",a.analyzer);dec=importlib.util.module_from_spec(spec);spec.loader.exec_module(dec);dec.NAMES={NAME}
 libs=[];meta={};stacks=[]
 def build(tag,src,objhash=None):
  o=d/(tag+".o");o.write_bytes(run(a.compiler,input=src,env={"PATH":""}))
  if objhash:assert sha(o.read_bytes())==objhash
  so=o.with_suffix(".so");run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  st=dec.analyze(so,1);assert st["engineering_pass"]==1 and st["engineering_hold"]==0
  return so,ident(o.read_bytes()),ident(so.read_bytes()),st
 for k,src,objsha in (("old",raw,OLD_OBJ),("nibble",nr,NEW_OBJ)):
  rows=[]
  for n in (0,1):
   so,oi,si,st=build(k+str(n),src,objsha);libs.append(so);rows.append({"object":oi,"dso":si,"strict":st});stacks.append(st)
  assert rows[0]==rows[1];meta[k]=rows
 # All four candidate/old strict checks completed before execution.
 guard=d/"guard";run("cc","-O2","-pthread",F/"guard.c","-ldl","-o",guard);guards=[];native=[]
 for so in libs:
  g=json.loads(run(guard,so));assert g=={"status":"PASS","calls":68,"actual_guard_faults":2,"stack_bytes":16384,"reserve_bytes":4096};guards.append({"variant":so.stem,**g})
  l=C.CDLL(str(so));f=getattr(l,NAME);f.argtypes=[C.c_uint8,C.c_uint64,C.c_int32];f.restype=C.c_uint64;native.append(f)
 code,lock=oracle_source(a.prior,a.upstream);orig=[];table=[];cobjs=[]
 for label,flags in (("O0",["-O0"]),("O2",["-O2"]),("UBSan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined"])):
  c=d/(label+".c");c.write_bytes(code);so=c.with_suffix(".so");run("cc","-Wall","-Wextra","-Werror",*flags,"-fPIC","-shared",c,"-o",so);l=C.CDLL(str(so));f=l.ordinary_original_crc4;f.argtypes=[C.c_uint8,C.c_uint64,C.c_int32];f.restype=C.c_uint64;orig.append(f);t=l.ordinary_original_nibble;t.argtypes=[C.c_uint8];t.restype=C.c_uint8;table.append(t);cobjs.append(ident(so.read_bytes()))
 # Exact old prior corpus, same ordering, raw highbits and explicit undefined cases.
 max64=(1<<64)-1;rng=random.Random(0x4c04);rows=[(s,x,0) for s in range(256) for x in (0,1,max64,1<<63)]
 for n in range(1,64):
  mask=(1<<n)-1
  vals={0,1,mask,mask-1,1<<(n-1),1<<n,max64,0xaaaaaaaaaaaaaaaa,0x5555555555555555}
  vals.update((1<<b) for b in range(64));vals.update((max64^(1<<b)) for b in range(64))
  rows.extend((s,x,n) for s in range(16) for x in sorted(vals))
  rows.extend((rng.randrange(16),rng.getrandbits(64),n) for _ in range(256))
 h=H.sha256();ignored=zeros=0;old_iterations=new_iterations=0
 for s,x,n in rows:
  y=model(s,x,n);assert all(f(s,x,n)==y for f in orig+native),(s,x,n,y)
  h.update(bytes([s,n,y])+x.to_bytes(8,"little"));ignored+=bool(x>>n);zeros+=n==0;old_iterations+=((n+3)&~3);new_iterations+=((n+3)&~3)//4
 invalid=[(s,x,n) for s in (0,15,16,127,255) for x in (0,max64) for n in (-2147483648,-64,-1,64,65,2147483647)]
 invalid += [(s,x,n) for s in (16,17,128,255) for x in (0,max64) for n in range(1,64)]
 for row in invalid:assert all(f(*row)==256 for f in native)
 oldr=json.loads(rp.read_text());assert h.hexdigest()==oldr["transcript_sha256"] and len(rows)==oldr["defined_rows"] and len(invalid)==oldr["undefined_domain_rejected_rows"] and ignored==oldr["ignored_highbits_rows"] and zeros==oldr["zero_width_raw_seed_rows"]
 T=[model(0,b,4) for b in range(16)];cols=[T[1<<j] for j in range(4)]
 for b in range(16):
  v=0
  for j,col in enumerate(cols):
   if b>>j&1:v^=col
  assert v==T[b] and all(f(b)==v for f in table)
 for s in range(16):
  for b in range(16):assert all(f(s,b,4)==T[s^b] for f in native+orig)
 # Same-ABI independent negative controls, strict screen before native calls.
 mutants=[]
 for label,needle,repl in (("column0",f'basis0:u64 = const() {{"value":{cols[0]}}}'.encode(),f'basis0:u64 = const() {{"value":{cols[0]^1}}}'.encode()),("invalid_status",b'{"value":256}',b'{"value":257}')):
  assert nr.count(needle)==1;so,oi,si,st=build(label,nr.replace(needle,repl));l=C.CDLL(str(so));f=getattr(l,NAME);f.argtypes=[C.c_uint8,C.c_uint64,C.c_int32];f.restype=C.c_uint64
  diff=sum(f(s,b,4)!=T[s^b] for s in range(16) for b in range(16)) if label=="column0" else sum(f(*row)!=256 for row in invalid)
  assert diff==(128 if label=="column0" else len(invalid));mutants.append({"name":label,"actual_disagreements":diff,"object":oi,"dso":si})
 dup=d/"duplicate.so";rr=S.run(["ld","-shared","--no-undefined","-o",str(dup),str(d/"old0.o"),str(d/"nibble0.o")],capture_output=True);assert rr.returncode and not dup.exists() and b"multiple definition" in rr.stderr
 print(json.dumps({"schema":"native-linux-crc4-nibble-v2","status":"PASS_ONLY_ABSTRACT_INTEGER_NIBBLE_RECURRENCE","scope":"Prior abstract raw u8 seed/u64 number/i32 defined bit count only, checked adapter 256 outside domain. Original mask/alignment/zero-width behavior exact, four bit recurrence in one nibble, no HIA table/data symbol, no actual device, network, security or system. Source-level alternative not adopted.","old_source":ident(raw),"new_source":ident(nr),"prior_receipt":ident(rp.read_bytes()),"compiler_sha256":COMP,"analyzer_sha256":DEC,"original_c_profiles":cobjs,"original_c_source_sha256":sha(code),"original_upstream":lock["upstream"],"original_fixture":lock["fixture"],"original_transcript_sha256":h.hexdigest(),"defined_rows_each":len(rows),"invalid_rows_each":len(invalid),"zero_width_raw_seed_rows":zeros,"ignored_highbits_rows":ignored,"old_dynamic_iterations_from_original_source_model":old_iterations,"new_dynamic_iterations_from_source_model":new_iterations,"dynamic_iterations_not_instrumented":True,"complete_nibble_seed_crossproduct":256,"actual_native_calls":4*(len(rows)+len(invalid)+256),"actual_original_c_value_calls":3*(len(rows)+256),"actual_original_table_reads":48,"nibble_table":T,"gf2_nibble_columns":cols,"objects_and_static":meta,"actual_guard_reports":guards,"mutants":mutants,"duplicate_link_refusal":rr.returncode,"actual_original_undefined_c_calls":0,"old_default_unchanged":True,"actual_linux_replacements":0},indent=2,sort_keys=True))
 if a.benchmark:
  bench=d/"bench";run("cc","-O2",F/"bench.c","-ldl","-o",bench);obs=[]
  for order in (0,1):
   lines=run(bench,d/"old0.so",d/"nibble0.so",d/"O2.so",order).decode().splitlines();assert len(lines)==72
   for line in lines:
    r,p,i,k,ns,checksum=map(int,line.split());obs.append({"process":order,"round":r,"permutation":p,"slot":i,"provider":("old","nibble","original_c")[k],"elapsed_ns":ns,"checksum":checksum})
  assert len({x["checksum"] for x in obs})==1;med={k:statistics.median(x["elapsed_ns"] for x in obs if x["provider"]==k) for k in ("old","nibble","original_c")}
  ratios=[{k:statistics.median(x["elapsed_ns"] for x in obs if x["provider"]=="nibble" and x["process"]==p)/statistics.median(x["elapsed_ns"] for x in obs if x["provider"]==k and x["process"]==p) for k in ("old","original_c")} for p in (0,1)]
  (d/"performance.json").write_text(json.dumps({"scope":"ordinary same-caller host scalar cost only; old/default not adopted; no kernel outcome","calls_per_sample":16384,"all_six_permutations_each_round":True,"median_ns":med,"process_nibble_over_other_medians":ratios,"samples":obs,"bench_elf":ident(bench.read_bytes())},indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
