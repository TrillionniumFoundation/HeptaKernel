#!/usr/bin/env python3
"""Exact anonymous IBM CRC16 supplied-byte reference and closed expression."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,random,struct,subprocess as S,sys,statistics
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/linux_crc16_ibm_closed_v2"
NAME="native_linux_crc16_ibm_byte_value_v1";COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
OLD_SRC="0c821a9962a6eb56a5646058e7faf8a07a44a51cb341fade5ede4cfa290c07cd";OLD_OBJ="be718011d17207527c9520236ab747a74a99125958367ea1af3f9a5c708387f3"
NEW_SRC="9a66f89d0111d5b6bbd736ba950b538aa3de6f42816658597b52e4e6f630bc1b";NEW_OBJ="660cfc7a98ca8146118629633f75176d82c1079f95010d00861a9f95780430d3"
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {"bytes":len(b),"sha256":sha(b),"blob":H.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()}
def run(*a,**kw):
 q=S.run([str(x) for x in a],capture_output=True,**kw)
 if q.returncode:raise RuntimeError((a,q.returncode,q.stderr.decode(errors="replace")))
 return q.stdout
def rev(v,n):return int(f'{v:0{n}b}'[::-1],2)
def model(s,x):
 v=(rev(s,16)^(rev(x,8)<<8))<<8
 for bit in range(23,15,-1):
  if v&(1<<bit):v^=0x18005<<(bit-16)
 return rev(v,16)
def closed(s,b):
 x=(s^b)&255
 return (s>>8)^(x<<6)^(x<<7)^(0xc001 if x.bit_count()&1 else 0)
def oracle_source(prior,up):
 lock=json.loads((prior/"compatibility/native-linux-crc16-ibm-byte-value-v1-source-lock.json").read_text());assert lock["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
 for path,expected in lock["upstream"].items():
  i=ident((up/Path(path).name).read_bytes());assert i["bytes"]==expected["bytes"] and i["blob"]==expected["git_blob_sha1"] and i["sha256"]==expected["sha256"]
 fi=(prior/lock["fixture"]["path"]).read_bytes();assert ident(fi)["sha256"]==lock["fixture"]["sha256"] and ident(fi)["blob"]==lock["fixture"]["git_blob_sha1"]
 def extract(t,m,e):i=t.index(m);return t[i:t.index(e,i)+len(e)]
 a=(up/"crc16.c").read_text();text=extract(a,"static const u16 crc16_table","\n};")+"\n"+extract(a,"u16 crc16(","\n}")+"\n";assert text.encode()==fi
 code=("#include <stdint.h>\n#include <stddef.h>\ntypedef uint16_t u16;typedef uint8_t u8;\n"+text+"\nu16 wrap16(u16 s,u8 x){return crc16(s,&x,1);}\nu16 ordinary_table(u8 v){return crc16_table[v];}\n").encode()
 return code,lock
def main():
 p=argparse.ArgumentParser()
 for k in ("compiler","analyzer","prior","upstream","build"):p.add_argument("--"+k,type=Path,required=True)
 p.add_argument("--benchmark",action="store_true");a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 old=a.prior/"src/linux_crc16_ibm_byte_value_v1.hepta";new=R/"src/linux_crc16_ibm_closed_v2.hepta";rp=a.prior/"validation/native-linux-crc16-ibm-byte-value-v1-20261224/receipt.json"
 raw=old.read_bytes();nr=new.read_bytes();assert sha(raw)==OLD_SRC and sha(nr)==NEW_SRC
 assert ident(rp.read_bytes())["blob"]=="d3e4f1bd06c409b580a0bdc64f8133a48604ca23" and sha(rp.read_bytes())=="c0f310812dc8349101272fc0380aac7afb0e789adf90d03d8a47ea85ea067709"
 run(sys.executable,R/"tools/author_linux_crc16_ibm_closed_v2.py","--prior",old,"--check")
 spec=importlib.util.spec_from_file_location("strict",a.analyzer);dec=importlib.util.module_from_spec(spec);spec.loader.exec_module(dec);dec.NAMES={NAME}
 libs=[];meta={}
 def build(tag,src,objhash=None):
  o=d/(tag+".o");o.write_bytes(run(a.compiler,input=src,env={"PATH":""}))
  if objhash:assert sha(o.read_bytes())==objhash
  so=o.with_suffix(".so");run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o)
  assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
  st=dec.analyze(so,1);assert st["engineering_pass"]==1 and st["engineering_hold"]==0
  return so,ident(o.read_bytes()),ident(so.read_bytes()),st
 # All exact old/new cold objects and strict gates precede any execution.
 for tag,src,objhash in (("old",raw,OLD_OBJ),("closed",nr,NEW_OBJ)):
  m=[]
  for n in (0,1):
   so,oi,si,st=build(tag+str(n),src,objhash);libs.append(so);m.append({"object":oi,"dso":si,"strict":st})
  assert m[0]==m[1];meta[tag]=m
 guard=d/"guard";run("cc","-O2","-pthread",F/"guard.c","-ldl","-o",guard);guards=[];native=[]
 for so in libs:
  g=json.loads(run(guard,so));assert g=={"status":"PASS","calls":256,"actual_guard_faults":2,"stack_bytes":16384,"reserve_bytes":4096};guards.append({"variant":so.stem,**g})
  lib=C.CDLL(str(so));f=getattr(lib,NAME);f.argtypes=[C.c_uint16,C.c_uint8];f.restype=C.c_uint16;native.append(f)
 code,lock=oracle_source(a.prior,a.upstream);orig=[];table=[];cobjs=[]
 for label,flags in (("O0",["-O0"]),("O2",["-O2"]),("UBSan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined"])):
  c=d/(label+".c");c.write_bytes(code);so=c.with_suffix(".so");run("cc","-Wall","-Wextra","-Werror",*flags,"-fPIC","-shared",c,"-o",so);l=C.CDLL(str(so));f=l.wrap16;f.argtypes=[C.c_uint16,C.c_uint8];f.restype=C.c_uint16;orig.append(f);t=l.ordinary_table;t.argtypes=[C.c_uint8];t.restype=C.c_uint16;table.append(t);cobjs.append(ident(so.read_bytes()))
 def check(s,b,h):
  y=model(s,b);assert closed(s,b)==y and all(f(s,b)==y for f in native+orig),(s,b,y)
  h.update(s.to_bytes(2,"little")+bytes([b])+y.to_bytes(2,"little"));return y
 # Exact original entire old corpus and ordering.
 max16=65535;seeds={0,max16,0xaaaa,0x5555,0x0101,0x8080}
 for bit in range(16):
  v=1<<bit;seeds.update((v,v-1,v+1,max16^v))
 rows=[(s,x) for s in sorted(seeds) for x in range(256)]
 rows.extend((s,((s>>8)^s^0xa5)&255) for s in range(65536))
 rng=random.Random(0x8005);rows.extend((rng.getrandbits(16),rng.getrandbits(8)) for _ in range(32768))
 h=H.sha256()
 for s,b in rows:check(s,b,h)
 oldr=json.loads(rp.read_text());assert len(rows)==oldr["rows"]==114688 and h.hexdigest()==oldr["transcript_sha256"]
 fresh=H.sha256();count=0
 T=[check(0,b,fresh) for b in range(256)];count+=256
 assert all(f(b)==T[b] for f in table for b in range(256))
 cols=[T[1<<j] for j in range(8)];assert cols==[0xc001^((1<<j)<<6)^((1<<j)<<7) for j in range(8)]
 for x in range(256):
  v=0
  for j in range(8):
   if x>>j&1:v^=cols[j]
  assert v==T[x] and closed(0,x)==v
 for low in range(256):
  for b in range(256):assert check(low,b,fresh)==T[low^b];count+=1
 for b in range(256):
  for high in [0,0xff00]+[1<<j for j in range(8,16)]+[0xff00^(1<<j) for j in range(8,16)]:
   assert check(high|b,0,fresh)==(high>>8)^T[b];count+=1
 # Compile a same-ABI parity constant mutation under unchanged strict gate.
 needle=b'poly:u64 = const() {"value":49153}';assert nr.count(needle)==1
 so,oi,si,st=build("wrong-parity",nr.replace(needle,b'poly:u64 = const() {"value":49152}'));lib=C.CDLL(str(so));f=getattr(lib,NAME);f.argtypes=[C.c_uint16,C.c_uint8];f.restype=C.c_uint16;diff=sum(f(0,b)!=T[b] for b in range(256));assert diff==128
 dup=d/"duplicate.so";rr=S.run(["ld","-shared","--no-undefined","-o",str(dup),str(d/"old0.o"),str(d/"closed0.o")],capture_output=True);assert rr.returncode and not dup.exists() and b"multiple definition" in rr.stderr
 print(json.dumps({"schema":"native-linux-crc16-ibm-closed-v2","status":"PASS_APPROVED_ABSTRACT_SCALAR_CLOSED_IDENTITY_ONLY","scope":"Existing supplied u16/u8 fixed reflected IBM 0x8005 arithmetic only. T(x)=x<<6 xor x<<7 xor (parity(x)?0xc001:0), result=(seed>>8) xor T((seed xor octet)&255). Fixed bit fold, no HIA data table, no actual storage, network, security, devices, state or kernel. Prior default unchanged.","old_source":ident(raw),"new_source":ident(nr),"prior_receipt":ident(rp.read_bytes()),"compiler_sha256":COMP,"analyzer_sha256":DEC,"original_c_profiles":cobjs,"original_c_source_sha256":sha(code),"original_upstream":lock["upstream"],"original_fixture":lock["fixture"],"original_transcript_sha256":h.hexdigest(),"original_rows_each":len(rows),"fresh_rows_each":count,"fresh_transcript_sha256":fresh.hexdigest(),"complete_low_seed_octet_pairs":65536,"high_basis_and_complements_each_low":18,"actual_four_hia_calls":4*(len(rows)+count),"actual_three_c_calls":3*(len(rows)+count),"actual_original_table_reads":768,"all_256_table_sha256":sha(struct.pack("<256H",*T)),"basis_columns":cols,"basis_identity_all_256":True,"objects_and_static":meta,"actual_guard_reports":guards,"actual_same_abi_mutant_differences":diff,"mutant_object":oi,"duplicate_link_refusal":rr.returncode,"old_default_unchanged":True,"actual_linux_replacements":0},indent=2,sort_keys=True))
 if a.benchmark:
  bench=d/"bench";run("cc","-O2",F/"bench.c","-ldl","-o",bench);obs=[]
  for order in (0,1):
   lines=run(bench,d/"old0.so",d/"closed0.so",d/"O2.so",order).decode().splitlines();assert len(lines)==72
   for line in lines:
    r,p,i,k,ns,checksum=map(int,line.split());obs.append({"process":order,"round":r,"permutation":p,"slot":i,"provider":("old","closed","original_c")[k],"elapsed_ns":ns,"checksum":checksum})
  assert len({x["checksum"] for x in obs})==1;med={k:statistics.median(x["elapsed_ns"] for x in obs if x["provider"]==k) for k in ("old","closed","original_c")}
  ratios=[{k:statistics.median(x["elapsed_ns"] for x in obs if x["provider"]=="closed" and x["process"]==p)/statistics.median(x["elapsed_ns"] for x in obs if x["provider"]==k and x["process"]==p) for k in ("old","original_c")} for p in (0,1)]
  (d/"performance.json").write_text(json.dumps({"scope":"ordinary same-caller host scalar cost only; original C wrap16 and both existing candidate ABIs identical. No kernel speed or adoption.","calls_per_sample":65536,"all_six_permutations_each_round":True,"median_ns":med,"process_closed_over_other_medians":ratios,"samples":obs,"bench_elf":ident(bench.read_bytes())},indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
