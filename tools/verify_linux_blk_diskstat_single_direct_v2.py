#!/usr/bin/env python3
"""Exact original copied display scalar, same ABI and nonzero divisor specialization."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,random,struct,subprocess as S,sys,statistics
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/"tests/fixtures/linux_blk_diskstat_single_direct_v2"
NAMES=("native_linux_blk_diskstat_single_ms_value_v1","native_linux_blk_diskstat_total_ms_value_v1")
COMP="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07";DEC="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
OLD_SRC="6b4c3af134328dd2396afd7dcce3f1a81c0a4f3472b0bb217b3e940cb7b5de7a";OLD_OBJ="a7c976068fb5e5c34f1ca46838b8fecd21ec6fed2c233dc8e64e61fc2c40f371"
NEW_SRC="901283e2475b2555647318db401251911e9288a883aee1553f8f0750b159d035";NEW_OBJ="b5400295e4995e491a53541d4a36bf3d9e8da2b95468a50e2ded53e286547dd4"
PS="726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3";PO="a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b";PB="b7726b81864d67696159e8697beb1f95e26a1c63"
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {"bytes":len(b),"sha256":sha(b),"git_blob_sha1":H.sha1(f"blob {len(b)}\0".encode()+b).hexdigest()}
def run(*a,**kw):
 p=S.run([str(x) for x in a],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((a,p.returncode,p.stderr.decode(errors="replace")))
 return p.stdout
def load(p):
 spec=importlib.util.spec_from_file_location(p.stem,p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def funcs(so):
 lib=C.CDLL(str(so));f,g=[getattr(lib,n) for n in NAMES];f.argtypes=[C.c_uint64];f.restype=C.c_uint32;g.argtypes=[C.c_uint64]*4;g.restype=C.c_uint32;return lib,f,g
def main():
 p=argparse.ArgumentParser()
 for k in ("compiler","analyzer","prior","upstream","linux-git","provider","build"):p.add_argument("--"+k,type=Path,required=True)
 p.add_argument("--benchmark",action="store_true");a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 old=a.prior/"src/linux_blk_diskstat_units_v1.hepta";new=R/"src/linux_blk_diskstat_single_direct_v2.hepta";rp=a.prior/"validation/native-linux-blk-diskstat-units-v1-20261224/receipt.json"
 assert sha(old.read_bytes())==OLD_SRC and ident(old.read_bytes())["git_blob_sha1"]=="d340245268f53237b91aa1bbf76ea0e54227f720"
 assert sha(new.read_bytes())==NEW_SRC and ident(rp.read_bytes())["git_blob_sha1"]=="9d42169434505b3390cfa65b3bef310fad42bce9"
 assert sha(a.provider.read_bytes())==PS and ident(a.provider.read_bytes())["git_blob_sha1"]==PB
 raw=old.read_bytes();direct=new.read_bytes();assert raw[raw.index(b"fn native_linux_blk_diskstat_total_ms_value_v1"):]==direct[direct.index(b"fn native_linux_blk_diskstat_total_ms_value_v1"):]
 run(sys.executable,R/"tools/author_linux_blk_diskstat_single_direct_v2.py","--prior",old,"--check")
 original=load(a.prior/"tests/test_linux_blk_diskstat_units_v1_native.py");parts=original.validate(a.upstream,a.linux_git)
 cs=[];cobjs=[]
 for label,flags in (("O0",["-O0"]),("O2",["-O2"]),("UBSan",["-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined"])):
  cs.append(original.oracle(d,parts,flags,label));cobjs.append(ident((d/(label+".so")).read_bytes()))
 csrc=d/"original-single.c";csrc.write_bytes((d/"O2.c").read_bytes()+b"\nu32 ordinary_original_single(u64 value) {struct copied stat={.nsecs={value,0,0,0}};return "+parts[5]+b";}\n")
 cref=d/"original-single.so";run("cc","-O2","-Wall","-Wextra","-Werror","-fPIC","-shared",csrc,"-o",cref)
 dec=load(a.analyzer);guard=d/"guard";run("cc","-O2","-pthread",F/"guard.c","-ldl","-o",guard)
 ps=[]
 for i in (0,1):
  o=d/f"provider{i}.o";o.write_bytes(run(a.compiler,input=a.provider.read_bytes(),env={"PATH":""}));assert sha(o.read_bytes())==PO;ps.append(o)
 results={};fs=[];strict_guards=[]
 for name,src,expected,rel_count in (("old",raw,OLD_OBJ,2),("direct",direct,NEW_OBJ,1)):
  oo=[];ss=[];rels=[]
  for i in (0,1):
   o=d/f"{name}{i}.o";o.write_bytes(run(a.compiler,input=src,env={"PATH":""}));assert sha(o.read_bytes())==expected
   rel=run("readelf","-Wr",o).decode();assert rel.count("R_X86_64_PLT32")==rel.count("native_linux_div_u64_scalar_v1")==rel_count
   so=d/f"{name}{i}.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,*([o,ps[i]] if i==0 else [ps[i],o]))
   assert not run("nm","-u",so).strip() and b"There are no relocations" in run("readelf","-Wr",so)
   dec.NAMES={l.split()[-1] for l in run("nm","-D","--defined-only",so).decode().splitlines()};st=dec.analyze(so,4);assert st["engineering_pass"]==4 and st["engineering_hold"]==0
   # no candidate execution until the unchanged strict gate passes.
   g=json.loads(run(guard,so));assert g=={"status":"PASS","calls":20,"actual_guard_faults":2,"stack_bytes":16384,"reserve_bytes":4096}
   strict_guards.append({"variant":name,"order":i,"static":st,"actual_guard":g});fs.append(funcs(so));oo.append(ident(o.read_bytes()));ss.append(ident(so.read_bytes()));rels.append(rel_count)
  assert oo[0]==oo[1];results[name]={"objects":oo,"dsos":ss,"actual_typed_relocations":rels}
 U32,U64=(1<<32)-1,(1<<64)-1
 edges=(0,1,999999,1000000,1000001,(1<<32)*1000000-1,(1<<32)*1000000,(1<<32)*1000000+1,U64-1,U64)
 rows=[(a,b,c,d) for a in edges for b in edges for c in edges for d in edges];rng=random.Random(0xD157);rows.extend(tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(22000))
 dsha=H.sha256();stats={"single_narrow_wrap":0,"total_sum_wrap":0,"total_narrow_wrap":0,"sum_after_division_mismatch":0}
 for row in rows:
  expected=original.model(row)
  for pair in cs:
   for fn in pair:
    out=(C.c_uint32*5)();fn(*row,out);assert tuple(out)==expected
  for _,one,total in fs:assert (*(one(v) for v in row),total(*row))==expected
  stats["single_narrow_wrap"]+=sum(v//1000000>U32 for v in row);stats["total_sum_wrap"]+=sum(row)>U64;stats["total_narrow_wrap"]+=((sum(row)&U64)//1000000)>U32;stats["sum_after_division_mismatch"]+=(sum(expected[:4])&U32)!=expected[4]
  dsha.update(struct.pack("<9Q",*row,*expected))
 oldr=json.loads(rp.read_text());assert dsha.hexdigest()==oldr["transcript_sha256"] and len(rows)==oldr["four_input_rows"] and all(stats[k]==oldr[k] for k in stats)
 # Actual same-symbol provider mutation: new single independent, total still affected.
 def mutlink(label,src,provider):
  o=d/(label+".o");o.write_bytes(run(a.compiler,input=src,env={"PATH":""}));so=o.with_suffix(".so");run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,o,provider)
  dec.NAMES={l.split()[-1] for l in run("nm","-D","--defined-only",so).decode().splitlines()};st=dec.analyze(so,4);assert st["engineering_hold"]==0
  return funcs(so),ident(o.read_bytes())
 pr=a.provider.read_bytes();needle=b"q:u64 = int.div.checked(dividend,d)";assert needle in pr
 bad=d/"bad-provider.o";bad.write_bytes(run(a.compiler,input=pr.replace(needle,b"q:u64 = int.add.wrap(dividend,d)",1),env={"PATH":""}))
 (_,os,ot),_=mutlink("old-wrong-provider",raw,bad);(_,ns,nt),_=mutlink("new-wrong-provider",direct,bad);w=(999999,999999,0,0)
 assert os(w[0])!=0 and ns(w[0])==0 and ot(*w)!=original.model(w)[4] and nt(*w)!=original.model(w)[4]
 tok=b'unit:u64 = const() {"value":1000000}';assert direct.count(tok)==1
 (_,ms,mt),mo=mutlink("new-wrong-unit",direct.replace(tok,b'unit:u64 = const() {"value":999999}'),ps[0]);assert ms(999999)==1 and mt(*w)==original.model(w)[4]
 dup=d/"duplicate.so";rr=S.run(["ld","-shared","--no-undefined","-o",str(dup),str(d/"old0.o"),str(d/"direct0.o"),str(ps[0])],capture_output=True);assert rr.returncode and not dup.exists() and b"multiple definition" in rr.stderr
 print(json.dumps({"schema":"native-linux-blk-diskstat-single-direct-v2","status":"PASS_FIXED_DIVISOR_COPIED_DISPLAY_SCALAR_ONLY","scope":"Approved anonymous copied numerical display conversion only. One source call and redundant divisor widening eliminated, same u64/u32 wrap and fixed positive divisor, four-input total body exact unchanged. No actual resource, log, device, timer or kernel state.","old_source":ident(raw),"new_source":ident(direct),"prior_receipt":ident(rp.read_bytes()),"provider_source":ident(pr),"provider_object_sha256":PO,"compiler_sha256":COMP,"analyzer_sha256":DEC,"original_c_profiles":cobjs,"original_transcript_sha256":dsha.hexdigest(),"original_full_rows":len(rows),"actual_hia_scalar_calls":4*len(rows)*5,"actual_c_expression_group_calls":6*len(rows),"actual_c_values_compared":6*len(rows)*5,"stats":stats,"providers":results,"strict_guards":strict_guards,"wrong_same_symbol_provider":{"old_single":os(w[0]),"direct_single":ns(w[0]),"old_total":ot(*w),"direct_total":nt(*w),"object":ident(bad.read_bytes())},"wrong_direct_unit":{"observed":ms(999999),"expected":0,"total_unchanged":True,"object":mo},"duplicate_link_refusal":rr.returncode,"old_default_unchanged":True,"actual_linux_replacements":0},indent=2,sort_keys=True))
 if a.benchmark:
  bench=d/"bench";run("cc","-O2",F/"bench.c","-ldl","-o",bench);aout=[]
  for order in (0,1):
   lines=run(bench,d/"old0.so",d/"direct0.so",cref,order).decode().splitlines();assert len(lines)==72
   for line in lines:
    r,p,i,k,ns,checksum=map(int,line.split());aout.append({"process":order,"round":r,"permutation":p,"slot":i,"provider":("old","direct","original_c")[k],"elapsed_ns":ns,"checksum":checksum})
  assert len({x["checksum"] for x in aout})==1;med={k:statistics.median(x["elapsed_ns"] for x in aout if x["provider"]==k) for k in ("old","direct","original_c")}
  ratios=[{k:statistics.median(x["elapsed_ns"] for x in aout if x["provider"]=="direct" and x["process"]==p)/statistics.median(x["elapsed_ns"] for x in aout if x["provider"]==k and x["process"]==p) for k in ("old","original_c")} for p in (0,1)]
  (d/"performance.json").write_text(json.dumps({"scope":"Host-only same-caller ordinary scalar cost. Exact original C expression with identical u64->u32 callable signature. No actual kernel or adoption.","calls_per_sample":65536,"balanced_all_six_permutations_each_round":True,"median_ns":med,"process_direct_over_other_medians":ratios,"samples":aout,"bench_elf":ident(bench.read_bytes()),"original_c_single_source":ident(csrc.read_bytes()),"original_c_single_elf":ident(cref.read_bytes())},indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
