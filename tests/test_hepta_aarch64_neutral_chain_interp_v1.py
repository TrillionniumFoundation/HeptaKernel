#!/usr/bin/env python3
"""Pinned ordinary anonymous u32 chain interpreter in actual current hosted A64 Direct."""
import argparse,hashlib,importlib.util,json,os,pathlib as P,random,struct,subprocess as S,sys
TARGET="aarch64-unknown-linux-gnu";EXPORT="neutral_a64_chain_interp";BUDGET=15*1024**2
UPSTREAM_LOCK="72ab5b27d16e63e5ec801e45ebf4e3d52e1a6d5df012f8205a3f169ca02721a3"
ALPINE_RECEIPT="b2f1dffa639afa28168b650159968b3313553cd5df56f22a2a0965657c769860"
ALPINE_VERIFIER="72b3b7a05f5960ead440c12528219b5f9afc0c0b"
CROSS_RECEIPT="fa8ccfe40a59f421714e35599fe917ac7585fd9d2faaced0b5cbc6347adc7883"
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def checked(path,sha):
 b=path.read_bytes();assert ident(b)["sha256"]==sha;return json.loads(b)
def upstream(root,lock):
 l=checked(lock,UPSTREAM_LOCK)
 for row in l["main_source_files"]:
  i=ident((root/row["path"]).read_bytes());assert i["git_blob_sha1"]==row["sha"] and i["bytes"]==row["bytes"]
 return l
def p(n,t):return {"name":n,"type":t}
def op(n,args,out=(),**attrs):return {"op":n,"args":args,"out":[p(x,t) for x,t in out],"attrs":attrs}
def const(n,t,v):return op("const",[],[(n,t)],value=v)
def block(n,params,ops,term):return {"id":n,"params":params,"ops":ops,"term":term}
def jump(n,*args):return {"op":"jump","target":n,"args":list(args)}
def branch(c,y,ya,n,na):return {"op":"branch","cond":c,"then":{"target":y,"args":ya},"else":{"target":n,"args":na}}
def ret(n):return {"op":"ret","values":[n]}
def pair(r,o):return [p(r,"readbuf"),p(o,"mutbuf")]
def tupleloop(r,o,n,pos,x):return pair(r,o)+[p(n,"usize"),p(pos,"usize"),p(x,"u32")]
def core():
 params=[p("count","usize"),p("records","readbuf"),p("seed","u32"),p("result","mutbuf")]
 entry=block("entry",params,[const("cap","usize",16),op("compare.le",["count","cap"],[("bounded","bool")])],branch("bounded","extent",["records","result","count","seed"],"bad",["records","result"]))
 extent=block("extent",pair("er","eo")+[p("ec","usize"),p("ex","u32")],[op("buffer.len",["er"],[("elen","usize")]),op("buffer.len",["eo"],[("olen","usize")]),const("five","usize",5),const("four","usize",4),const("zero","usize",0),op("int.mul.wrap",["ec","five"],[("need","usize")]),op("compare.eq",["elen","need"],[("eok","bool")]),op("compare.eq",["olen","four"],[("ook","bool")]),op("bool.and",["eok","ook"],[("match","bool")])],branch("match","loop",["er","eo","need","zero","ex"],"bad",["er","eo"]))
 loop=block("loop",tupleloop("lr","lo","ln","lp","lx"),[op("compare.lt",["lp","ln"],[("more","bool")])],branch("more","tag",["lr","lo","ln","lp","lx"],"finish",["lr","lo","lx"]))
 tag=block("tag",tupleloop("tr","to","tn","tp","tx"),[op("buffer.load",["tr","tp"],[("tagv","u8")]),const("max_tag","u8",4),op("compare.le",["tagv","max_tag"],[("known","bool")])],branch("known","record",["tr","to","tn","tp","tx","tagv"],"bad",["tr","to"]))
 ops=[const("immzero","u32",0)]
 for i in range(4):
  ops += [const(f"off{i}","usize",i+1),op("int.add.wrap",["rp",f"off{i}"],[(f"index{i}","usize")]),op("buffer.load",["rr",f"index{i}"],[(f"raw{i}","u8")]),op("int.cast",[f"raw{i}"],[(f"wide{i}","u32")],mode="wrap"),const(f"shift{i}","u32",8*i),op("int.shl.checked",[f"wide{i}",f"shift{i}"],[(f"part{i}","u32")]),op("bit.or",[f"acc{i-1}" if i else "immzero",f"part{i}"],[(f"acc{i}","u32")])]
 for i,n in enumerate(["int.add.wrap","bit.xor","bit.and","bit.or","int.sub.wrap"]):
  ops.append(op(n,["rx","acc3"],[(f"v{i}","u32")]))
 for i in reversed(range(4)):
  ops += [const(f"t{i}","u8",i),op("compare.eq",["rt",f"t{i}"],[(f"eq{i}","bool")]),op("select",[f"eq{i}",f"v{i}",f"sel{i+1}" if i<3 else "v4"],[(f"sel{i}","u32")])]
 ops += [const("step","usize",5),op("int.add.wrap",["rp","step"],[("next","usize")])]
 record=block("record",tupleloop("rr","ro","rn","rp","rx")+[p("rt","u8")],ops,jump("loop","rr","ro","rn","next","sel0"))
 ops=[const("success","u32",0)]
 for i in range(4):
  ops += [const(f"fshift{i}","u32",i*8),op("int.shr.checked",["fx",f"fshift{i}"],[(f"fw{i}","u32")]),op("int.cast",[f"fw{i}"],[(f"fb{i}","u8")],mode="wrap"),const(f"fi{i}","usize",i),op("buffer.store",["fo",f"fi{i}",f"fb{i}"])]
 finish=block("finish",pair("fr","fo")+[p("fx","u32")],ops,ret("success"))
 bad=block("bad",pair("br","bo"),[const("error","u32",2**32-22)],ret("error"))
 return {"schema":"hepta.hia.program.v8","module":"anonymous_a64_chain_interp","functions":[{"name":EXPORT,"params":params,"returns":["u32"],"effects":["read","write","trap"],"entry":"entry","blocks":[entry,extent,loop,tag,record,finish,bad]}]}
def producer(root,lock,d):
 import builtins
 upstream(root,lock);sys.path.insert(0,str(root));orig=builtins.__import__
 def limited(n,*a,**kw):
  if any(x in n for x in ("llvm","hia_program_native","hia_machine_x64")):raise AssertionError("unselected producer")
  return orig(n,*a,**kw)
 builtins.__import__=limited
 def no_proc(*a,**k):raise AssertionError("external producer")
 S.Popen=no_proc;os.system=no_proc
 from hepta.hia_core_api import build_core
 raw=(json.dumps(core(),sort_keys=True,indent=2)+"\n").encode();(d/"core.json").write_bytes(raw)
 r=build_core(raw,str(d/"core.o"),backend="aarch64-direct",target=TARGET,foreign_buffer_exports=((EXPORT,80),))
 assert r["profile"]=="hepta.hia.program.direct-linux-aarch64-borrowed-bytes-main-reference.v1" and r["exports"]==[EXPORT] and r["claims"]["direct_machine_code"] and not r["claims"]["self_hosted"]
 assert r["object_sha256"]==ident((d/"core.o").read_bytes())["sha256"]
 assert all(ident((root/"hepta"/n).read_bytes())["sha256"]==h for n,h in r["source_identity"].items())
 r.pop("output");(d/"producer.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
if __name__=="__main__" and len(sys.argv)==4:
 producer(*map(P.Path,sys.argv[1:]))
# Independent real target runner. Exact previous ordinary corpus and original C model are pinned.
REFS={
 "src/hia_neutral_u32_chain_interpret_values_v1.hepta":"6913b583cba3fba675df318d7c3dfd71ccb8b4fb",
 "tests/test_hia_neutral_u32_chain_interpret_values_v1.py":"63a7320c91da4e60969e34bcf0ae4b3ee4a75f34",
 "validation/hia-neutral-u32-chain-interpret-values-v1-20261224/receipt.json":"d10c0a12c9b94b2f51d0b4519c95e66b718eff71"}
OLD_C_BLOB="1095ca346101b41cf52c4c4765da2d54253e8ff5"
def harness(programs,seeds):
 pp=",\n".join("{"+",".join("{%d,%dU}"%(t,v) for t,v in x)+"}" if x else "{{0,0U}}" for x in programs)
 return """#include "model.h"
typedef unsigned char U8;typedef unsigned long long U64;typedef unsigned long Size;
extern U64 neutral_a64_chain_interp(Size,const U8*,Size,u32,U8*,Size);
static const unsigned lengths[]={"""+",".join(map(str,map(len,programs)))+"""};
static const struct rec corpus[102][16]={"""+pp+"""};
static const u32 seeds[]={"""+",".join(str(x)+"U" for x in seeds)+"""};
static u32 results[102*1288];
static __attribute__((noreturn)) void fixture_exit(unsigned rc){
 register U64 x0 __asm__("x0")=rc;register U64 x8 __asm__("x8")=93;
 __asm__ volatile("svc 0"::"r"(x0),"r"(x8):"memory");__builtin_unreachable();
}
__attribute__((noreturn)) void abort(void){fixture_exit(77);}
static unsigned write_bytes(const U8*p,Size n){
 while(n){register U64 x0 __asm__("x0")=1;register const U8*x1 __asm__("x1")=p;register Size x2 __asm__("x2")=n;register U64 x8 __asm__("x8")=64;
 __asm__ volatile("svc 0":"+r"(x0):"r"(x1),"r"(x2),"r"(x8):"memory");if(!x0||x0>n)return 1;p+=x0;n-=x0;}return 0;
}
static void fill(U8*p,Size n,U8 v){for(Size i=0;i<n;i++)p[i]=v;}
static int uniform(const U8*p,Size n,U8 v){for(Size i=0;i<n;i++)if(p[i]!=v)return 0;return 1;}
static void wire(U8*b,unsigned pi){for(unsigned i=0;i<lengths[pi];i++){b[i*5]=corpus[pi][i].tag;u32 v=corpus[pi][i].value;for(unsigned j=0;j<4;j++)b[i*5+j+1]=(U8)(v>>(j*8));}}
static unsigned eval_all(void){
 U8 area[112],out[36],before[112];U8*raw=area+16;U8*result=out+16;
 for(unsigned pi=0;pi<102;pi++){
  count=lengths[pi];for(unsigned i=0;i<count;i++)records[i]=corpus[pi][i];
  fill(area,sizeof(area),0x81);wire(raw,pi);for(unsigned k=0;k<sizeof(area);k++)before[k]=area[k];
  for(unsigned i=0;i<1288;i++){
   fill(out,sizeof(out),0xa5);U64 r=neutral_a64_chain_interp(count,count?raw:0,count*5,seeds[i],result,4);if(r)return 3;
   u32 v=0;for(unsigned k=0;k<4;k++)v|=((u32)result[k])<<(8*k);
   u32 want=evaluate(seeds[i]);
#ifdef WRONG_EXPECTED
   if(pi==2 && i==0)want^=1;
#endif
   if(v!=want)return 2;results[pi*1288+i]=v;
   if(!uniform(out,16,0xa5)||!uniform(out+20,16,0xa5))return 4;
  }
  for(unsigned k=0;k<sizeof(area);k++)if(before[k]!=area[k])return 5;
 }
 fill(area,sizeof(area),0x81);wire(raw,1);
 const U64 BAD=0xffffffeaULL;
 #define GUARD(C,V) do{fill(out,sizeof(out),0xa5);for(unsigned k=0;k<sizeof(area);k++)before[k]=area[k];if((C)!=(V))return 6;if(!uniform(out,sizeof(out),0xa5))return 7;for(unsigned k=0;k<sizeof(area);k++)if(before[k]!=area[k])return 8;}while(0)
 GUARD(neutral_a64_chain_interp(17,raw,80,0,result,4),BAD);
 GUARD(neutral_a64_chain_interp(~(Size)0,0,0,0,result,4),BAD);
 GUARD(neutral_a64_chain_interp(16,raw,79,0,result,4),BAD);
 GUARD(neutral_a64_chain_interp(0,raw,1,0,result,4),BAD);
 GUARD(neutral_a64_chain_interp(16,raw,81,0,result,4),1ULL<<32);
 GUARD(neutral_a64_chain_interp(1,0,0,0,result,4),BAD);
 GUARD(neutral_a64_chain_interp(1,raw,4,0,result,4),BAD);
 GUARD(neutral_a64_chain_interp(1,raw,6,0,result,4),BAD);
 GUARD(neutral_a64_chain_interp(0,0,~(Size)0,0,result,4),1ULL<<32);
 GUARD(neutral_a64_chain_interp(1,raw,5,0,result,3),BAD);
 GUARD(neutral_a64_chain_interp(1,raw,5,0,result,5),BAD);
 GUARD(neutral_a64_chain_interp(1,0,5,0,result,4),2ULL<<32);
 GUARD(neutral_a64_chain_interp(1,raw,5,0,0,4),2ULL<<32);
 GUARD(neutral_a64_chain_interp(1,raw,5,0,raw,4),4ULL<<32);
 for(unsigned i=0;i<16;i++)for(unsigned j=0;j<2;j++){wire(raw,1);raw[i*5]=(U8)(j?255:5);GUARD(neutral_a64_chain_interp(16,raw,80,0xffffffffU,result,4),BAD);}
 return write_bytes((const U8*)results,sizeof(results))?9:0;
}
__attribute__((noreturn)) void _start(void){fixture_exit(eval_all());}
"""
def main():
 import ast
 ap=argparse.ArgumentParser()
 for n in ("upstream","source-lock","stage","build","sched-root","root-model","alpine-receipt","alpine-package","alpine-verifier","qemu","cross-receipt","cross-root","prior-runner"):
  ap.add_argument("--"+n,type=P.Path,required=True)
 a=ap.parse_args();stage=a.stage.resolve();d=a.build.resolve();assert d.parent==stage;d.mkdir()
 root=a.upstream.resolve();lock=a.source_lock.resolve();ul=upstream(root,lock)
 inputs=[a.sched_root/path for path in REFS]
 for path,q in zip(REFS,inputs):assert ident(q.read_bytes())["git_blob_sha1"]==REFS[path]
 old=json.loads(inputs[2].read_bytes());assert old["programs"]==102 and old["values_per_program"]==1288
 # Extract only the exact pinned anonymous cases() function, no other lane import.
 tree=ast.parse(inputs[1].read_text());case=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="cases"];assert len(case)==1
 env={"random":random,"MASK":(1<<32)-1};exec(compile(ast.Module(body=case,type_ignores=[]),"<fixed-corpus>","exec"),env)
 programs,seeds=env["cases"]();assert len(programs)==102 and len(seeds)==1288
 assert ident(a.root_model.read_bytes())["git_blob_sha1"]==OLD_C_BLOB
 (d/"model.h").write_bytes(a.root_model.read_bytes());(d/"program.h").write_text("static unsigned count;struct rec {unsigned char tag;unsigned int value;};static struct rec records[16];\n")
 src=d/"driver.c";src.write_text(harness(programs,seeds))
 alp=checked(a.alpine_receipt,ALPINE_RECEIPT);cross=checked(a.cross_receipt,CROSS_RECEIPT);assert ident(a.alpine_verifier.read_bytes())["git_blob_sha1"]==ALPINE_VERIFIER
 sp=importlib.util.spec_from_file_location("alpine",a.alpine_verifier);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 pack=a.alpine_package.resolve();q=a.qemu.resolve();binary,sign=m.signed_verify(pack,d);assert sign==alp["signed_package"] and q.read_bytes()==binary;del binary
 # The prior runner provides exact fixed compiler helpers (ordinary freestanding C only).
 assert ident(a.prior_runner.read_bytes())["git_blob_sha1"]=="b72361ec08993da86ab59712f2273bfa4e03bd4d"
 sp=importlib.util.spec_from_file_location("prior_runner",a.prior_runner);pr=importlib.util.module_from_spec(sp);sp.loader.exec_module(pr)
 deps=[root/row["path"] for row in ul["main_source_files"]]+[lock,a.alpine_receipt,a.cross_receipt,a.alpine_verifier,q,a.prior_runner,a.root_model,*inputs]+[pack/x for x in m.PINS]
 external=sum(v.stat().st_size for v in deps)
 reserve=102*1288*4 # count one transient full transcript in peak bound
 def meter():return pr.guard(stage,external+reserve)
 peak=meter();cc=a.cross_root.resolve();assert ident((cc/"usr/bin/aarch64-linux-gnu-gcc").read_bytes())["sha256"]==cross["cross_compiler"]["sha256"] and ident((cc/"usr/bin/aarch64-linux-gnu-ld").read_bytes())["sha256"]==cross["cross_linker"]["sha256"]
 results=[]
 for name in ("cold_a","cold_b"):
  out=d/name;out.mkdir()
  pr.run(sys.executable,"-B",P.Path(__file__).resolve(),root,lock,out,env={"PATH":"/usr/bin:/bin","PYTHONHASHSEED":"0","PYTHONDONTWRITEBYTECODE":"1"})
  obj=out/"core.o";assert b"AArch64" in pr.run("readelf","-Wh",obj)
  row={}
  for opt in ("O0","O2"):
   exe=out/("driver_"+opt);i=pr.build(cc,src,[obj],exe,opt);r=S.run([str(q),str(exe)],capture_output=True,timeout=30)
   assert r.returncode==0 and not r.stderr and len(r.stdout)==reserve,(name,opt,r.returncode,len(r.stdout),r.stderr)
   assert ident(r.stdout)["sha256"]==old["transcript_sha256"];row[opt]={"artifact":i,"transcript":ident(r.stdout),"calls":102*1288,"C_differentials":102*1288,"actual_no_write_guards":46}
   del r;peak=max(peak,meter())
  # Different expected C result; no original artifact/code changed.
  wrong=out/"wrong.c";wrong.write_bytes(b"#define WRONG_EXPECTED 1\n"+src.read_bytes())
  # Include fixed header using absolute file paths only through a local copied header.
  for fn in ("model.h","program.h"):(out/fn).write_bytes((d/fn).read_bytes())
  i=pr.build(cc,wrong,[obj],out/"wrong","O2");r=S.run([str(q),str(out/"wrong")],capture_output=True,timeout=30);assert r.returncode==2 and not r.stdout and not r.stderr
  row["wrong_expected"]={"artifact":i,"exit":2}
  row["producer"]=json.loads((out/"producer.json").read_bytes());row["object"]=ident(obj.read_bytes());results.append(row);peak=max(peak,meter())
 assert results[0]==results[1]
 for f in (d/"cold_a").iterdir():assert f.read_bytes()==(d/"cold_b"/f.name).read_bytes(),f.name
 rec={"status":"PASS_CURRENT_HOSTED_A64_NEUTRAL_U32_CHAIN_INTERPRETER_USER_EMULATED","reference_commit":"b2f653a49f68010f4f12ea854bac3222c5b56a68","reference_blobs":REFS,"reference_C_model_blob":OLD_C_BLOB,"prior_cross_runner_blob":"b72361ec08993da86ab59712f2273bfa4e03bd4d","current_upstream_source_lock":UPSTREAM_LOCK,"reference_transcript_sha256":old["transcript_sha256"],"exact_programs":102,"values_per_program":1288,"unique_pairs":131376,"actual_A64_HIA_and_C_differential_calls":4*131376,"actual_no_write_guards":4*46,"wrong_expected_exits":2,"current_A64_target_profile":results[0],"source":ident((d/"cold_a/core.json").read_bytes()),"signed_Alpine":sign["binary"],"complete_peak_bytes_including_transient_transcript":peak,"external_input_bytes":external,"budget":BUDGET,"physical_target_HIA":"HOLD","kernel_adoption":"HOLD","scope":"Current hosted A64 Direct v8 ordinary anonymous value interpreter only; explicit status u32 and 4-byte output buffer differ from fixed prior x64 single u64 sentinel ABI, no code emission by interpreter, no actual kernel/system state or general migration. C model compares each actual HIA numeric call, transcript exact prior x64/i386 independent evidence. Prior native backend and all HOLD unchanged."}
 (d/"receipt.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n");meter();print(json.dumps({k:rec[k] for k in ("status","actual_A64_HIA_and_C_differential_calls","actual_no_write_guards","complete_peak_bytes_including_transient_transcript")}))
if __name__=="__main__" and len(sys.argv)>4:main()
