#!/usr/bin/env python3
"""Pinned ordinary anonymous u32 loop interpreter in actual current hosted A64 Direct."""
import argparse,hashlib,importlib.util,json,os,pathlib as P,random,struct,subprocess as S,sys
TARGET="aarch64-unknown-linux-gnu";EXPORT="neutral_a64_loop_interp";BUDGET=15*1024**2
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
def core(prior):
 assert ident(prior.read_bytes())["git_blob_sha1"]=="4c7acd4f020e833ae4e38a18f452df5a9b227ca3"
 sp=importlib.util.spec_from_file_location("prior_chain",prior);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 old=m.core()["functions"][0]["blocks"]
 params=[p("count","usize"),p("records","readbuf"),p("seed","u32"),p("iters","u32"),p("result","mutbuf")]
 entry=block("entry",params,[const("cap","usize",8),op("compare.le",["count","cap"],[("bounded","bool")])],branch("bounded","extent",["records","result","count","seed","iters"],"bad",["records","result"]))
 extent=block("extent",pair("er","eo")+[p("ec","usize"),p("ex","u32"),p("en","u32")],[op("buffer.len",["er"],[("elen","usize")]),op("buffer.len",["eo"],[("olen","usize")]),const("five","usize",5),const("four","usize",4),const("zero","usize",0),op("int.mul.wrap",["ec","five"],[("need","usize")]),op("compare.eq",["elen","need"],[("eok","bool")]),op("compare.eq",["olen","four"],[("ook","bool")]),op("bool.and",["eok","ook"],[("match","bool")])],branch("match","scan",["er","eo","need","zero","ex","en"],"bad",["er","eo"]))
 def pars(r,o,n,pos,x,it):return tupleloop(r,o,n,pos,x)+[p(it,"u32")]
 scan=block("scan",pars("sr","so","sn","sp","sx","si"),[op("compare.lt",["sp","sn"],[("more_tag","bool")])],branch("more_tag","scan_tag",["sr","so","sn","sp","sx","si"],"check_iters",["sr","so","sn","sx","si"]))
 st=block("scan_tag",pars("vr","vo","vn","vp","vx","vi"),[op("buffer.load",["vr","vp"],[("vtag","u8")]),const("vmax","u8",4),op("compare.le",["vtag","vmax"],[("valid_tag","bool")]),const("vstep","usize",5),op("int.add.wrap",["vp","vstep"],[("vnext","usize")])],branch("valid_tag","scan",["vr","vo","vn","vnext","vx","vi"],"bad",["vr","vo"]))
 chk=block("check_iters",pair("cr","co")+[p("cn","usize"),p("cx","u32"),p("ci","u32")],[const("limit","u32",16),op("compare.le",["ci","limit"],[("within","bool")])],branch("within","round",["cr","co","cn","cx","ci"],"status_one",["cr","co"]))
 status=block("status_one",pair("xr","xo"),[const("one_status","u32",1)],ret("one_status"))
 rnd=block("round",pair("qr","qo")+[p("qn","usize"),p("qx","u32"),p("qi","u32")],[const("qzero","u32",0),const("qpos","usize",0),op("compare.ne",["qi","qzero"],[("qmore","bool")])],branch("qmore","loop",["qr","qo","qn","qpos","qx","qi"],"finish",["qr","qo","qx"]))
 lp=block("loop",pars("lr","lo","ln","lp","lx","li"),[op("compare.lt",["lp","ln"],[("more","bool")])],branch("more","tag",["lr","lo","ln","lp","lx","li"],"next_round",["lr","lo","ln","lx","li"]))
 tg=block("tag",pars("tr","to","tn","tp","tx","ti"),[op("buffer.load",["tr","tp"],[("tagv","u8")]),const("max_tag","u8",4),op("compare.le",["tagv","max_tag"],[("known","bool")])],branch("known","record",["tr","to","tn","tp","tx","tagv","ti"],"bad",["tr","to"]))
 rec=old[4];rec["params"].append(p("ri","u32"))
 # Exact old record loads and immediate reconstruction remain, as does full
 # preflight and per-iteration tag validation. Only pure total u32 operations
 # are conditionally evaluated instead of computing all five before selects.
 assert [q["op"] for q in rec["ops"] if q["out"] and q["out"][0]["name"] in ("v0","v1","v2","v3","v4")]==["int.add.wrap","bit.xor","bit.and","bit.or","int.sub.wrap"]
 pos=next(i for i,q in enumerate(rec["ops"]) if q["out"] and q["out"][0]["name"]=="v0")
 rec["ops"]=rec["ops"][:pos]+rec["ops"][-2:]
 rec["term"]=jump("pick0","rr","ro","rn","next","rx","acc3","rt","ri")
 branches=[]
 def pickpars(i):
  k=f"q{i}";return pair(k+"r",k+"o")+[p(k+"n","usize"),p(k+"p","usize"),p(k+"x","u32"),p(k+"v","u32"),p(k+"tag","u8"),p(k+"it","u32")]
 for i,operation in enumerate(["int.add.wrap","bit.xor","bit.and","bit.or","int.sub.wrap"]):
  k=f"q{i}";l=f"a{i}";args=[k+x for x in ("r","o","n","p","x","v","it")]
  pars=pair(l+"r",l+"o")+[p(l+"n","usize"),p(l+"p","usize"),p(l+"x","u32"),p(l+"v","u32"),p(l+"it","u32")]
  branches.append(block("apply"+str(i),pars,[op(operation,[l+"x",l+"v"],[(l+"val","u32")])],jump("loop",l+"r",l+"o",l+"n",l+"p",l+"val",l+"it")))
  if i<4:
   branches.append(block("pick"+str(i),pickpars(i),[const(k+"const","u8",i),op("compare.eq",[k+"tag",k+"const"],[(k+"eq","bool")])],branch(k+"eq","apply"+str(i),args,"pick"+str(i+1),[k+x for x in ("r","o","n","p","x","v","tag","it")])))
  else:branches.append(block("pick4",pickpars(4),[],jump("apply4",*args)))
 nxt=block("next_round",pair("nr","no")+[p("nn","usize"),p("nx","u32"),p("ni","u32")],[const("decr","u32",1),op("int.sub.wrap",["ni","decr"],[("remaining","u32")])],jump("round","nr","no","nn","nx","remaining"))
 return {"schema":"hepta.hia.program.v8","module":"anonymous_a64_loop_interp","functions":[{"name":EXPORT,"params":params,"returns":["u32"],"effects":["read","write","trap"],"entry":"entry","blocks":[entry,extent,scan,st,chk,status,rnd,lp,tg,rec,nxt]+branches+old[5:]}]}
def producer(root,lock,d,prior):
 import builtins
 upstream(root,lock);sys.path.insert(0,str(root));orig=builtins.__import__
 def limited(n,*a,**kw):
  if any(x in n for x in ("llvm","hia_program_native","hia_machine_x64")):raise AssertionError("unselected producer")
  return orig(n,*a,**kw)
 builtins.__import__=limited
 def no_proc(*a,**k):raise AssertionError("external producer")
 S.Popen=no_proc;os.system=no_proc
 from hepta.hia_core_api import build_core
 raw=(json.dumps(core(prior),sort_keys=True,indent=2)+"\n").encode();(d/"core.json").write_bytes(raw)
 r=build_core(raw,str(d/"core.o"),backend="aarch64-direct",target=TARGET,foreign_buffer_exports=((EXPORT,40),))
 assert r["profile"]=="hepta.hia.program.direct-linux-aarch64-borrowed-bytes-main-reference.v1" and r["exports"]==[EXPORT] and r["claims"]["direct_machine_code"] and not r["claims"]["self_hosted"]
 assert r["object_sha256"]==ident((d/"core.o").read_bytes())["sha256"]
 assert all(ident((root/"hepta"/n).read_bytes())["sha256"]==h for n,h in r["source_identity"].items())
 r.pop("output");(d/"producer.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
if __name__=="__main__" and len(sys.argv)==5 and not sys.argv[1].startswith("--"):
 producer(*map(P.Path,sys.argv[1:]))
# Independent real target runner. Exact previous ordinary corpus and original C model are pinned.
REFS={
 "src/hia_neutral_u32_loop_interpret_values_v1.hepta":"0b5bc45e9a3e27cba30329d7ea3bb10e0f7e5a1b",
 "tests/test_hia_neutral_u32_loop_interpret_values_v1.py":"6620556cff3c6b28b0a5dae395b2983ddf37de29",
 "validation/hia-neutral-u32-loop-interpret-values-v1-20261224/receipt.json":"68b39fe814a38b0c7f10d026782fd7a0036a4ab3"}
OLD_C_BLOB="224c2a95fa8bfa78b1715c1c52327d90d574ad74"
def harness(programs,seeds):
 pp=",\n".join("{"+",".join("{%d,%dU}"%(t,v) for t,v in x)+"}" if x else "{{0,0U}}" for x in programs)
 return """#include "model.h"
typedef unsigned char U8;typedef unsigned long long U64;typedef unsigned long Size;
extern U64 neutral_a64_loop_interp(Size,const U8*,Size,u32,u32,U8*,Size);
static const unsigned lengths[]={"""+",".join(map(str,map(len,programs)))+"""};
static const struct rec corpus[73][8]={"""+pp+"""};
static const u32 seeds[]={"""+",".join(str(x)+"U" for x,n in seeds)+"""};
static const u32 iterations[]={"""+",".join(str(n)+"U" for x,n in seeds)+"""};
static u64 results[9880];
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
 U8 area[72],out[36],before[72];U8*raw=area+16;U8*result=out+16;unsigned status1=0;
 for(unsigned pi=0;pi<73;pi++){
  count=lengths[pi];for(unsigned i=0;i<count;i++)records[i]=corpus[pi][i];
  fill(area,sizeof(area),0x81);wire(raw,pi);for(unsigned k=0;k<sizeof(area);k++)before[k]=area[k];
  for(unsigned i=0;i<9880;i++){
   u32 x=seeds[i],n=iterations[i];fill(out,sizeof(out),0xa5);U64 z=neutral_a64_loop_interp(count,count?raw:0,count*5,x,n,result,4);
   u64 v=0;if(n>16){if(z!=1||!uniform(out,sizeof(out),0xa5))return 3;v=(u64)1<<32;status1++;}
   else{if(z)return 3;for(unsigned k=0;k<4;k++)v|=((u64)result[k])<<(8*k);}
   u64 want=evaluate(x,n);
#ifdef WRONG_EXPECTED
   if(pi==0 && i==0)want^=1;
#endif
   if(v!=want)return 2;results[i]=v;
   if(!uniform(out,16,0xa5)||!uniform(out+20,16,0xa5))return 4;
  }
  for(unsigned k=0;k<sizeof(area);k++)if(before[k]!=area[k])return 5;
  if(write_bytes((const U8*)results,sizeof(results)))return 9;
 }
 if(status1!=75920)return 10;
 fill(area,sizeof(area),0x81);wire(raw,1);
 const U64 BAD=0xffffffeaULL;
 #define GUARD(C,V) do{fill(out,sizeof(out),0xa5);for(unsigned k=0;k<sizeof(area);k++)before[k]=area[k];if((C)!=(V))return 6;if(!uniform(out,sizeof(out),0xa5))return 7;for(unsigned k=0;k<sizeof(area);k++)if(before[k]!=area[k])return 8;}while(0)
 for(unsigned k=0;k<2;k++){u32 n=k?17:0;
 GUARD(neutral_a64_loop_interp(9,raw,40,0,n,result,4),BAD);
 GUARD(neutral_a64_loop_interp(~(Size)0,0,0,0,n,result,4),BAD);
 GUARD(neutral_a64_loop_interp(8,raw,39,0,n,result,4),BAD);
 GUARD(neutral_a64_loop_interp(0,raw,1,0,n,result,4),BAD);
 GUARD(neutral_a64_loop_interp(8,raw,41,0,n,result,4),1ULL<<32);
 GUARD(neutral_a64_loop_interp(1,0,0,0,n,result,4),BAD);
 GUARD(neutral_a64_loop_interp(1,raw,4,0,n,result,4),BAD);
 GUARD(neutral_a64_loop_interp(1,raw,6,0,n,result,4),BAD);
 GUARD(neutral_a64_loop_interp(0,0,~(Size)0,0,n,result,4),1ULL<<32);
 }
 GUARD(neutral_a64_loop_interp(1,raw,5,0,0,result,3),BAD);
 GUARD(neutral_a64_loop_interp(1,raw,5,0,0,result,5),BAD);
 GUARD(neutral_a64_loop_interp(1,0,5,0,0,result,4),2ULL<<32);
 GUARD(neutral_a64_loop_interp(1,raw,5,0,0,0,4),2ULL<<32);
 GUARD(neutral_a64_loop_interp(1,raw,5,0,0,raw,4),4ULL<<32);
 for(unsigned i=0;i<8;i++)for(unsigned j=0;j<2;j++){wire(raw,1);raw[i*5]=(U8)(j?255:5);for(unsigned k=0;k<3;k++)GUARD(neutral_a64_loop_interp(8,raw,40,0xffffffffU,k==2?17:k,result,4),BAD);}
 return 0;
}
__attribute__((noreturn)) void _start(void){fixture_exit(eval_all());}
"""
def streamed(q,exe,expect_size,deadline=180):
 import selectors,time
 h=hashlib.sha256();s=hashlib.sha1(b"blob "+str(expect_size).encode()+b"\0");total=0;stderr=0
 with S.Popen([str(q),str(exe)],stdout=S.PIPE,stderr=S.PIPE) as proc:
  until=time.monotonic()+deadline
  with selectors.DefaultSelector() as poll:
   for f in (proc.stdout,proc.stderr):poll.register(f,selectors.EVENT_READ)
   try:
    while poll.get_map():
     t=until-time.monotonic();assert t>0,"target timeout"
     for key,_ in poll.select(t):
      data=os.read(key.fileobj.fileno(),65536)
      if not data:poll.unregister(key.fileobj);continue
      if key.fileobj is proc.stdout:
       total+=len(data);assert total<=expect_size;h.update(data);s.update(data)
      else:stderr+=len(data);assert stderr==0
    rc=proc.wait(timeout=max(1,until-time.monotonic()))
   except BaseException:
    proc.kill();raise
 return rc,{"bytes":total,"sha256":h.hexdigest(),"git_blob_sha1":s.hexdigest()}
def main():
 import ast,time
 ap=argparse.ArgumentParser()
 for n in ("upstream","source-lock","stage","build","sched-root","root-model","alpine-receipt","alpine-package","alpine-verifier","qemu","cross-receipt","cross-root","prior-runner","prior-chain","original-loop-runner","workspace"):
  ap.add_argument("--"+n,type=P.Path,required=True)
 a=ap.parse_args();stage=a.stage.resolve();d=a.build.resolve();assert d.parent==stage;d.mkdir()
 root=a.upstream.resolve();lock=a.source_lock.resolve();ul=upstream(root,lock)
 assert ident(a.original_loop_runner.read_bytes())["git_blob_sha1"]=="c04d8f99c25dee326b7dca6ed3144e4de21e8169"
 inputs=[a.sched_root/path for path in REFS]
 for path,q in zip(REFS,inputs):assert ident(q.read_bytes())["git_blob_sha1"]==REFS[path]
 old=json.loads(inputs[2].read_bytes());assert old["programs"]==73 and old["values_per_program"]==9880
 # Extract only the exact pinned anonymous cases() function, no other lane import.
 tree=ast.parse(inputs[1].read_text());case=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="cases"];assert len(case)==1
 env={"random":random,"MASK":(1<<32)-1};exec(compile(ast.Module(body=case,type_ignores=[]),"<fixed-corpus>","exec"),env)
 programs,seeds=env["cases"]();assert len(programs)==73 and len(seeds)==9880
 assert ident(a.root_model.read_bytes())["git_blob_sha1"]==OLD_C_BLOB
 (d/"model.h").write_bytes(a.root_model.read_bytes());(d/"program.h").write_text("static unsigned count;struct rec {unsigned char tag;unsigned int value;};static struct rec records[8];\n")
 src=d/"driver.c";src.write_text(harness(programs,seeds))
 alp=checked(a.alpine_receipt,ALPINE_RECEIPT);cross=checked(a.cross_receipt,CROSS_RECEIPT);assert ident(a.alpine_verifier.read_bytes())["git_blob_sha1"]==ALPINE_VERIFIER
 sp=importlib.util.spec_from_file_location("alpine",a.alpine_verifier);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 pack=a.alpine_package.resolve();q=a.qemu.resolve();binary,sign=m.signed_verify(pack,d);assert sign==alp["signed_package"] and q.read_bytes()==binary;del binary
 # The prior runner provides exact fixed compiler helpers (ordinary freestanding C only).
 assert ident(a.prior_runner.read_bytes())["git_blob_sha1"]=="b72361ec08993da86ab59712f2273bfa4e03bd4d"
 sp=importlib.util.spec_from_file_location("prior_runner",a.prior_runner);pr=importlib.util.module_from_spec(sp);sp.loader.exec_module(pr)
 deps=[root/row["path"] for row in ul["main_source_files"]]+[lock,a.alpine_receipt,a.cross_receipt,a.alpine_verifier,q,a.prior_runner,a.prior_chain,a.original_loop_runner,a.root_model,*inputs]+[pack/x for x in m.PINS]
 external=sum(v.stat().st_size for v in deps)
 reserve=9880*8+2*65536 # target single program chunk, one host read and bounded pipe buffer
 expected_size=73*9880*8
 def meter():
  st=os.statvfs(a.workspace);assert st.f_bavail*st.f_frsize>=5.3*(1<<30) and st.f_favail>=70000
  n=external+reserve+sum(x.stat().st_size for x in stage.rglob("*") if x.is_file())
  assert n<=BUDGET
  return n
 peak=meter();cc=a.cross_root.resolve();assert ident((cc/"usr/bin/aarch64-linux-gnu-gcc").read_bytes())["sha256"]==cross["cross_compiler"]["sha256"] and ident((cc/"usr/bin/aarch64-linux-gnu-ld").read_bytes())["sha256"]==cross["cross_linker"]["sha256"]
 results=[]
 for name in ("cold_a","cold_b"):
  out=d/name;out.mkdir()
  pr.run(sys.executable,"-B",P.Path(__file__).resolve(),root,lock,out,a.prior_chain.resolve(),env={"PATH":"/usr/bin:/bin","PYTHONHASHSEED":"0","PYTHONDONTWRITEBYTECODE":"1"})
  obj=out/"core.o";assert b"AArch64" in pr.run("readelf","-Wh",obj)
  row={}
  for opt in ("O0","O2"):
   exe=out/("driver_"+opt);i=pr.build(cc,src,[obj],exe,opt);rc,transcript=streamed(q,exe,expected_size)
   assert rc==0 and transcript["bytes"]==expected_size,(name,opt,rc,transcript)
   assert transcript["sha256"]==old["transcript_sha256"];row[opt]={"artifact":i,"transcript":transcript,"calls":73*9880,"C_differentials":73*9880,"actual_no_write_guards":71,"status1_rows":75920,"malformed_before_status1":25}
   peak=max(peak,meter())
  # Different expected C result; no original artifact/code changed.
  wrong=out/"wrong.c";wrong.write_bytes(b"#define WRONG_EXPECTED 1\n"+src.read_bytes())
  # Include fixed header using absolute file paths only through a local copied header.
  for fn in ("model.h","program.h"):(out/fn).write_bytes((d/fn).read_bytes())
  i=pr.build(cc,wrong,[obj],out/"wrong","O2");r=S.run([str(q),str(out/"wrong")],capture_output=True,timeout=30);assert r.returncode==2 and not r.stdout and not r.stderr
  row["wrong_expected"]={"artifact":i,"exit":2}
  row["producer"]=json.loads((out/"producer.json").read_bytes());row["object"]=ident(obj.read_bytes());results.append(row);peak=max(peak,meter())
 assert results[0]==results[1]
 for f in (d/"cold_a").iterdir():assert f.read_bytes()==(d/"cold_b"/f.name).read_bytes(),f.name
 rec={"optimization":"Select only the matched original total pure u32 operation; all existing validation and record accesses unchanged","status":"PASS_CURRENT_HOSTED_A64_NEUTRAL_U32_LOOP_SELECTED_OP_USER_EMULATED","reference_commit":"7b8d3dca290734a782d664eb37350ff1393b0e02","reference_blobs":REFS,"reference_C_model_blob":OLD_C_BLOB,"prior_cross_runner_blob":"b72361ec08993da86ab59712f2273bfa4e03bd4d","current_upstream_source_lock":UPSTREAM_LOCK,"reference_transcript_sha256":old["transcript_sha256"],"exact_programs":73,"values_per_program":9880,"unique_pairs":721240,"status1_rows_per_run":75920,"actual_A64_HIA_and_C_differential_calls":4*721240,"actual_no_write_guards":4*71,"actual_malformed_before_status1":4*25,"streamed_transcript_bytes_per_run":expected_size,"stream_chunk_reserve":reserve,"wrong_expected_exits":2,"current_A64_target_profile":results[0],"source":ident((d/"cold_a/core.json").read_bytes()),"signed_Alpine":sign["binary"],"complete_peak_bytes_including_transient_transcript":peak,"external_input_bytes":external,"budget":BUDGET,"physical_target_HIA":"HOLD","kernel_adoption":"HOLD","scope":"Current hosted A64 Direct v8 ordinary anonymous value interpreter only; explicit status u32 and 4-byte output buffer differ from fixed prior x64 single u64 sentinel ABI, no code emission by interpreter, no actual kernel/system state or general migration. C model compares each actual HIA numeric call, transcript exact prior x64/i386 independent evidence. Prior native backend and all HOLD unchanged."}
 (d/"receipt.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n");meter();print(json.dumps({k:rec[k] for k in ("status","actual_A64_HIA_and_C_differential_calls","actual_no_write_guards","complete_peak_bytes_including_transient_transcript")}),flush=True)
 # Paired timing under the same target compiler, caller and authenticated QEMU.
 # Preserve the first nondeterministic actual timing, never claim byte-identical
 # timing. Both arms must reproduce the complete original normalized transcript.
 orig=d/"baseline";orig.mkdir()
 pr.run(sys.executable,"-B",a.original_loop_runner.resolve(),root,lock,orig,a.prior_chain.resolve(),env={"PATH":"/usr/bin:/bin","PYTHONHASHSEED":"0","PYTHONDONTWRITEBYTECODE":"1"})
 assert ident((orig/"core.o").read_bytes())["sha256"]=="0ed9751dff9c4fd5a58e44a2b15d1b833f818e9ee62293b7022619fcd4dcecae"
 refexe=orig/"driver_O2";pr.build(cc,src,[orig/"core.o"],refexe,"O2")
 exes={"original":refexe,"selected":d/"cold_a/driver_O2"}
 saved_affinity=os.sched_getaffinity(0);core_cpu=min(saved_affinity)
 os.sched_setaffinity(0,{core_cpu})
 try:
  paired=[]
  for order in ("ABBA","BAAB"):
   for arm in order:
    name="original" if arm=="A" else "selected"
    begin=time.perf_counter_ns();rc,transcript=streamed(q,exes[name],expected_size);dur=time.perf_counter_ns()-begin
    assert rc==0 and transcript["sha256"]==old["transcript_sha256"] and transcript["bytes"]==expected_size
    paired.append({"order":order,"arm":name,"elapsed_ns":dur,"transcript_sha256":transcript["sha256"]})
 finally:os.sched_setaffinity(0,saved_affinity)
 import statistics
 aa=[x["elapsed_ns"] for x in paired if x["arm"]=="original"];bb=[x["elapsed_ns"] for x in paired if x["arm"]=="selected"]
 cost={"scope":"Actual full ordinary neutral A64 QEMU user-mode end-to-end corpus paired on one existing CPU affinity; includes original C comparison, bounded transcript streaming, guards and QEMU process startup. Not production, no inference of pure compiler/backend speed. Timing nondeterministic, preserve first measurement.","actual_runs":paired,"before_median_ns":statistics.median(aa),"after_median_ns":statistics.median(bb),"observed_ratio_before_over_after":statistics.median(aa)/statistics.median(bb),"equal_complete_transcripts":True,"peak_bytes_with_cost":meter(),"budget":BUDGET}
 (d/"cost.json").write_text(json.dumps(cost,sort_keys=True,indent=2)+"\n");print(json.dumps(cost),flush=True)
if __name__=="__main__" and len(sys.argv)>5:main()
