#!/usr/bin/env python3
"""Pinned ordinary anonymous u32 branch interpreter in actual current hosted A64 Direct."""
import argparse,hashlib,importlib.util,json,os,pathlib as P,random,struct,subprocess as S,sys
TARGET="aarch64-unknown-linux-gnu";EXPORT="neutral_a64_branch_interp";BUDGET=15*1024**2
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
 spec=importlib.util.spec_from_file_location("prior_chain",prior);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 # Reuse exact previously qualified selected-chain blocks; only branch header and
 # whole-tag scan change. No old source altered or private operations.
 old=m.core()["functions"][0]["blocks"]
 params=[p("records","readbuf"),p("seed","u32"),p("result","mutbuf")]
 entry=block("entry",params,[op("buffer.len",["records"],[("il","usize")]),op("buffer.len",["result"],[("ol","usize")]),const("six","usize",6),const("four","usize",4),op("compare.ge",["il","six"],[("minok","bool")]),op("compare.eq",["ol","four"],[("outok","bool")]),op("bool.and",["minok","outok"],[("valid","bool")])],branch("valid","header",["records","result","seed","il"],"bad",["records","result"]))
 ops=[]
 for i in range(6):
  ops += [const(f"hi{i}","usize",i),op("buffer.load",["hr",f"hi{i}"],[(f"hb{i}","u8")])]
 ops += [const("eight","u8",8),op("compare.le",["hb0","eight"],[("lok","bool")]),op("compare.le",["hb1","eight"],[("rok","bool")]),op("bool.and",["lok","rok"],[("counts","bool")])]
 header=block("header",pair("hr","ho")+[p("hx","u32"),p("hl","usize")],ops,branch("counts","extent",["hr","ho","hx","hl",*["hb"+str(i) for i in range(6)]],"bad",["hr","ho"]))
 ops=[const("five","usize",5),const("six_e","usize",6),op("int.cast",["eb0"],[("lc","usize")],mode="wrap"),op("int.cast",["eb1"],[("rc","usize")],mode="wrap"),op("int.mul.wrap",["lc","five"],[("lb","usize")]),op("int.mul.wrap",["rc","five"],[("rb","usize")]),op("int.add.wrap",["six_e","lb"],[("mid","usize")]),op("int.add.wrap",["mid","rb"],[("end","usize")]),op("compare.eq",["el","end"],[("extent_ok","bool")]),const("zt","u32",0)]
 for i in range(4):
  ops += [op("int.cast",[f"eb{i+2}"],[(f"eb32_{i}","u32")],mode="wrap"),const(f"sft{i}","u32",8*i),op("int.shl.checked",[f"eb32_{i}",f"sft{i}"],[(f"part_t{i}","u32")]),op("bit.or",[f"thr{i-1}" if i else "zt",f"part_t{i}"],[(f"thr{i}","u32")])]
 ops += [op("compare.lt",["ex","thr3"],[("left","bool")]),op("select",["left","six_e","mid"],[("begin_sel","usize")]),op("select",["left","mid","end"],[("end_sel","usize")])]
 extent=block("extent",pair("er","eo")+[p("ex","u32"),p("el","usize")]+[p(f"eb{i}","u8") for i in range(6)],ops,branch("extent_ok","scan",["er","eo","ex","end","six_e","begin_sel","end_sel"],"bad",["er","eo"]))
 def pars(r,o,x,n,pos,s,e):return pair(r,o)+[p(x,"u32"),p(n,"usize"),p(pos,"usize"),p(s,"usize"),p(e,"usize")]
 scan=block("scan",pars("sr","so","sx","sn","sp","ss","se"),[op("compare.lt",["sp","sn"],[("remaining","bool")])],branch("remaining","scan_tag",["sr","so","sx","sn","sp","ss","se"],"loop",["sr","so","se","ss","sx"]))
 st=block("scan_tag",pars("vr","vo","vx","vn","vp","vs","ve"),[op("buffer.load",["vr","vp"],[("vtag","u8")]),const("vmax","u8",4),op("compare.le",["vtag","vmax"],[("valid_tag","bool")]),const("vstep","usize",5),op("int.add.wrap",["vp","vstep"],[("vnext","usize")])],branch("valid_tag","scan",["vr","vo","vx","vn","vnext","vs","ve"],"bad",["vr","vo"]))
 return {"schema":"hepta.hia.program.v8","module":"anonymous_a64_branch_interp","functions":[{"name":EXPORT,"params":params,"returns":["u32"],"effects":["read","write","trap"],"entry":"entry","blocks":[entry,header,extent,scan,st]+old[2:]}]}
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
 r=build_core(raw,str(d/"core.o"),backend="aarch64-direct",target=TARGET,foreign_buffer_exports=((EXPORT,86),))
 assert r["profile"]=="hepta.hia.program.direct-linux-aarch64-borrowed-bytes-main-reference.v1" and r["exports"]==[EXPORT] and r["claims"]["direct_machine_code"] and not r["claims"]["self_hosted"]
 assert r["object_sha256"]==ident((d/"core.o").read_bytes())["sha256"]
 assert all(ident((root/"hepta"/n).read_bytes())["sha256"]==h for n,h in r["source_identity"].items())
 r.pop("output");(d/"producer.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
if __name__=="__main__" and len(sys.argv)==5 and not sys.argv[1].startswith("--"):
 producer(*map(P.Path,sys.argv[1:]))
# Independent real target runner. Exact previous ordinary corpus and original C model are pinned.
REFS={
 "src/hia_neutral_u32_branch_interpret_values_v1.hepta":"14992b8b7ec4cefc556397e9c2f4d9d08c27c288",
 "tests/test_hia_neutral_u32_branch_interpret_values_v1.py":"60925da93f8bbfd7187d5d74ea13acbe678e4b80",
 "validation/hia-neutral-u32-branch-interpret-values-v1-20261224/receipt.json":"9fc805877c4c88f388a7ac445a5a6829f9bf7288"}
OLD_C_BLOB="d4d0c77a4161da37ac5a52709036219c07029ba2"
def harness(programs,seeds):
 pp=",\n".join("{"+",".join("{%d,%dU}"%(t,v) for t,v in l+r)+"}" if l or r else "{{0,0U}}" for _,l,r in programs)
 return """#include "model.h"
typedef unsigned char U8;typedef unsigned long long U64;typedef unsigned long Size;
extern U64 neutral_a64_branch_interp(const U8*,Size,u32,U8*,Size);
static const unsigned lefts[]={"""+",".join(str(len(l)) for _,l,r in programs)+"""};
static const unsigned rights[]={"""+",".join(str(len(r)) for _,l,r in programs)+"""};
static const u32 thresholds[]={"""+",".join(str(t)+"U" for t,l,r in programs)+"""};
static const struct rec corpus[89][16]={"""+pp+"""};
static const u32 seeds[]={"""+",".join(str(x)+"U" for x in seeds)+"""};
static u32 results[89*1291];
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
static void wire(U8*b,unsigned pi){b[0]=lefts[pi];b[1]=rights[pi];for(unsigned j=0;j<4;j++)b[2+j]=(U8)(thresholds[pi]>>(j*8));for(unsigned i=0;i<lefts[pi]+rights[pi];i++){b[6+i*5]=corpus[pi][i].tag;u32 v=corpus[pi][i].value;for(unsigned j=0;j<4;j++)b[7+i*5+j]=(U8)(v>>(j*8));}}
static unsigned eval_all(void){
 U8 area[118],out[36],before[118];U8*raw=area+16;U8*result=out+16;unsigned l=0,r=0;
 for(unsigned pi=0;pi<89;pi++){
  threshold=thresholds[pi];left_count=lefts[pi];right_count=rights[pi];for(unsigned i=0;i<left_count+right_count;i++)records[i]=corpus[pi][i];
  fill(area,sizeof(area),0x81);wire(raw,pi);for(unsigned k=0;k<sizeof(area);k++)before[k]=area[k];
  for(unsigned i=0;i<1291;i++){
   u32 x=i<8?seeds[i]:(i==8?threshold-1U:(i==9?threshold:(i==10?threshold+1U:seeds[i-3])));
   if(x<threshold)l++;else r++;
   fill(out,sizeof(out),0xa5);U64 z=neutral_a64_branch_interp(raw,6+(left_count+right_count)*5,x,result,4);if(z)return 3;
   u32 v=0;for(unsigned k=0;k<4;k++)v|=((u32)result[k])<<(8*k);
   u32 want=evaluate(x);
#ifdef WRONG_EXPECTED
   if(pi==2 && i==0)want^=1;
#endif
   if(v!=want)return 2;results[pi*1291+i]=v;
   if(!uniform(out,16,0xa5)||!uniform(out+20,16,0xa5))return 4;
  }
  for(unsigned k=0;k<sizeof(area);k++)if(before[k]!=area[k])return 5;
 }
 if(l!=65251||r!=49648)return 10;
 fill(area,sizeof(area),0x81);wire(raw,1);
 const U64 BAD=0xffffffeaULL;
 #define GUARD(C,V) do{fill(out,sizeof(out),0xa5);for(unsigned k=0;k<sizeof(area);k++)before[k]=area[k];if((C)!=(V))return 6;if(!uniform(out,sizeof(out),0xa5))return 7;for(unsigned k=0;k<sizeof(area);k++)if(before[k]!=area[k])return 8;}while(0)
 GUARD(neutral_a64_branch_interp(0,0,0,result,4),BAD);
 GUARD(neutral_a64_branch_interp(raw,1,0,result,4),BAD);
 GUARD(neutral_a64_branch_interp(raw,5,0,result,4),BAD);
 GUARD(neutral_a64_branch_interp(raw,87,0,result,4),1ULL<<32);
 GUARD(neutral_a64_branch_interp(0,~(Size)0,0,result,4),1ULL<<32);
 GUARD(neutral_a64_branch_interp(raw,6,0,result,4),BAD);
 GUARD(neutral_a64_branch_interp(raw,7,0,result,4),BAD);
 GUARD(neutral_a64_branch_interp(raw,80,0,result,4),BAD);
 GUARD(neutral_a64_branch_interp(raw,85,0,result,4),BAD);
 GUARD(neutral_a64_branch_interp(raw,86,0,result,3),BAD);
 GUARD(neutral_a64_branch_interp(raw,86,0,result,5),BAD);
 GUARD(neutral_a64_branch_interp(0,86,0,result,4),2ULL<<32);
 GUARD(neutral_a64_branch_interp(raw,86,0,0,4),2ULL<<32);
 GUARD(neutral_a64_branch_interp(raw,86,0,raw,4),4ULL<<32);
 for(unsigned i=0;i<16;i++)for(unsigned j=0;j<2;j++){wire(raw,1);raw[6+i*5]=(U8)(j?255:5);GUARD(neutral_a64_branch_interp(raw,86,0,result,4),BAD);GUARD(neutral_a64_branch_interp(raw,86,thresholds[1],result,4),BAD);}
 for(unsigned i=0;i<2;i++)for(unsigned j=0;j<2;j++){wire(raw,1);raw[i]=(U8)(j?255:9);GUARD(neutral_a64_branch_interp(raw,86,0,result,4),BAD);}
 return write_bytes((const U8*)results,sizeof(results))?9:0;
}
__attribute__((noreturn)) void _start(void){fixture_exit(eval_all());}
"""
def main():
 import ast
 ap=argparse.ArgumentParser()
 for n in ("upstream","source-lock","stage","build","sched-root","root-model","alpine-receipt","alpine-package","alpine-verifier","qemu","cross-receipt","cross-root","prior-runner","prior-chain"):
  ap.add_argument("--"+n,type=P.Path,required=True)
 a=ap.parse_args();stage=a.stage.resolve();d=a.build.resolve();assert d.parent==stage;d.mkdir()
 root=a.upstream.resolve();lock=a.source_lock.resolve();ul=upstream(root,lock)
 inputs=[a.sched_root/path for path in REFS]
 for path,q in zip(REFS,inputs):assert ident(q.read_bytes())["git_blob_sha1"]==REFS[path]
 old=json.loads(inputs[2].read_bytes());assert old["programs"]==89 and old["values_per_program"]==1291
 # Extract only the exact pinned anonymous cases() function, no other lane import.
 tree=ast.parse(inputs[1].read_text());case=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="cases"];assert len(case)==1
 env={"random":random,"MASK":(1<<32)-1};exec(compile(ast.Module(body=case,type_ignores=[]),"<fixed-corpus>","exec"),env)
 programs,seeds=env["cases"]();assert len(programs)==89 and len(seeds)==1288
 assert ident(a.root_model.read_bytes())["git_blob_sha1"]==OLD_C_BLOB
 (d/"model.h").write_bytes(a.root_model.read_bytes());(d/"program.h").write_text("static unsigned threshold,left_count,right_count;struct rec {unsigned char tag;unsigned int value;};static struct rec records[16];\n")
 src=d/"driver.c";src.write_text(harness(programs,seeds))
 alp=checked(a.alpine_receipt,ALPINE_RECEIPT);cross=checked(a.cross_receipt,CROSS_RECEIPT);assert ident(a.alpine_verifier.read_bytes())["git_blob_sha1"]==ALPINE_VERIFIER
 sp=importlib.util.spec_from_file_location("alpine",a.alpine_verifier);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 pack=a.alpine_package.resolve();q=a.qemu.resolve();binary,sign=m.signed_verify(pack,d);assert sign==alp["signed_package"] and q.read_bytes()==binary;del binary
 # The prior runner provides exact fixed compiler helpers (ordinary freestanding C only).
 assert ident(a.prior_runner.read_bytes())["git_blob_sha1"]=="b72361ec08993da86ab59712f2273bfa4e03bd4d"
 sp=importlib.util.spec_from_file_location("prior_runner",a.prior_runner);pr=importlib.util.module_from_spec(sp);sp.loader.exec_module(pr)
 deps=[root/row["path"] for row in ul["main_source_files"]]+[lock,a.alpine_receipt,a.cross_receipt,a.alpine_verifier,q,a.prior_runner,a.prior_chain,a.root_model,*inputs]+[pack/x for x in m.PINS]
 external=sum(v.stat().st_size for v in deps)
 reserve=89*1291*4 # count one transient full transcript in peak bound
 def meter():return pr.guard(stage,external+reserve)
 peak=meter();cc=a.cross_root.resolve();assert ident((cc/"usr/bin/aarch64-linux-gnu-gcc").read_bytes())["sha256"]==cross["cross_compiler"]["sha256"] and ident((cc/"usr/bin/aarch64-linux-gnu-ld").read_bytes())["sha256"]==cross["cross_linker"]["sha256"]
 results=[]
 for name in ("cold_a","cold_b"):
  out=d/name;out.mkdir()
  pr.run(sys.executable,"-B",P.Path(__file__).resolve(),root,lock,out,a.prior_chain.resolve(),env={"PATH":"/usr/bin:/bin","PYTHONHASHSEED":"0","PYTHONDONTWRITEBYTECODE":"1"})
  obj=out/"core.o";assert b"AArch64" in pr.run("readelf","-Wh",obj)
  row={}
  for opt in ("O0","O2"):
   exe=out/("driver_"+opt);i=pr.build(cc,src,[obj],exe,opt);r=S.run([str(q),str(exe)],capture_output=True,timeout=30)
   assert r.returncode==0 and not r.stderr and len(r.stdout)==reserve,(name,opt,r.returncode,len(r.stdout),r.stderr)
   assert ident(r.stdout)["sha256"]==old["transcript_sha256"];row[opt]={"artifact":i,"transcript":ident(r.stdout),"calls":89*1291,"C_differentials":89*1291,"actual_no_write_guards":82,"unselected_tag_refusals":32}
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
 rec={"status":"PASS_CURRENT_HOSTED_A64_NEUTRAL_U32_BRANCH_INTERPRETER_USER_EMULATED","reference_commit":"1a51e29767375e8b0c55bae9c4872cb33364e730","reference_blobs":REFS,"reference_C_model_blob":OLD_C_BLOB,"prior_cross_runner_blob":"b72361ec08993da86ab59712f2273bfa4e03bd4d","current_upstream_source_lock":UPSTREAM_LOCK,"reference_transcript_sha256":old["transcript_sha256"],"exact_programs":89,"values_per_program":1291,"unique_pairs":114899,"left_rows_per_run":65251,"right_rows_per_run":49648,"actual_A64_HIA_and_C_differential_calls":4*114899,"actual_no_write_guards":4*82,"actual_unselected_tag_refusals":4*32,"wrong_expected_exits":2,"current_A64_target_profile":results[0],"source":ident((d/"cold_a/core.json").read_bytes()),"signed_Alpine":sign["binary"],"complete_peak_bytes_including_transient_transcript":peak,"external_input_bytes":external,"budget":BUDGET,"physical_target_HIA":"HOLD","kernel_adoption":"HOLD","scope":"Current hosted A64 Direct v8 ordinary anonymous value interpreter only; explicit status u32 and 4-byte output buffer differ from fixed prior x64 single u64 sentinel ABI, no code emission by interpreter, no actual kernel/system state or general migration. C model compares each actual HIA numeric call, transcript exact prior x64/i386 independent evidence. Prior native backend and all HOLD unchanged."}
 (d/"receipt.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n");meter();print(json.dumps({k:rec[k] for k in ("status","actual_A64_HIA_and_C_differential_calls","actual_no_write_guards","complete_peak_bytes_including_transient_transcript")}))
if __name__=="__main__" and len(sys.argv)>5:main()
