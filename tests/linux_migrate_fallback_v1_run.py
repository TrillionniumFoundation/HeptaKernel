#!/usr/bin/env python3
"""Original Linux fallback source lock, actual dual C/native and strict stack."""
import argparse,ctypes as C,hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_migrate_fallback_v1_compare as compare
FIX=ROOT/"tests/fixtures/linux_migrate_fallback_v1";SRC=ROOT/"src/linux_migrate_fallback_v1.hepta";LOCK=ROOT/"compatibility/native-linux-migrate-fallback-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def fn(s,start):
    i=s.index(start);a=s.index("{",i);n=1;b=a+1
    while n:
        if s[b]=="{":n+=1
        elif s[b]=="}":n-=1
        b+=1
    return s[i:b]+"\n"
def between(s,a,b):
    i=s.index(a);return s[i:s.index(b,i)].rstrip("\n")+"\n"
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--compiler-dir",type=Path,required=True);p.add_argument("--upstream-dir",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        q=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(q.stdout);(o/(n+".stderr")).write_bytes(q.stderr)
        cmds[n]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==0,n;return q.stdout
    try:
        lock=json.loads(LOCK.read_bytes());assert lock["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d";up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/Path(path).name;b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("git-blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b.decode()
        pa=up["page_alloc.c"];ph=up["page_alloc.h"];mz=up["mmzone.h"]
        parts={"fallback_functions.inc":fn(pa,"static bool should_try_claim_block(")+"\n"+fn(pa,"enum fallback_result\nfind_suitable_fallback("),
          "fallback_table.inc":between(pa,"static int fallbacks[MIGRATE_PCPTYPES]","#ifdef CONFIG_CMA"),
          "fallback_enum.inc":between(ph,"enum fallback_result {","enum fallback_result\nfind_suitable_fallback"),
          "free_area_empty.inc":fn(ph,"static inline bool free_area_empty("),
          "migratetype.inc":between(mz,"enum migratetype {","/* In mm/page_alloc.c")}
        for n,s in parts.items():assert (FIX/n).read_bytes()==s.encode() and ident(s.encode())==lock["exact_excerpts"][n]
        r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["source_lock"]=ident(LOCK.read_bytes())
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";raw=SRC.read_bytes()
        r["compiler"]=ident(compiler.read_bytes());r["source"]=ident(raw)
        r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_migrate_fallback_v1_stack.c")}
        def build(n,src):
            two=[run(n+"-compile-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",obj]).strip() and not any(v["size"] for v in elf(two[0])["sections"].values() if v["type"] in (4,9))
            lib=o/(n+".so");run(n+"-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,obj]);assert text(two[0])==text(lib.read_bytes())
            fs=compare.native(lib);e=elf(lib.read_bytes());t=e["sections"][".text"];base=C.cast(fs[0],C.c_void_p).value-e["symbols"][compare.EXPORTS[0]]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
            return obj,lib,fs,dict(source=ident(src),object=ident(two[0]),library=ident(lib.read_bytes()),text=ident(t["data"]))
        obj,lib,fs,r["native"]=build("native",raw)
        r["original_c"]={};r["comparison"]={}
        for n,extra in (("no-cma",[]),("cma",["-DCONFIG_CMA"])):
            out=o/(n+".so");flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-Wno-sign-compare","-DCONFIG_MEMORY_ISOLATION",*extra];run(n+"-compile",["gcc",*flags,FIX/"oracle.c","-o",out]);r["original_c"][n]=dict(flags=flags,library=ident(out.read_bytes()))
            run(n+"-compare",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_migrate_fallback_v1_compare.py","--native",lib,"--original",out,"--output",o/(n+"-comparison.json"),"--corpus",o/(n+"-corpus.bin")])
            r["comparison"][n]=json.loads((o/(n+"-comparison.json")).read_bytes())
        assert r["comparison"]["no-cma"]==r["comparison"]["cma"] and ident((o/"no-cma-corpus.bin").read_bytes())==ident((o/"cma-corpus.bin").read_bytes())
        cs=[compare.oracle(o/"no-cma.so"),compare.oracle(o/"cma.so")]
        mutants={"half-threshold":(b"compare.ge(co,half)",b"compare.gt(co,half)",2),
            "movability":(b"compare.ne(cm,one2)",b"compare.eq(cm,one2)",1),
            "claim-precedence":(b"bool.and(claim,denied)",b"bool.and(claim,should)",1),
            "wrong-empty":(b"compare.eq(fn,z)",b"compare.ne(fn,z)",1),
            "wrong-first-migratetype":(b"select(recla,zero2,two3)",b"select(recla,two3,zero2)",1),
            "wrong-second-migratetype":(b"select(movable,zero2,one2)",b"select(movable,one2,zero2)",1),
            "null-output":(b"select(hasout,fmt,sentinel)",b"select(hasout,sentinel,fmt)",1),
            "wrong-noclaim":(b'nr:u64 = const() {"value":65282}',b'nr:u64 = const() {"value":65281}',1)}
        r["mutants"]={}
        for n,(old,new,count) in mutants.items():
            assert raw.count(old)==count;src=raw.replace(old,new,1);_,_,mf,binding=build(n,src);assert binding["text"]!=r["native"]["text"]
            for mode,args in compare.cases():
                want=compare.model(mode,args);got=compare.call(mf,mode,args)
                if got!=want:
                    assert compare.call(fs,mode,args)==want
                    if want!=compare.MASK:assert all(compare.call(c,mode,args)==want for c in cs)
                    r["mutants"][n]=dict(status="DETECTED",binding=binding,mode=mode,args=args,expected=want,observed=got);break
            else:raise AssertionError(n)
        e=elf(obj.read_bytes());t=e["sections"][".text"];dc=stack.decode(t["data"],t["address"],shutil.which("objdump"));sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(dc,[(t["address"],t["address"]+t["size"])],sy,-1,16384)
        r["stack"]={}
        for n in compare.EXPORTS:
            b=an.function(sy[n]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384
            r["stack"][n]=dict(raw=b["bytes"],conservative=bound,capacity=16384,kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_migrate_fallback_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,lib,o/"cma-corpus.bin"]))
        assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["cma"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert SRC.read_bytes()==raw and disjoint.validate_compiler(comp)==q;r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["status"],r["comparison"],r["stack"],r["actual_protected_thread"])
if __name__=="__main__":main()
