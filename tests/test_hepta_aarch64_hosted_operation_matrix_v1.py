#!/usr/bin/env python3
"""Fixed anonymous primitive scalar operations: actual direct A64 + C + signed QEMU."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import subprocess as S
import sys

TARGET="aarch64-unknown-linux-gnu"
BUDGET=15*1024**2
UPSTREAM_LOCK_SHA="72ab5b27d16e63e5ec801e45ebf4e3d52e1a6d5df012f8205a3f169ca02721a3"
ALPINE_RECEIPT_SHA="b2f1dffa639afa28168b650159968b3313553cd5df56f22a2a0965657c769860"
ALPINE_VERIFIER_BLOB="72b3b7a05f5960ead440c12528219b5f9afc0c0b"
TOOL_SHA="f83b47d5c827157eab6656d502b1cabaaeff9459bc8536f64ab5c11f4e51522a"
UPSTREAM_CROSS_RECEIPT="fa8ccfe40a59f421714e35599fe917ac7585fd9d2faaced0b5cbc6347adc7883"
TYPES={"u64":(64,False,"U64"),"i64":(64,True,"I64"),"u32":(32,False,"U32")}
OPS=("add_wrap","sub_wrap","mul_wrap","and","or","xor","not","eq","ne","lt","le","gt","ge",
     "div","rem","shl","shr","branch_min","select_max")
OPCODES={"add_wrap":"int.add.wrap","sub_wrap":"int.sub.wrap","mul_wrap":"int.mul.wrap",
         "and":"bit.and","or":"bit.or","xor":"bit.xor","not":"bit.not",
         "eq":"compare.eq","ne":"compare.ne","lt":"compare.lt","le":"compare.le","gt":"compare.gt","ge":"compare.ge",
         "div":"int.div.checked","rem":"int.rem.checked","shl":"int.shl.checked","shr":"int.shr.checked"}
PRED=("eq","ne","lt","le","gt","ge")


def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}


def run(*args,env=None):
    return S.run([str(x) for x in args],check=True,capture_output=True,env=env).stdout


def checked(path,sha):
    b=path.read_bytes();assert ident(b)["sha256"]==sha
    return json.loads(b)


def upstream(root,source_lock):
    l=checked(source_lock,UPSTREAM_LOCK_SHA)
    for row in l["main_source_files"]:
        x=ident((root/row["path"]).read_bytes())
        assert x["git_blob_sha1"]==row["sha"] and x["bytes"]==row["bytes"]
    return l


def p(n,t):return {"name":n,"type":t}
def op(n,args,out,t):return {"op":n,"args":args,"out":[p(out,t)],"attrs":{}}
def ret(n):return {"op":"ret","values":[n]}
def block(n,params,ops,term):return {"id":n,"params":params,"ops":ops,"term":term}
def name(t,n):return "anon_"+t+"_"+n


def core():
    fs=[]
    for t in TYPES:
        for n in OPS:
            params=[p("a",t)] if n=="not" else [p("a",t),p("b",t)]
            rt="bool" if n in PRED else t
            effects=["trap"] if n in ("div","rem","shl","shr") else []
            if n=="branch_min":
                blocks=[block("entry",params,[op("compare.lt",["a","b"],"cond","bool")],
                              {"op":"branch","cond":"cond","then":{"target":"yes","args":["a"]},
                               "else":{"target":"no","args":["b"]}}),
                        block("yes",[p("yes_value",t)],[],ret("yes_value")),
                        block("no",[p("no_value",t)],[],ret("no_value"))]
            elif n=="select_max":
                blocks=[block("entry",params,[op("compare.lt",["a","b"],"cond","bool"),
                                              op("select",["cond","b","a"],"v",t)],ret("v"))]
            else:blocks=[block("entry",params,[op(OPCODES[n],[x["name"] for x in params],"v",rt)],ret("v"))]
            fs.append({"name":name(t,n),"params":params,"returns":[rt],"effects":effects,
                       "entry":"entry","blocks":blocks})
    return {"schema":"hepta.hia.program.v1","module":"anonymous_a64_operation_matrix",
            "functions":fs,"exports":sorted(f["name"] for f in fs)}


def producer(root,source_lock,out):
    import builtins
    upstream(root,source_lock);sys.path.insert(0,str(root))
    orig=builtins.__import__
    def limited(n,*a,**kw):
        if any(x in n for x in ("llvm","hia_program_native","hia_machine_x64")):raise AssertionError("unselected backend")
        return orig(n,*a,**kw)
    builtins.__import__=limited
    def no_proc(*a,**kw):raise AssertionError("external producer process")
    S.Popen=no_proc;os.system=no_proc
    from hepta.hia_core_api import build_core
    from hepta.hia_program import verify_program
    doc=core();raw=(json.dumps(doc,sort_keys=True,indent=2)+"\n").encode()
    (out/"core.json").write_bytes(raw)
    receipt=build_core(raw,str(out/"core.o"),backend="aarch64-direct",target=TARGET)
    assert receipt["exports"]==doc["exports"] and receipt["profile"]=="hepta.hia.program.direct-linux-aarch64-main-reference.v1"
    assert receipt["claims"]["direct_machine_code"] and not receipt["claims"]["llvm_codegen_used"] and not receipt["claims"]["self_hosted"]
    assert receipt["object_sha256"]==ident((out/"core.o").read_bytes())["sha256"]
    receipt.pop("output")
    assert all(hashlib.sha256((root/"hepta"/n).read_bytes()).hexdigest()==h for n,h in receipt["source_identity"].items())
    unsupported=copy.deepcopy(doc);unsupported["schema"]="hepta.hia.program.v9"
    # v9 is a documented current Core schema but this Direct profile explicitly
    # admits only primitive v1-v8. Establish Core admission before backend rejection.
    verify_program(unsupported)
    dst=out/"unsupported_v9.o"
    try:build_core(unsupported,str(dst),backend="aarch64-direct",target=TARGET)
    except ValueError as e:
        assert not dst.exists() and "schema" in str(e).lower();v9=str(e)
    else:raise AssertionError("documented unsupported v9 accepted")
    (out/"producer.json").write_text(json.dumps({"receipt":receipt,"v9_Core_verified_then_backend_refused":v9},
                                               sort_keys=True,indent=2)+"\n")


def signed(x,bits,sgn):
    return x-(1<<bits) if sgn and x>=(1<<(bits-1)) else x


def model(t,n,a,b):
    bits,sgn,_=TYPES[t];x=signed(a,bits,sgn);y=signed(b,bits,sgn);mask=(1<<bits)-1
    if n=="add_wrap":z=x+y
    elif n=="sub_wrap":z=x-y
    elif n=="mul_wrap":z=x*y
    elif n=="and":z=a&b
    elif n=="or":z=a|b
    elif n=="xor":z=a^b
    elif n=="not":z=~a
    elif n in PRED:
        return int({"eq":x==y,"ne":x!=y,"lt":x<y,"le":x<=y,"gt":x>y,"ge":x>=y}[n])
    elif n in ("div","rem"):
        q=(abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1)
        z=q if n=="div" else x-q*y
    elif n=="shl":z=a<<y
    elif n=="shr":z=x>>y
    elif n=="branch_min":z=min(x,y)
    elif n=="select_max":z=max(x,y)
    else:raise ValueError(n)
    return z&mask


def rowsets():
    rng=random.Random(0xA6400)
    for t,(bits,sgn,_) in TYPES.items():
        mask=(1<<bits)-1;mid=1<<(bits-1)
        edges=tuple(sorted({0,1,2,3,mid-1,mid,mid+1,mask-2,mask-1,mask}))
        pairs=list(dict.fromkeys([(x,y) for x in edges for y in edges]+[(rng.getrandbits(bits),rng.getrandbits(bits)) for _ in range(32)]))
        shifts=list(dict.fromkeys([(x,y) for x in edges for y in (0,1,bits//2-1,bits-2,bits-1)]
                                  +[(rng.getrandbits(bits),rng.randrange(bits)) for _ in range(32)]))
        for n in OPS:
            r=shifts if n in ("shl","shr") else pairs
            if n=="not":r=list(dict.fromkeys((a,0) for a,_ in r))
            elif n in ("div","rem"):
                r=[(a,b) for a,b in r if b!=0 and not(sgn and a==mid and b==mask)]
            yield t,n,[(a,b,model(t,n,a,b)) for a,b in r]


def expression(n):
    if n in ("add_wrap","sub_wrap","mul_wrap"):
        return "((U64)a"+{"add_wrap":"+","sub_wrap":"-","mul_wrap":"*"}[n]+"(U64)b)"
    if n in ("and","or","xor"):
        return "((U64)a"+{"and":"&","or":"|","xor":"^"}[n]+"(U64)b)"
    if n=="not":return "~(U64)a"
    if n in PRED:return "a"+{"eq":"==","ne":"!=","lt":"<","le":"<=","gt":">","ge":">="}[n]+"b"
    if n=="div":return "a/b"
    if n=="rem":return "a%b"
    if n=="shl":return "((U64)a<<(unsigned)b)"
    if n=="shr":return "(a>>(unsigned)b)"
    if n=="branch_min":return "(a<b?a:b)"
    if n=="select_max":return "(a<b?b:a)"
    raise ValueError(n)


HEADER='''typedef unsigned long long U64;
typedef long long I64;
typedef unsigned int U32;
_Static_assert(sizeof(U64)==8&&sizeof(I64)==8&&sizeof(U32)==4,"fixed widths");
_Static_assert((I64)0xffffffffffffffffULL==-1&&(-2LL>>1)==-1,"actual C implementation signed representation");
#ifdef TARGET_LINK
static __attribute__((noreturn)) void fixture_exit(unsigned rc){
 register U64 x0 __asm__("x0")=rc;
 register U64 x8 __asm__("x8")=93;
 __asm__ volatile("svc 0"::"r"(x0),"r"(x8):"memory");
 __builtin_unreachable();
}
__attribute__((noreturn)) void abort(void){fixture_exit(77);}
#endif
'''


def c_matrix():
    text=HEADER+"struct row {U64 a,b,w;};\n";counts={}
    for t,n,rows in rowsets():
        key=name(t,n);counts[key]=len(rows);ty=TYPES[t][2];rt="_Bool" if n in PRED else ty
        text+="#ifdef TARGET_LINK\nextern "+rt+" "+key+"("+ty+("" if n=="not" else ","+ty)+");\n#endif\n"
        text+="static const struct row r_"+key+"[]={\n"+"".join("{%dULL,%dULL,%dULL},\n"%r for r in rows)+"};\n"
    text+="static int evaluate(void){\n"
    for t,n,_ in rowsets():
        key=name(t,n);bits,sgn,ty=TYPES[t];rt="_Bool" if n in PRED else ty
        valmask="0xffffffffULL" if t=="u32" else "0xffffffffffffffffULL"
        text+="for(unsigned i=0;i<sizeof(r_"+key+")/sizeof(r_"+key+"[0]);i++){\n"
        text+=ty+" a=("+ty+")r_"+key+"[i].a,b=("+ty+")r_"+key+"[i].b;\n"
        text+="U64 want=r_"+key+"[i].w;\n"
        text+="if((((U64)("+rt+")("+expression(n)+"))&"+valmask+")!=want)return 2;\n"
        text+="#ifdef TARGET_LINK\n"
        if key==name("u64","add_wrap"):
            text+="#ifdef WRONG_EXPECTED\nif(i==0)want^=1ULL;\n#endif\n"
        text+="if((((U64)"+key+"(a"+("" if n=="not" else ",b")+"))&"+valmask+")!=want)return 3;\n#endif\n}\n"
    text+="return 0;}\n#ifdef TARGET_LINK\n__attribute__((noreturn)) void _start(void){fixture_exit(evaluate());}\n#else\nint main(void){return evaluate();}\n#endif\n"
    return text.encode(),counts


def trap_c(t,n,a,b):
    ty=TYPES[t][2];key=name(t,n)
    return (HEADER+"extern "+ty+" "+key+"("+ty+","+ty+");\n"
            +"__attribute__((noreturn)) void _start(void){volatile "+ty+" a=("+ty+")"+str(a)+"ULL,b=("+ty+")"+str(b)+"ULL;"
            +"volatile "+ty+" result="+key+"(a,b);(void)result;fixture_exit(99);}\n").encode()


def guard(stage,external_bytes):
    total=external_bytes+sum(p.stat().st_size for p in stage.rglob("*") if p.is_file())
    st=os.statvfs(stage)
    assert st.f_bavail*st.f_frsize>=5.3*1024**3 and st.f_favail>=70000 and total<=BUDGET,(total,BUDGET)
    return total


def target_binary(cc,core_obj,src,out,opt,extra=()):
    gcc=cc/"usr/bin/aarch64-linux-gnu-gcc";ld=cc/"usr/bin/aarch64-linux-gnu-ld"
    env=dict(os.environ,LD_LIBRARY_PATH=str(cc/"usr/lib/x86_64-linux-gnu"),PATH=str(cc/"usr/bin")+":/usr/bin:/bin")
    obj=out.with_suffix(".o")
    run(gcc,"-"+opt,"-DTARGET_LINK","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie",
        *extra,"-c",src,"-o",obj,env=env)
    run(ld,"-static","-e","_start","-o",out,obj,core_obj,env=env)
    hdr=run("readelf","-Wh",out);assert b"ELF64" in hdr and b"AArch64" in hdr and b"EXEC (Executable file)" in hdr
    assert not run("nm","-u",out).strip()
    return {"caller":ident(obj.read_bytes()),"binary":ident(out.read_bytes())}


def main():
    p0=argparse.ArgumentParser()
    for n in ("upstream","source-lock","stage","build"):p0.add_argument("--"+n,type=Path,required=True)
    for n in ("package","qemu","signed-verifier","alpine-receipt","cross-receipt","cross-root"):
        p0.add_argument("--"+n,type=Path)
    p0.add_argument("--producer-child",action="store_true")
    a=p0.parse_args();root=a.upstream.resolve();lock=a.source_lock.resolve();d=a.build.resolve()
    if a.producer_child:producer(root,lock,d);return
    stage=a.stage.resolve();assert d.parent==stage;d.mkdir()
    orig=upstream(root,lock)
    prev=checked(a.alpine_receipt,ALPINE_RECEIPT_SHA);cross=checked(a.cross_receipt,UPSTREAM_CROSS_RECEIPT)
    verifier=a.signed_verifier.resolve();qemu=a.qemu.resolve();pack=a.package.resolve()
    assert ident(verifier.read_bytes())["git_blob_sha1"]==ALPINE_VERIFIER_BLOB
    assert ident(qemu.read_bytes())["sha256"]==TOOL_SHA
    spec=importlib.util.spec_from_file_location("fixed_signature_verifier",verifier);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    b,s=mod.signed_verify(pack,d);assert s==prev["signed_package"] and b==qemu.read_bytes();del b
    assert b"INTERP" not in run("readelf","-Wl",qemu) and b"(NEEDED)" not in run("readelf","-Wd",qemu)
    dependencies=[root/row["path"] for row in orig["main_source_files"]]+[lock,a.alpine_receipt,a.cross_receipt,verifier,qemu]+[pack/x for x in mod.PINS]
    external=sum(x.stat().st_size for x in dependencies)
    peak=guard(stage,external)
    for label in ("cold_a","cold_b"):
        out=d/label;out.mkdir()
        run(sys.executable,"-B",Path(__file__).resolve(),"--upstream",root,"--source-lock",lock,"--stage",stage,"--build",out,"--producer-child",
            env={"PATH":"/usr/bin:/bin","PYTHONHASHSEED":"0","PYTHONDONTWRITEBYTECODE":"1"})
        h=run("readelf","-Wh",out/"core.o");assert b"AArch64" in h and b"REL (Relocatable file)" in h
        assert sorted(x.split()[-1] for x in run("nm","--extern-only","--defined-only",out/"core.o").decode().splitlines())==core()["exports"]
        peak=max(peak,guard(stage,external))
    for fn in ("core.o","core.json","producer.json"):assert (d/"cold_a"/fn).read_bytes()==(d/"cold_b"/fn).read_bytes()
    c,counts=c_matrix();src=d/"matrix.c";src.write_bytes(c);peak=max(peak,guard(stage,external))
    cc=a.cross_root.resolve()
    assert ident((cc/"usr/bin/aarch64-linux-gnu-gcc").read_bytes())["sha256"]==cross["cross_compiler"]["sha256"]
    assert ident((cc/"usr/bin/aarch64-linux-gnu-ld").read_bytes())["sha256"]==cross["cross_linker"]["sha256"]
    clean={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(d)}
    host={}
    for opt in ("O0","O2"):
        exe=d/("host_"+opt);run("gcc","-"+opt,src,"-o",exe);r=S.run([str(exe)],capture_output=True,timeout=20)
        assert r.returncode==0 and not r.stdout and not r.stderr;host[opt]={"exit":0,"rows":sum(counts.values()),"binary":ident(exe.read_bytes())}
        peak=max(peak,guard(stage,external))
    cold=[]
    for label in ("cold_a","cold_b"):
        out=d/label;co=out/"core.o";results={}
        for opt in ("O0","O2"):
            exe=out/("target_"+opt);info=target_binary(cc,co,src,exe,opt)
            r=S.run([str(qemu),str(exe)],capture_output=True,timeout=20,env=clean)
            assert r.returncode==0 and not r.stdout and not r.stderr
            results[opt]={**info,"exit":0,"rows":sum(counts.values())};peak=max(peak,guard(stage,external))
        exe=out/"wrong_expected";info=target_binary(cc,co,src,exe,"O2",("-DWRONG_EXPECTED",))
        r=S.run([str(qemu),str(exe)],capture_output=True,timeout=20,env=clean);assert r.returncode==3 and not r.stdout and not r.stderr
        results["wrong_HIA_expected"]={**info,"exit":3};peak=max(peak,guard(stage,external))
        for label2,t,n,x,y in (("div_zero","u64","div",1,0),("rem_zero","u32","rem",1,0),("signed_div_overflow","i64","div",2**63,2**64-1),
                               ("u32_shift_width","u32","shl",1,32),("signed_negative_shift","i64","shr",1,2**64-1)):
            f=d/(label2+".c");data=trap_c(t,n,x,y)
            if f.exists():assert f.read_bytes()==data
            else:f.write_bytes(data)
            exe=out/label2;info=target_binary(cc,co,f,exe,"O2")
            r=S.run([str(qemu),str(exe)],capture_output=True,timeout=20,env=clean);assert r.returncode==77 and not r.stdout and not r.stderr,(label2,r.returncode,r.stderr)
            results[label2]={**info,"exit":77,"source":ident(data),"original_C_undefined_expression_not_executed":True}
            peak=max(peak,guard(stage,external))
        cold.append(results)
    assert cold[0]==cold[1]
    assert ident(qemu.read_bytes())==s["binary"]
    receipt={"status":"PASS_CURRENT_HOSTED_DIRECT_A64_ANONYMOUS_OPERATION_MATRIX_IN_SIGNED_STATIC_EMULATION",
       "fixed_upstream_source_lock":UPSTREAM_LOCK_SHA,"prior_Alpine_receipt":ALPINE_RECEIPT_SHA,
       "signed_tool":s["binary"],"source":ident(src.read_bytes()),"machine_object":ident((d/"cold_a/core.o").read_bytes()),
       "producer":json.loads((d/"cold_a/producer.json").read_bytes()),"function_count":len(counts),
       "rows_per_function":counts,"rows_per_positive_profile":sum(counts.values()),"host_C":host,
       "actual_A64_QEMU_target_profiles":cold[0],"two_independent_cold_objects_C_targets_and_results_identical":True,
       "complete_counted_external_input_bytes":external,"complete_stage_peak_bytes_before_receipt":peak,"budget":BUDGET,
       "physical_target_HIA":"HOLD","old_x64_disjoint_selfhost_lock_changed":False,"kernel_adoption":"HOLD",
       "scope":"anonymous copied primitive numeric values and documented checked traps; exact original C defined-domain results, no physical target or actual kernel state; unsupported v9 Core backend refusal separate"}
    (d/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n");guard(stage,external)
    print(json.dumps({"functions":len(counts),"rows":sum(counts.values()),"peak":peak,"target_controls":{k:v["exit"] for k,v in cold[0].items()}}))

if __name__=="__main__":main()
