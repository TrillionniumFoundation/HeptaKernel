#!/usr/bin/env python3
"""290 unique scalar-only ordinary ABI calls from two already-qualified packs."""
import argparse,hashlib,json,os,struct,subprocess,sys,collections
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"tools"))
import generate_ordinary_combined_scalar_c_abi as gen
LOCK=ROOT/"compatibility/native-linux-ordinary-combined-scalar-c-abi-v1-lock.json"
CROSS=ROOT/"docs/evidence/native-linux-ordinary-cross-dso-convergence-v1-20261224.json"
PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
HEADER=ROOT/"compatibility/ordinary_combined_scalar_v1.h";CONSUMER=ROOT/"tests/linux_ordinary_combined_scalar_c_abi_v1.c"
MASK=(1<<64)-1
RANGE={"u8":(0,255),"u32":(0,(1<<32)-1),"u64":(0,MASK),"i32":(-(1<<31),(1<<31)-1),"i64":(-(1<<63),(1<<63)-1),"bool":(0,1)}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("convergence-output","original-pack-proof","math-catalog","math-samples-receipt","output"):p.add_argument("--"+opt,type=Path,required=True)
    p.add_argument("--diagnose",action="store_true",help="retain 16KiB failures and run a separate 32KiB diagnostic profile; HOLD exits 2")
    a=p.parse_args();o=a.output.resolve();conv=a.convergence_output.resolve(strict=True);proof=a.original_pack_proof.resolve(strict=True);assert a.output==o and not o.exists() and not o.is_relative_to(ROOT)
    st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+16*(1<<20) and st.f_favail>71000
    o.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_caller_qualified=False,new_typed_gate_admission_claimed=False);cmds={};r["commands"]=cmds
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    def run(n,args,cwd=ROOT,expected=0):
        z=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,timeout=120);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode in (expected if isinstance(expected,tuple) else (expected,)),n;return z.stdout
    def dyn_names(data,defined):
        return {f[-1] for line in data.decode().splitlines() if len(f:=line.split())>=8 and f[-1].startswith("native_linux_") and (f[-2]!="UND")==defined}
    try:
        l=json.loads(LOCK.read_bytes());assert ident(CROSS.read_bytes())==l["cross_dso_receipt"] and HEADER.read_bytes()==gen.header(a.math_catalog)
        r["source_lock"]=ident(LOCK.read_bytes());r["header"]=ident(HEADER.read_bytes());names,old,scalar=gen.combined(a.math_catalog);idx={n:i for i,(n,d) in enumerate(names)};assert len(idx)==290
        raw=a.math_samples_receipt.read_bytes();d=l["math_scalar_samples_receipt"];assert ident(raw)=={k:d[k] for k in ("bytes","sha256")} and blob(raw)==d["git_blob"]
        receipt=json.loads(raw);assert receipt["catalog_sha256"]==l["math_catalog"]["sha256"] and receipt["unique_export_entries_actually_invoked_in_this_process"]==221
        pack=json.loads(PACK.read_bytes());oldraw=(proof/"corpus.bin").read_bytes();d=next(x for x in pack["artifacts"] if x["path"]=="corpus.bin");assert ident(oldraw)=={k:d[k] for k in ("bytes","sha256")} and len(oldraw)==4991*64
        # Preserve every prior ordinary row, including typed low-width coercion;
        # append only previously actually observed math scalar argument/expected rows.
        oldnames=sorted(old);oldrows=[];oldseen=set()
        for i,arity,*args,want in struct.iter_unpack("<8Q",oldraw):
            n=oldnames[i];assert arity==len(old[n]["params"]) and len(args)==5;oldseen.add(n)
            oldrows.append(struct.pack("<9Q",idx[n],arity,*args,0,want))
        assert oldseen==set(old);mathrows=[];mathseen=set();cases=collections.Counter()
        for x in receipt["records"]:
            if "args" not in x:continue
            n=x["symbol"];assert n in scalar and x["actual"]==x["expected"];t=scalar[n];args=x["args"];want=x["expected"];assert len(args)==len(t["params"])
            for ty,v in zip(t["params"]+[t["result"]],args+[want]):
                lo,hi=RANGE[ty];assert lo<=v<=hi,(n,ty,v)
            mathseen.add(n);cases[x["case"]]+=1
            mathrows.append(struct.pack("<9Q",idx[n],len(args),*[int(v)&MASK for v in args],*[0]*(6-len(args)),int(want)&MASK))
        assert len(mathrows)==247 and mathseen==set(scalar) and oldseen|mathseen==set(idx)
        corpus=b"".join(oldrows+mathrows);oldonly=b"".join(oldrows)
        (o/"combined-corpus.bin").write_bytes(corpus);(o/"old-only-corpus.bin").write_bytes(oldonly);r["corpus"]=dict(identity=ident(corpus),old_input=ident(oldraw),old_rows=len(oldrows),math_rows=len(mathrows),old_unique=len(oldseen),math_unique=len(mathseen),union_unique=len(idx),math_cases=dict(cases),excluded_buffer_exports=len(l["excluded_buffer_exports"]))
        dispatch=gen.dispatch(a.math_catalog);(o/"combined_invoke.inc").write_bytes(dispatch);r["dispatch"]=ident(dispatch)
        cross=json.loads(CROSS.read_bytes());r["positive"]={};bins=[];diagnostic_bins=[];holds=0
        for side in ("forward","reverse"):
            stage=o/side;stage.mkdir()
            for fn,k in (("ordinary_scalar_extension_v1.so","extension"),("ordinary_math_v15.so","math_library")):
                b=(conv/side/fn).read_bytes();assert ident(b)==cross["positive"][side][k];(stage/fn).write_bytes(b)
            exe=stage/"consumer";run(side+"-compile",["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-pthread","-fPIE","-pie","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source","-ffile-prefix-map="+str(o)+"=heptakernel-generated","-I",ROOT/"compatibility","-I",o,CONSUMER,"-L.","-Wl,--no-as-needed","-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",exe],cwd=stage)
            sy=run(side+"-consumer-symbols",["readelf","-W","--dyn-syms",exe]);assert dyn_names(sy,False)==set(idx)
            dyn=run(side+"-dynamic",["readelf","-Wd",exe]).decode();assert "Shared library: [ordinary_scalar_extension_v1.so]" in dyn and "Shared library: [ordinary_math_v15.so]" in dyn and "Library runpath: [$ORIGIN]" in dyn
            reloc=run(side+"-relocations",["readelf","-Wr",exe]);assert sum(1 for line in reloc.decode().splitlines() if "R_X86_64_JUMP_SLOT" in line and "native_linux_" in line)==290
            ordinary_stdout=run(side+"-execute",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"combined-corpus.bin"],cwd=stage,expected=(0,-11) if a.diagnose else 0)
            expected=dict(status="PASS",mismatches=0,actual_native_calls=5238,distinct_native_exports_called=290,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True,math_provider_loaded=1,extension_loaded=1,old_full_pack_loaded=0)
            if cmds[side+"-execute"]["exit"]==0:
                observed=json.loads(ordinary_stdout);assert observed==expected
            else:
                assert a.diagnose and not ordinary_stdout and cmds[side+"-execute"]["exit"]==-11;holds+=1
                observed=dict(status="HOLD_SIGSEGV",exit=-11,stdout=cmds[side+"-execute"]["stdout"],stderr=cmds[side+"-execute"]["stderr"],original_stack_bytes=16384,original_caller_reserve_bytes=4096)
            b=exe.read_bytes();bins.append(b);r["positive"][side]=dict(consumer=ident(b),actual_dynamic_import_symbols=290,actual_jump_slots=290,observed=observed)
            if a.diagnose:
                z=json.loads(run(side+"-old-only-16k",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"old-only-corpus.bin"],cwd=stage));assert z["status"]=="PASS" and z["mismatches"]==0 and z["actual_native_calls"]==4991 and z["distinct_native_exports_called"]==124 and z["actual_stack_bytes"]==16384
                r["positive"][side]["old_124_16k"]=z
                diag=stage/"diagnostic-32k";src=ROOT/"tests/linux_ordinary_combined_scalar_c_abi_32k_diagnostic_v1.c"
                run(side+"-diagnostic-compile",["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-pthread","-fPIE","-pie","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source","-ffile-prefix-map="+str(o)+"=heptakernel-generated","-I",ROOT/"compatibility","-I",o,src,"-L.","-Wl,--no-as-needed","-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",diag],cwd=stage)
                z=json.loads(run(side+"-diagnostic-32k",["sh","-c",'ulimit -c 0; exec "$@"',"guard",diag,o/"combined-corpus.bin"],cwd=stage));assert z=={**expected,"actual_stack_bytes":32768}
                diagnostic_bins.append(diag.read_bytes());r["positive"][side]["distinct_diagnostic_32k"]=dict(consumer=ident(diag.read_bytes()),observed=z,not_original_16k_gate=True)
        assert bins[0]==bins[1];r["consumer_bytes_identical"]=True
        if a.diagnose:assert diagnostic_bins[0]==diagnostic_bins[1];r["diagnostic_32k_consumer_bytes_identical"]=True
        bad=o/"wrong-provider";bad.mkdir()
        for fn,k in (("ordinary_math_v15.so","library"),("ordinary_scalar_extension_v1.so","extension")):
            b=(conv/"wrong-math"/fn).read_bytes();d=cross["wrong_provider"] if k=="library" else cross["positive"]["forward"];assert ident(b)==d[k];(bad/fn).write_bytes(b)
        exe=bad/"consumer";exe.write_bytes(bins[0]);exe.chmod(0o755)
        # Negative intentionally limited to the earlier known safe old 124-call
        # corpus; never exercise unqualified math-specific values on a bad provider.
        z=json.loads(run("wrong-provider-old-corpus",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"old-only-corpus.bin"],cwd=bad,expected=1));assert z["mismatches"]==3 and z["actual_native_calls"]==4991 and z["distinct_native_exports_called"]==124
        r["wrong_provider_on_previous_safe_corpus"]=z
        changed=bytearray(corpus);changed[4991*72+64]^=1;(o/"altered-math-expectation.bin").write_bytes(changed)
        z=json.loads(run("altered-math-expectation",["sh","-c",'ulimit -c 0; exec "$@"',"guard",o/("forward/diagnostic-32k" if a.diagnose else "forward/consumer"),o/"altered-math-expectation.bin"],cwd=o/"forward",expected=1));assert z["mismatches"]==1 and z["actual_native_calls"]==5238 and z["distinct_native_exports_called"]==290
        r["altered_math_expectation"]=dict(identity=ident(changed),observed=z,distinct_diagnostic_32k=a.diagnose)
        p=o/"wrong-arity.c";p.write_text('#include "ordinary_combined_scalar_v1.h"\nint main(void){return native_linux_gcd64_v1();}\n')
        run("invalid-arity",["gcc","-std=c11","-Wall","-Wextra","-Werror","-I",ROOT/"compatibility",p,"-o",o/"invalid"],expected=1)
        assert b"too few arguments" in (o/"invalid-arity.stderr").read_bytes() and not (o/"invalid").exists()
        r.update(status="HOLD_ORDINARY_COMBINED_SCALAR_16K" if holds else "PASS_ORDINARY_COMBINED_SCALAR_C_ABI",unique_ordinary_scalar_exports=290,actual_scalar_exports_called_in_distinct_32k_diagnostic=290 if a.diagnose else 0,full_290_original_16k_pass=not holds,original_16k_failure_orders=holds,excluded_buffer_exports=22,new_original_c_semantic_claim=False,previous_full_typed_gate_unchanged=True,combined_conservative_kernel_stack_claim=False)
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["corpus"],r["positive"])
    if r["status"].startswith("HOLD"):sys.exit(2)
if __name__=="__main__":main()
