#!/usr/bin/env python3
"""290 actually stack-proved ordinary scalar external ABI consumer."""
import argparse,hashlib,json,os,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"tools"))
import generate_ordinary_admitted_scalar_c_abi_v14 as gen
import generate_ordinary_combined_scalar_c_abi as union
LOCK=ROOT/"compatibility/native-linux-ordinary-admitted-scalar-16k-v14-lock.json"
CROSS=ROOT/"docs/evidence/native-linux-ordinary-cross-dso-alternate-stack-v14-20261224.json";MATH=ROOT/"docs/evidence/native-linux-ordinary-math-alternate-within-stack-v14-20261224.json"
ALT=ROOT/"docs/evidence/native-linux-ordinary-combined-scalar-alternate-v14-20261224.json";HOLD=ROOT/"docs/evidence/native-linux-ordinary-combined-scalar-c-abi-v1-HOLD-20261224.json"
HEADER=ROOT/"compatibility/ordinary_admitted_scalar_v14.h";CONSUMER=ROOT/"tests/linux_ordinary_admitted_scalar_c_abi_v14.c"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("alternate-output","previous-combined-output","original-math-catalog","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();alt=a.alternate_output.resolve(strict=True);old=a.previous_combined_output.resolve(strict=True)
    assert a.output==o and not o.exists() and not o.is_relative_to(ROOT)
    l=json.loads(LOCK.read_bytes());assert ident(CROSS.read_bytes())==l["cross_stack_receipt"] and ident(MATH.read_bytes())==l["math_within_receipt"] and ident(union.LOCK.read_bytes())==l["combined_lock"]
    x=json.loads(CROSS.read_bytes());y=json.loads(MATH.read_bytes());assert x["status"]=="PASS_ORIGINAL_124_STACK_WITH_ALTERNATE_V14_290_SCALAR_ARITHMETIC_WITHIN_PENDING_INDEPENDENT" and y["both_order_pass_count"]==166
    assert HEADER.read_bytes()==gen.header()
    names,_,_=union.combined(a.original_math_catalog);admitted=gen.rows();idx={n:i for i,(n,d) in enumerate(admitted)};assert len(idx)==290 and len(l["excluded_scalar_hold"])==0
    # Require actual proof of every selected name, both original alternate
    # cross-link orders or both math-only direct orders.
    for n,d in admitted:
        if d["proof"]=="exact_old_124_cross_dso_alternate_v14":
            assert all(v["stack"][n]["strict_gate"]=="PASS" and v["stack"][n]["conservative"]<=16384 for v in x["combos"].values())
        else:
            assert d["proof"]=="exact_math_only_both_orders_v14" and all(v["rows"][n]["status"]=="PASS" and v["rows"][n]["conservative"]<=16384 for v in y["sides"].values())
    h=json.loads(HOLD.read_bytes());raw=(old/"combined-corpus.bin").read_bytes();assert ident(raw)==h["corpus"]["identity"];rows=[];excluded=0;seen=set()
    for i,arity,*args,want in struct.iter_unpack("<9Q",raw):
        n,d=names[i];assert arity==len(d["params"])
        if n in idx:rows.append(struct.pack("<9Q",idx[n],arity,*args,want));seen.add(n)
        else:assert n in l["excluded_scalar_hold"];excluded+=1
    assert seen==set(idx) and excluded==0 and b"".join(rows)==raw
    st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+16*(1<<20) and st.f_favail>71000
    o.mkdir();corpus=b"".join(rows);(o/"admitted-corpus.bin").write_bytes(corpus);(o/"admitted_invoke.inc").write_bytes(gen.dispatch());(o/"admitted_arity.inc").write_bytes(gen.arity())
    r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_caller_qualified=False,full_290_conservative_gate="PASS_290_ORDINARY_SCALAR_ONLY",whole_math_including_buffers_conservative_gate="HOLD",source_lock=ident(LOCK.read_bytes()),header=ident(HEADER.read_bytes()),old_combined_corpus=ident(raw),admitted_corpus=ident(corpus),admitted_rows=len(rows),excluded_rows=excluded,admitted_unique=len(seen),excluded_scalar_hold=0,excluded_buffers=22,positive={});cmds={};r["commands"]=cmds
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    def run(n,args,cwd=ROOT,expected=0):
        z=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,timeout=120);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr);cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,n;return z.stdout
    try:
        a_receipt=json.loads(ALT.read_bytes());bins=[]
        for name,d in a_receipt["positive"].items():
            stage=o/name;stage.mkdir()
            for fn,key in (("ordinary_scalar_extension_v1.so","extension"),("ordinary_math_v15.so","math")):
                b=(alt/name/fn).read_bytes();assert ident(b)==d[key];(stage/fn).write_bytes(b)
            exe=stage/"consumer";run(name+"-compile",["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-pthread","-fPIE","-pie","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source","-ffile-prefix-map="+str(o)+"=heptakernel-generated","-I",ROOT/"compatibility","-I",o,CONSUMER,"-L.","-Wl,--no-as-needed","-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",exe],cwd=stage)
            sy=run(name+"-symbols",["readelf","-W","--dyn-syms",exe]);undefined={f[-1] for line in sy.decode().splitlines() if len(f:=line.split())>=8 and f[-1].startswith("native_linux_") and f[-2]=="UND"};assert undefined==set(idx)
            reloc=run(name+"-relocations",["readelf","-Wr",exe]);assert sum(1 for line in reloc.decode().splitlines() if "R_X86_64_JUMP_SLOT" in line and "native_linux_" in line)==290
            z=json.loads(run(name+"-execute",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"admitted-corpus.bin"],cwd=stage));assert z==dict(status="PASS",mismatches=0,actual_native_calls=len(rows),distinct_native_exports_called=290,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True,math_provider_loaded=1,extension_loaded=1,old_full_pack_loaded=0)
            b=exe.read_bytes();bins.append(b);r["positive"][name]=dict(consumer=ident(b),actual_dynamic_symbols=290,actual_jump_slots=290,observed=z)
        assert all(b==bins[0] for b in bins)
        first=next(iter(r["positive"]));exe=o/first/"consumer"
        for n,off,value in (("bad-index",0,290),("bad-arity",8,0)):
            b=bytearray(corpus[:72]);struct.pack_into("<Q",b,off,value);p=o/(n+".bin");p.write_bytes(b)
            z=json.loads(run(n,[exe,p],cwd=o/first,expected=2));assert z==dict(status="REFUSED_CORPUS",actual_native_calls=0);r[n]=dict(input=ident(b),observed=z)
        bad=o/"unadmitted.c";n=json.loads(union.LOCK.read_bytes())["excluded_buffer_exports"][0];bad.write_text(f'#include "ordinary_admitted_scalar_v14.h"\nint main(void){{return {n}();}}\n')
        run("unadmitted-header-call",["gcc","-std=c11","-Werror","-I",ROOT/"compatibility",bad,"-o",o/"unadmitted"],expected=1)
        assert b"implicit declaration" in (o/"unadmitted-header-call.stderr").read_bytes() and not (o/"unadmitted").exists()
        r.update(status="PASS_ALL_290_ORDINARY_SCALAR_V14_16K",unadmitted_header_compilation_refused=n,consumer_bytes_identical=True,actual_native_calls=sum(v["observed"]["actual_native_calls"] for v in r["positive"].values()),not_a_security_boundary=True)
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["admitted_rows"],r["admitted_unique"],r["excluded_rows"],r["actual_native_calls"])
if __name__=="__main__":main()
