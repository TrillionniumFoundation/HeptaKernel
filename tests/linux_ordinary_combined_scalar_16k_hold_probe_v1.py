#!/usr/bin/env python3
"""Reproduce actual 16KiB ordinary scalar HOLD without changing its gate."""
import argparse,hashlib,json,os,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"tools"))
import generate_ordinary_combined_scalar_c_abi as gen
CROSS=ROOT/"docs/evidence/native-linux-ordinary-cross-dso-convergence-v1-20261224.json"
PROBE=ROOT/"tests/linux_ordinary_combined_scalar_c_abi_fault_probe_v1.c"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("combined-output","math-catalog","math-static-receipt","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();src=a.combined_output.resolve(strict=True);assert a.output==o and not o.exists() and not o.is_relative_to(ROOT)
    o.mkdir();r=dict(status="FAIL_DIAGNOSTIC",original_16k_gate="HOLD",production_changed=False,whole_linux_acceptance="HOLD")
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    try:
        prior=json.loads((src/"report.json").read_bytes());assert prior["status"]=="HOLD_ORDINARY_COMBINED_SCALAR_16K" and prior["original_16k_failure_orders"]==2
        corpus=(src/"combined-corpus.bin").read_bytes();assert ident(corpus)==prior["corpus"]["identity"] and len(corpus)==5238*72
        exe=src/"forward/consumer";assert ident(exe.read_bytes())==prior["positive"]["forward"]["consumer"]
        names,_,_=gen.combined(a.math_catalog)
        static=a.math_static_receipt.read_bytes();assert blob(static)=="50b9fdb4247b149800e292be9699abba39f56d81" and ident(static)["sha256"]=="c16e572330a9ae4bfbc5392b70457b21e77f1650abb661563539d3a88362b77b"
        static=json.loads(static);r["math_static_receipt_sha256"]="c16e572330a9ae4bfbc5392b70457b21e77f1650abb661563539d3a88362b77b"
        prefix=o/"prefix";prefix.mkdir();trials=[]
        def execute(n,p,b):
            p.write_bytes(b);z=subprocess.run(["sh","-c",'ulimit -c 0; exec "$@"',"guard",str(exe),str(p)],cwd=src/"forward",env=env,capture_output=True,timeout=30)
            assert z.returncode in (0,-11);obs=json.loads(z.stdout) if z.returncode==0 else None
            if obs:assert obs["actual_native_calls"]==len(b)//72 and obs["mismatches"]==0 and obs["actual_stack_bytes"]==16384
            else:assert not z.stdout and not z.stderr
            return dict(name=n,rows=len(b)//72,input=ident(b),exit=z.returncode,observed=obs,stderr=ident(z.stderr))
        def trial(n,label):
            q=execute(label,prefix/(label+".bin"),corpus[:n*72]);trials.append(q);return q["exit"]
        lo=4991;hi=5238;assert trial(lo,"old-only")==0 and trial(hi,"all")==-11
        while hi-lo>1:
            md=(lo+hi)//2
            if trial(md,"bisect-"+str(md))==0:lo=md
            else:hi=md
        assert lo==5132 and hi==5133 and trial(lo,"last-good-recheck")==0 and trial(hi,"first-bad-recheck")==-11
        r["actual_prefix_bisection"]=dict(last_good=lo,first_bad=hi,trials=trials)
        single=o/"isolated";single.mkdir();rows=[]
        for i in range(4991,5238):
            raw=corpus[i*72:(i+1)*72];idx,arity,*args,want=struct.unpack("<9Q",raw)
            q=execute(str(i),single/(str(i)+".bin"),raw);q.update(row=i,symbol=names[idx][0],args=args[:arity],expected=want);rows.append(q)
        bad=[x for x in rows if x["exit"]==-11];assert len(rows)==247 and len(bad)==6 and len({x["symbol"] for x in bad})==3
        r["actual_isolated_math_rows"]=dict(rows=rows,pass_count=241,sigsegv_count=6,failed_symbols=sorted({x["symbol"] for x in bad}))
        # Diagnostic-only copy of the original caller with an additional alternate
        # signal stack. It reports only relative addresses to its own guard/math image.
        probe=o/"fault-probe";probe.mkdir();cross=json.loads(CROSS.read_bytes())
        for n,k in (("ordinary_scalar_extension_v1.so","extension"),("ordinary_math_v15.so","math_library")):
            b=(src/"forward"/n).read_bytes();assert ident(b)==cross["positive"]["forward"][k];(probe/n).write_bytes(b)
        b=gen.dispatch(a.math_catalog);assert b==(src/"combined_invoke.inc").read_bytes();(probe/"combined_invoke.inc").write_bytes(b)
        diag=probe/"diagnostic"
        cmd=["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-pthread","-fPIE","-pie","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source","-ffile-prefix-map="+str(o)+"=heptakernel-generated","-I",ROOT/"compatibility","-I",probe,PROBE,"-L.","-Wl,--no-as-needed","-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",diag]
        z=subprocess.run(list(map(str,cmd)),cwd=probe,env=env,capture_output=True,timeout=120);assert z.returncode==0
        r["diagnostic_probe"]=dict(identity=ident(diag.read_bytes()),source=ident(PROBE.read_bytes()),separate_signal_altstack_not_acceptance=True,failures={})
        for n in sorted({x["symbol"] for x in bad}):
            q=next(x for x in bad if x["symbol"]==n);p=single/(str(q["row"])+".bin")
            z=subprocess.run(["sh","-c",'ulimit -c 0; exec "$@"',"guard",str(diag),str(p)],cwd=probe,env=env,capture_output=True,timeout=30)
            assert z.returncode==139 and not z.stdout and len(z.stderr)==32
            fault,rsp,rip,sig,code=struct.unpack("<qqQII",z.stderr)
            assert -4096<=fault<0 and -4096<=rsp<0 and sig==11 and code==2
            (probe/(str(q["row"])+".fault.bin")).write_bytes(z.stderr)
            v=static["actual_exports"][n];raw_bound=v["conservative_call_stack_bytes"];old_margin=3*(raw_bound+8)+4096;assert old_margin>16384
            r["diagnostic_probe"]["failures"][n]=dict(row=q["row"],fault_relative_stack_base=fault,rsp_relative_stack_base=rsp,math_rip_image_offset=rip,signal=sig,signal_code=code,actual_lower_guard=True,math_internal_bound_bytes=raw_bound,math_internal_depth=v["max_depth_frames"],old_policy_margin_from_math_internal_bound=old_margin)
        assert all(x["distinct_diagnostic_32k"]["observed"]["actual_native_calls"]==5238 and x["distinct_diagnostic_32k"]["observed"]["distinct_native_exports_called"]==290 for x in prior["positive"].values())
        r.update(status="DIAGNOSED_ORDINARY_COMBINED_SCALAR_16K_HOLD",distinct_32k_observations={k:v["distinct_diagnostic_32k"]["observed"] for k,v in prior["positive"].items()},original_gate_not_relaxed=True)
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["actual_isolated_math_rows"]["pass_count"],r["actual_isolated_math_rows"]["sigsegv_count"],r["diagnostic_probe"]["failures"])
if __name__=="__main__":main()
