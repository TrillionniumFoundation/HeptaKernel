#!/usr/bin/env python3
"""Direct old/new native division replay, isolated exact helper exports."""
import argparse,ctypes as C,hashlib,json,random,statistics,subprocess,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser();p.add_argument("--compiler-dir",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    d=a.output.resolve();assert a.output==d and not d.is_relative_to(ROOT);d.mkdir();compiler=(a.compiler_dir/"compiler-rebuilt-2").resolve(strict=True)
    names={"long":"linux_watermark_boost_proposal_v1.hepta","reciprocal":"linux_watermark_boost_proposal_reciprocal_v2.hepta"};bindings={};fs={}
    for label,n in names.items():
        raw=(ROOT/"src"/n).read_bytes();i=raw.index(b"fn div10000(");j=raw.index(b"\nfn native_",i)
        src=b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(div10000)\n"+raw[i:j]+b"\n";(d/(label+".hepta")).write_bytes(src)
        q=[subprocess.run([compiler],input=src,capture_output=True,env={"PATH":""},timeout=30) for _ in range(2)]
        assert all(x.returncode==0 and not x.stderr for x in q) and q[0].stdout==q[1].stdout
        obj=d/(label+".o");obj.write_bytes(q[0].stdout);so=d/(label+".so")
        subprocess.run(["ld","-shared","-z","noexecstack","--no-undefined","-o",so,obj],check=True,timeout=30)
        f=C.CDLL(str(so)).div10000;f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fs[label]=f
        bindings[label]=dict(provider_source=ident(raw),isolated_source=ident(src),object=ident(obj.read_bytes()),library=ident(so.read_bytes()))
    M=(1<<64)-1;m=(1<<64)//10000;qmax=M//10000;rng=random.Random(20261224)
    xs=[0,1,9999,10000,10001,M,M-1,M-9999,M-10000]+[x for k in (0,1,2,429496,429497,(1<<32)-1,1<<32,qmax-1,qmax) for x in (k*10000-1,k*10000,k*10000+1) if 0<=x<=M]+[rng.getrandbits(64) for _ in range(100000)]
    corrected=0
    for x in xs:
        want=x//10000;h=(x*m)>>64
        assert h<=want<=h+1 and 0<=x-h*10000<20000 and fs["long"](x)==fs["reciprocal"](x)==want
        corrected+=int(h!=want)
    times={k:[] for k in fs};expected=sum(x//10000 for x in xs)
    for i in range(6):
        for k in (("long","reciprocal") if i%2==0 else ("reciprocal","long")):
            t=time.perf_counter_ns();total=sum(fs[k](x) for x in xs);times[k].append((time.perf_counter_ns()-t)/1e6);assert total==expected
    result=dict(status="PASS",actual_direct_cases_per_arm=len(xs),actual_correction_cases=corrected,same_input_median_ms={k:statistics.median(v) for k,v in times.items()},all_ab_ba_ms=times,compiler=ident(compiler.read_bytes()),bindings=bindings,scope="host direct isolated arithmetic, not kernel throughput")
    (d/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(result)
if __name__=="__main__":main()
