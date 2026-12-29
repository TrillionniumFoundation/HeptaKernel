#!/usr/bin/env python3
"""Neutral supplied-integer ELF link behavior; does not alter any compiler/runtime."""
import argparse,hashlib,json,os,re,subprocess
from pathlib import Path
PIN="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SYM="__ordinary_probe"
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def run(args, **kw):
    r=subprocess.run([str(x) for x in args],capture_output=True,**kw)
    if r.returncode: raise RuntimeError((args,r.returncode,r.stderr.decode(errors="replace")))
    return r.stdout
def sym(p):
    hdr=run(["readelf","-h",p]).decode()
    assert "ELF64" in hdr and "X86-64" in hdr
    out=run(["readelf","-Ws",p]).decode()
    rows=[]
    for line in out.splitlines():
        a=line.split()
        if len(a)==8 and a[-1]==SYM and a[-2]!="UND":
            rows.append({"type":a[3],"bind":a[4],"visibility":a[5],"section":a[6],"size":int(a[2])})
    assert rows and all(r==rows[0] for r in rows)
    return rows[0]
def main():
    a=argparse.ArgumentParser(); a.add_argument("--compiler",type=Path,required=True); a.add_argument("--fixtures",type=Path,required=True);a.add_argument("--build",type=Path,required=True)
    args=a.parse_args(); compiler=args.compiler.resolve(); f=args.fixtures.resolve();d=args.build.resolve();d.mkdir(parents=True,exist_ok=True)
    assert sha(compiler)==PIN
    p=f/"probe.hepta"; objs={}
    for i in range(2):
        o=d/("hia%d.o"%i)
        o.write_bytes(run([compiler],input=p.read_bytes(),env={"PATH":""}))
        objs["hia%d"%i]=o
    assert sha(objs["hia0"])==sha(objs["hia1"])
    for name,delta,weak in [("w11",11,True),("w22",22,True),("s33",33,False),("s44",44,False)]:
        o=d/(name+".o")
        cmd=["cc","-O2","-c",f/"probe.c","-o",o,"-DDELTA="+str(delta)]
        if weak: cmd.append("-DWEAK")
        run(cmd);objs[name]=o
    caller=d/"caller.o";run(["cc","-O2","-c",f/"caller.c","-o",caller])
    idents={}
    for n,p in objs.items():
        s=sym(p); assert s["type"]=="FUNC" and s["bind"]==("WEAK" if n.startswith("w") else "GLOBAL")
        idents[n]={"sha256":sha(p),"bytes":p.stat().st_size,"symbol":s}
    cases=[("w11",11,"WEAK"),("w22",22,"WEAK"),("s33",33,"GLOBAL"),("s44",44,"GLOBAL"),
       ("hia0",33,"GLOBAL"),("hia1",33,"GLOBAL"),("w11,w22",11,"WEAK"),("w22,w11",22,"WEAK"),
       ("w11,s44",44,"GLOBAL"),("s44,w11",44,"GLOBAL"),("w22,s33",33,"GLOBAL"),("s33,w22",33,"GLOBAL"),
       ("w11,hia0",33,"GLOBAL"),("hia0,w11",33,"GLOBAL"),("w22,hia1",33,"GLOBAL"),("hia1,w22",33,"GLOBAL"),
       ("w11,w22,hia0",33,"GLOBAL"),("w22,hia1,w11",33,"GLOBAL"),("hia0,w11,w22",33,"GLOBAL")]
    results=[]; transcripts={}
    mask=(1<<64)-1; model=[0,1,11,22,33,44,0x7fffffffffffffff,0x8000000000000000,mask-44,mask-33,mask-22,mask-11,mask-1,mask]
    x=0x31a478beaf9d0371
    for _ in range(1024):
        x=(x^(x<<13))&mask; x=x^(x>>7); x=(x^(x<<17))&mask; model.append(x)
    for i,(names,delta,bind) in enumerate(cases):
        xexe=d/("ok%02d"%i);run(["cc",caller,*[objs[n] for n in names.split(",")],"-o",xexe])
        s=sym(xexe);assert s["bind"]==bind and s["type"]=="FUNC"
        out=run([xexe]);rows=[[int(v,16) for v in l.split()] for l in out.decode().splitlines()]
        assert rows==[[x,(x+delta)&mask] for x in model]
        digest=hashlib.sha256(out).hexdigest()
        if delta in transcripts:assert transcripts[delta]==digest
        transcripts[delta]=digest
        results.append({"object_order":names.split(","),"expected_delta":delta,"selected_symbol":s,"rows":len(rows),"elf_sha256":sha(xexe),"transcript_sha256":digest})
    rejects=[]
    for i,names in enumerate(("s33,s44","s44,s33","hia0,s44","s44,hia0","hia0,hia1","w11,hia0,s33")):
        exe=d/("reject%02d"%i);r=subprocess.run(["cc",str(caller),*[str(objs[n]) for n in names.split(",")],"-o",str(exe)],capture_output=True)
        assert r.returncode and not exe.exists() and b"multiple definition" in r.stderr and SYM.encode() in r.stderr
        rejects.append({"object_order":names.split(","),"exit":r.returncode,"no_output":True,"reason":"multiple definition of __ordinary_probe"})
    result={"scope":"ordinary neutral supplied-integer independent host linker behavior; no original helper names, actual compiler/runtime replacement, kernel state or original ABI claim",
      "compiler_sha256":PIN,"fixtures":{n:sha(f/n) for n in ("probe.hepta","probe.c","caller.c")},
      "native_cold_objects_identical":True,"objects":idents,"successful_link_profiles":results,
      "native_c_same_delta_transcript_exact":True,"actual_row_comparisons":sum(r["rows"] for r in results),
      "duplicate_strong_rejections":rejects,"actual_linux_replacements":0,"actual_toolchain_replacements":0,
      "ordinary_current_documented_callable_export_observation":"HIA neutral __ordinary_probe is a GLOBAL FUNC; no weak export grammar attempted or capability claimed.",
      "original_weak_symbol_abi":"HOLD"}
    print(json.dumps(result,indent=2,sort_keys=True))
if __name__=="__main__":main()
