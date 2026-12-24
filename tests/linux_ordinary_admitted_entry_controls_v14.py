#!/usr/bin/env python3
"""Preflight and whole-corpus rejection controls for the admitted ordinary profile."""
import argparse,hashlib,json,os,struct,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("alternate-output","previous-combined-output","original-math-catalog","entry-output","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();entry=a.entry_output.resolve();assert not o.exists() and not o.is_relative_to(ROOT)
    receipt=entry/"entry-receipt.json";original=receipt.read_bytes();assert json.loads(original)["status"]=="PASS_ORDINARY_ADMITTED_ENTRY_V14_ALL_290_SCALAR_ONLY"
    s=os.statvfs(o.parent);assert s.f_bavail*s.f_frsize>5*(1<<30)+(8<<20) and s.f_favail>71000
    o.mkdir();badcat=o/"catalog.json";badcat.write_bytes(b"{}\n");badold=o/"bad-old";badold.mkdir();(badold/"combined-corpus.bin").write_bytes(b"bad")
    alt=json.loads((ROOT/"docs/evidence/native-linux-ordinary-combined-scalar-alternate-v14-20261224.json").read_bytes())
    first=next(iter(alt["positive"]));badalt=o/"bad-alt";(badalt/first).mkdir(parents=True);(badalt/first/"ordinary_math_v15.so").write_bytes(b"bad")
    controls={}
    base=dict(ALTERNATE_OUTPUT=str(a.alternate_output.resolve()),PREVIOUS_COMBINED_OUTPUT=str(a.previous_combined_output.resolve()),ORIGINAL_MATH_CATALOG=str(a.original_math_catalog.resolve()))
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    for name,override,reason in (("bad-catalog",{"ORIGINAL_MATH_CATALOG":str(badcat)},"catalog.json"),("bad-corpus",{"PREVIOUS_COMBINED_OUTPUT":str(badold)},"combined-corpus.bin"),("bad-provider",{"ALTERNATE_OUTPUT":str(badalt)},"ordinary_math_v15.so"),("existing-output",{"OUTPUT":str(entry)},"OUTPUT")):
        target=o/(name+"-result");v=base|{"OUTPUT":str(target)}|override
        q=subprocess.run(["make","--no-print-directory","-f","tools/ordinary-admitted-scalar-v14.mk","verify",*[f"{k}={x}" for k,x in v.items()]],cwd=ROOT,env=env,capture_output=True,timeout=60);(o/(name+".stderr")).write_bytes(q.stderr);(o/(name+".stdout")).write_bytes(q.stdout)
        assert q.returncode!=0 and reason.encode() in q.stderr and not target.exists() and receipt.read_bytes()==original
        controls[name]=dict(exit=q.returncode,output_created=False,prior_receipt_unchanged=True,stderr=ident(q.stderr))
    admitted=entry/"admitted";exe=admitted/first/"consumer";raw=(admitted/"admitted-corpus.bin").read_bytes();assert len(raw)==5238*72
    assert ident(raw)==json.loads((admitted/"report.json").read_bytes())["admitted_corpus"]
    for name,offset,value in (("late-index",0,290),("late-arity",8,255)):
        data=bytearray(raw);struct.pack_into("<Q",data,len(raw)-72+offset,value);p=o/(name+".bin");p.write_bytes(data)
        q=subprocess.run([str(exe),str(p)],cwd=exe.parent,env=env,capture_output=True,timeout=60);(o/(name+".stdout")).write_bytes(q.stdout);(o/(name+".stderr")).write_bytes(q.stderr)
        assert q.returncode==2 and json.loads(q.stdout)==dict(status="REFUSED_CORPUS",actual_native_calls=0)
        controls[name]=dict(exit=2,valid_prefix_rows=5237,total_rows=5238,observed=json.loads(q.stdout),input=ident(data))
    result=dict(status="PASS",whole_linux_acceptance="HOLD",production_changed=False,entry_receipt=ident(original),controls=controls)
    (o/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
