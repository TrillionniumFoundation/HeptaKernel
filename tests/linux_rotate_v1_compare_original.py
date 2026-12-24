#!/usr/bin/env python3
"""Compile the exact pinned Linux rotate function bodies and compare real runs."""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from collections import Counter
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import linux_time64_native as native
import linux_rotate_v1_cases as cases
import linux_rotate_v1_reference as reference
LOCK=ROOT/"compatibility/native-linux-rotate-v1-linux-source-lock.json"
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def source():
    lock=json.loads(LOCK.read_bytes()); assert lock["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    row,=lock["files"]; raw=(ROOT/row["local_path"]).read_bytes()
    assert ident(raw)=={k:row[k] for k in ("bytes","sha256")}
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["git_blob"]
    line=b"#include <stdint.h>\n_Static_assert(sizeof(unsigned int)==4, \"Linux unsigned int width\");\n"
    definitions=[]; wrappers=[]
    for name,(width,_) in reference.WIDTHS.items():
        original=name.removeprefix("native_linux_").removesuffix("_v1")
        utype=f"__u{width}"
        pattern=rf"^static inline {utype} {original}\({utype} word, unsigned int shift\)\n\{{\n[^{{}}]+\n\}}".encode()
        matches=re.findall(pattern,raw,re.M); assert len(matches)==1
        definitions.append(matches[0])
        wrappers.append(f"uint64_t {name}(uint64_t v,uint64_t s) {{ return {original}(({utype})v,(unsigned int)s); }}".encode())
    typedefs=b"\n".join(f"typedef uint{w}_t __u{w};".encode() for w in (8,16,32,64))
    return line+typedefs+b"\n"+b"\n".join(definitions)+b"\n"+b"\n".join(wrappers)+b"\n",row
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--host-report",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    native.COMPONENTS["rotate"]="linux_rotate_v1"
    host=a.host_report.resolve(strict=True); replay=native.verify_host(host); report=json.loads(host.read_bytes())
    assert report["component"]=="rotate" and report["status"]=="PASS" and report["alignments"]==[0]
    obs_raw=(host.parent/"observations.jsonl").read_bytes()
    observations=[json.loads(x) for x in obs_raw.splitlines()]
    expected=list(cases.selected_cases()); assert len(expected)==len(observations)==replay["rechecked_calls"]
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    raw,row=source();c=out/"original_linux_rotate.c";c.write_bytes(raw);lib=out/"original_linux_rotate.so"
    cc=Path(shutil.which("gcc") or "").resolve(strict=True)
    r=subprocess.run([str(cc),"-std=gnu11","-O2","-fPIC","-shared","-Wall","-Wextra","-Werror",str(c),"-o",str(lib)],capture_output=True,timeout=120)
    (out/"compiler.stdout").write_bytes(r.stdout);(out/"compiler.stderr").write_bytes(r.stderr)
    assert r.returncode==0 and not r.stderr
    handle=ctypes.CDLL(str(lib)); functions={}
    for name in reference.EXPORTS:
        f=getattr(handle,name);f.argtypes=[ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64;functions[name]=f
    counts=Counter(); rows=out/"comparison.jsonl"
    with rows.open("x") as f:
        for obs,case in zip(observations,expected):
            w,s=case["args"]
            assert (obs["id"],obs["entry"])==(case["id"],case["entry"]) and obs["arguments"]==[{"word":w},{"word":s}]
            value=int(functions[case["entry"]](w,s)); model=reference.evaluate(case["entry"],w,s)
            assert value==obs["result"]==model,case["id"]
            f.write(json.dumps({"id":case["id"],"word":w,"shift":s,"linux":value,"hia":obs["result"],"python":model},sort_keys=True,separators=(",",":"))+"\n")
            counts[case["entry"]]+=1
    assert source()[0]==raw
    summary={"status":"PASS","schema":"heptakernel.linux-rotate-native-differential.v1","locked_header":row,"original_compiler":ident(cc.read_bytes()),"original_extracted_source":ident(raw),"original_library":ident(lib.read_bytes()),"native_host_report":ident(host.read_bytes()),"native_observations":ident(obs_raw),"original_calls":len(expected),"native_calls":len(observations),"rechecked_calls":replay["rechecked_calls"],"new_hia_calls":0,"counts_by_export":dict(counts),"exact_word_mismatches":0,"comparison_rows":ident(rows.read_bytes()),"full_linux_acceptance":"HOLD"}
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n");print(json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
