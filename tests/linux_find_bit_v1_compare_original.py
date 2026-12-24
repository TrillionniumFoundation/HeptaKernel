#!/usr/bin/env python3
"""Original Linux generic macro/functions with checked borrowed-bitmap adapter."""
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
import linux_find_bit_v1_cases as cases
import linux_find_bit_v1_reference as reference
LOCK=ROOT/"compatibility/native-linux-find-bit-v1-linux-source-lock.json"
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def source():
    lock=json.loads(LOCK.read_bytes());assert lock["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    files={}
    for row in lock["files"]:
        raw=(ROOT/row["local_path"]).read_bytes()
        assert ident(raw)=={k:row[k] for k in ("bytes","sha256")}
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["git_blob"]
        files[row["origin_path"]]=raw
    bitfiles=files["lib/find_bit.c"]
    macro,=re.findall(rb"^#define FIND_NEXT_BIT\(.*?^\}\)\n",bitfiles,re.M|re.S)
    firstmask,=re.findall(rb"^#define BITMAP_FIRST_WORD_MASK\(.*$",files["include/linux/bitmap.h"],re.M)
    ffs,=re.findall(rb"^static __always_inline __attribute_const__ unsigned int generic___ffs\(.*?^\}\n",files["include/asm-generic/bitops/__ffs.h"],re.M|re.S)
    header=b"""#include <stdint.h>
#include <stddef.h>
#include <string.h>
_Static_assert(sizeof(unsigned long)==8,"Linux LP64 original");
_Static_assert(__BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"Linux LE bitmap words");
#define BITS_PER_LONG 64
#define unlikely(x) (x)
#define min(a,b) ({ __auto_type a_=(a); __auto_type b_=(b); a_<b_?a_:b_; })
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#define __ffs(word) generic___ffs(word)
"""
    functions=[];wrappers=[]
    for export,(n,_) in reference.SPECS.items():
        function="_"+export.removeprefix("native_linux_").removesuffix("_v1")
        body,=re.findall(rf"^unsigned long {function}\(.*?^\}}\n".encode(),bitfiles,re.M|re.S);functions.append(body)
        params=",".join([f"const unsigned char *b{i},uint64_t len{i}" for i in range(n)]+["uint64_t size","uint64_t offset"])
        nulls=",".join(["NULL"]*n+["size","offset"])
        roots=",".join([f"words{i}" for i in range(n)]+["size","offset"])
        checks=" || ".join(f"len{i}<need" for i in range(n))
        copies=" ".join(f"unsigned long words{i}[64]; memcpy(words{i},b{i},need);" for i in range(n))
        wrapper=f"uint64_t {export}({params}) {{ if(size>4096)return (uint64_t)-22; if(offset>=size)return {function}({nulls}); uint64_t need=((size+63)/64)*8; if({checks})return (uint64_t)-22; {copies} return {function}({roots}); }}"
        wrappers.append(wrapper.encode())
    return header+firstmask+b"\n"+ffs+macro+b"\n".join(functions+wrappers)+b"\n",lock
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--host-report",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    native.COMPONENTS["find_bit"]="linux_find_bit_v1";host=a.host_report.resolve(strict=True);replay=native.verify_host(host);report=json.loads(host.read_bytes())
    assert report["component"]=="find_bit" and report["status"]=="PASS"
    raw_obs=(host.parent/"observations.jsonl").read_bytes(); observations=[json.loads(line) for line in raw_obs.splitlines()]
    expected=list(cases.selected_cases());assert len(observations)==len(expected)*len(report["alignments"])==replay["rechecked_calls"]
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    raw,lock=source();c=out/"original_linux_find_bit.c";c.write_bytes(raw);lib=out/"original_linux_find_bit.so";cc=Path(shutil.which("gcc") or "").resolve(strict=True)
    r=subprocess.run([str(cc),"-std=gnu11","-O2","-fPIC","-shared","-Wall","-Wextra","-Werror",str(c),"-o",str(lib)],capture_output=True,timeout=120)
    (out/"compiler.stdout").write_bytes(r.stdout);(out/"compiler.stderr").write_bytes(r.stderr);assert r.returncode==0 and not r.stderr
    handle=ctypes.CDLL(str(lib));funcs={}
    for name,(n,_) in reference.SPECS.items():
        f=getattr(handle,name);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*n+[ctypes.c_uint64]*2;f.restype=ctypes.c_uint64;funcs[name]=f
    counts=Counter(); kinds=Counter(); rows=out/"comparison.jsonl"
    with rows.open("x") as f:
        for obs,(alignment,case) in zip(observations,((al,case) for al in report["alignments"] for case in expected)):
            args=case["args"];roots=args[:-2];size,offset=args[-2:]
            assert (obs["id"],obs["entry"],obs["alignment"])==(case["id"],case["entry"],alignment)
            assert obs["arguments"]==[{"hex":x.hex()} for x in roots]+[{"word":size},{"word":offset}]
            payloads=[ctypes.create_string_buffer(x,max(1,len(x))) for x in roots]
            cc_args=[]
            for payload,root in zip(payloads,roots):cc_args += [ctypes.cast(payload,ctypes.c_void_p),len(root)]
            word=int(funcs[case["entry"]](*cc_args,size,offset));model=reference.evaluate(case["entry"],*args)
            assert word==obs["result"]==model,case["id"]
            kind="adapter_invalid_size" if size>4096 else "linux_no_read" if offset>=size else "adapter_short_root" if any(len(x)<((size+63)//64)*8 for x in roots) else "linux_scan"
            counts[case["entry"]]+=1;kinds[kind]+=1
            f.write(json.dumps({"id":case["id"],"alignment":alignment,"root_hashes":[ident(x) for x in roots],"size":size,"offset":offset,"linux_or_adapter":word,"hia":obs["result"],"python":model,"kind":kind},sort_keys=True,separators=(",",":"))+"\n")
    assert source()[0]==raw
    summary={"schema":"heptakernel.linux-find-bit-native-differential.v1","status":"PASS","locked_sources":lock,"original_compiler":ident(cc.read_bytes()),"original_extracted_source":ident(raw),"original_library":ident(lib.read_bytes()),"native_host_report":ident(host.read_bytes()),"native_observations":ident(raw_obs),"native_calls":len(observations),"saved_rechecked_calls":replay["rechecked_calls"],"new_hia_calls":0,"original_linux_calls":kinds["linux_scan"]+kinds["linux_no_read"],"adapter_refusals":kinds["adapter_invalid_size"]+kinds["adapter_short_root"],"calls_by_kind":dict(kinds),"counts_by_export":dict(counts),"exact_word_mismatches":0,"comparison_rows":ident(rows.read_bytes()),"full_linux_acceptance":"HOLD"}
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n");print(json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
