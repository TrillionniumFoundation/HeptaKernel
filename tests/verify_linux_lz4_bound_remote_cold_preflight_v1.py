#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict preflight of already scoped raw size arithmetic only; no allocation."""
import argparse,hashlib,importlib.util,json,subprocess,tempfile
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw);assert p.returncode==0,(p.returncode,p.stderr);return p.stdout
def main():
 p=argparse.ArgumentParser()
 for n in ("root","compiler","report"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();root=a.root.resolve();comp=a.compiler.resolve();assert sha(comp.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
 source=(root/"src/linux_lz4_bound_supplied_v1.hepta").read_bytes();assert sha(source)=="011b2a0a0cb5d3f323f848f1be0353e49b66e0174f47d4853da70a48a57f888d"
 prior=json.loads((root/"validation/native-linux-lz4-bound-supplied-v1-20261224/report.json").read_bytes())
 dec=root/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf";sp=importlib.util.spec_from_file_location("stack",dec);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);m.NAMES={"native_linux_lz4_compress_bound_supplied_v1"}
 needle=b'limit:u64 = const() {"value":2113929216}';assert source.count(needle)==1;wrong=source.replace(needle,b'limit:u64 = const() {"value":2113929215}')
 entries=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for name,src,key in (("original",source,"object_sha256"),("historical_wrong_limit",wrong,"compiled_wrong_limit_object")):
   obj=run(comp,input=src,env={"PATH":""});assert obj==run(comp,input=src,env={"PATH":""}) and sha(obj)==prior[key];(d/(name+".o")).write_bytes(obj);so=d/(name+".so");run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",d/(name+".o"),"-o",so)
   st=m.analyze(so,1);assert st["engineering_pass"]==1
   if name=="original":assert st==prior["static_stack"]
   entries.append(dict(name=name,source_sha256=sha(src),object_sha256=sha(obj),elf_sha256=sha(so.read_bytes()),strict=st))
 a.report.write_text(json.dumps(dict(status="PASS_STRICT_BEFORE_ORIGINAL_TEST",entries=entries,entry_calls=0,scope="Fixed anonymous scalar raw arithmetic only; no allocation, compression or actual system."),indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
