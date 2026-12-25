#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-only preflight for existing anonymous Dhrystone scalar fixture."""
import argparse,hashlib,importlib.util,json,subprocess,tempfile
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw);assert p.returncode==0,(p.returncode,p.stderr);return p.stdout
def main():
 p=argparse.ArgumentParser()
 for n in ("root","compiler","report"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();root=a.root.resolve();comp=a.compiler.resolve();assert sha(comp.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
 source=(root/"src/linux_dhry_supplied_proc245_v1.hepta").read_bytes();assert sha(source)=="4300f0528e5adf29782f2bb79954c8599e41a66c0ec38be48a9ea9a362322c90"
 prior=json.loads((root/"validation/native-linux-dhry-supplied-proc245-v1-20261224/report.json").read_bytes())
 dec=root/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf"
 t=dec.read_text();k="        if m[3]=='cmovne':";assert t.count(k)==1;t=t.replace(k,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+k);k="'setg','setl'";assert t.count(k)==1;t=t.replace(k,"'setg','setge','setl'")
 needle=b'char_b_bits:u64 = const() {"value":283467841536}';assert source.count(needle)==1;wrong=source.replace(needle,b'char_b_bits:u64 = const() {"value":287762808832}')
 entries=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);patch=d/"stack.py";patch.write_text(t);assert sha(patch.read_bytes())==prior["temporary_decoder_sha256"];sp=importlib.util.spec_from_file_location("stack",patch);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);m.NAMES={"native_linux_dhry_"+k+"_supplied_v1" for k in ("proc2","proc4","proc5")}
  for name,src,key in (("original",source,"native_object_sha256"),("historical_wrong_char",wrong,"compiled_wrong_char_object")):
   obj=run(comp,input=src,env={"PATH":""});assert obj==run(comp,input=src,env={"PATH":""}) and sha(obj)==prior[key];(d/(name+".o")).write_bytes(obj);so=d/(name+".so");run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",d/(name+".o"),"-o",so);st=m.analyze(so,3);assert st["engineering_pass"]==3
   if name=="original":assert st==prior["static_stack"]
   entries.append(dict(name=name,source_sha256=sha(src),object_sha256=sha(obj),elf_sha256=sha(so.read_bytes()),strict=st))
 a.report.write_text(json.dumps(dict(status="PASS_STRICT_BEFORE_ORIGINAL_TEST",decoder_sha256=prior["temporary_decoder_sha256"],entries=entries,entry_calls=0,scope="Only original explicit anonymous benchmark scalar values; no system state, allocator, kernel or production."),indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
