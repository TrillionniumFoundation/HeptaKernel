import ast,hashlib,json,re,sys
from pathlib import Path
base=Path("/tmp/heptakernel-8180-kernel-compile-01")
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
observer=(base/"observe-new-compiler-pair.py").read_bytes()
assert identity(observer)=={"bytes":16788,"sha256":"90d4c184f56373aab19145e6c71bf640bd9f06a9ada34e3eab002aef5cbc3550","git_blob":"627578352368a4fd7f0323ce3b5db314c467f3b7"}
ast.parse(observer.decode())
specraw=(base/"compiler-build-spec.json").read_bytes()
assert identity(specraw)=={"bytes":711,"sha256":"1d8435f5ac9c130d154738f129e73362234f2419d72b6bbd75eaa499077d48b2","git_blob":"729611f94fe9e015210f99949eed0ff493baa7f2"}
s=json.loads(specraw)
for key in ("compiler","source"):
    b=Path(s[key]["path"]).read_bytes()
    assert identity(b)=={k:s[key][k] for k in ("bytes","sha256","git_blob")}
source=Path(s["source"]["path"]).read_bytes()
assert source.startswith(b"hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec\n")
assert source.split(b"\n",1)[1]==(base/"source-construction-01/candidate.hepta").read_bytes().split(b"\n",1)[1]
lines=source.decode("ascii").splitlines()
functions=[line for line in lines if line.startswith("fn ")]
blocks=[line for line in lines if line.startswith("block ")]
ops=[line for line in lines if line.startswith("  ") and " = " in line]
assert len(functions)==133 and len(blocks)==1847 and len(ops)==9560
assert all(" effects(read,write,trap) " in line for line in functions)
assert not any(line.startswith("exports(") or line.startswith("imports(") for line in lines)
assert not any(" = x86." in line for line in ops)
for name in ("compiler-build-01","compiler-build-01.stdout","compiler-build-01.stderr"):
    assert not (base/name).exists()
print(json.dumps({"status":"FIXED_COMPILER_BUILD_SPEC_AND_WHOLE_INPUTS_PASS","observer":identity(observer),"spec":identity(specraw),"shape":{"functions":len(functions),"blocks":len(blocks),"operations":len(ops)},"compiler":s["compiler"],"source":s["source"],"same_complete_source_body":True,"ordinary_Core_operations_only":True,"compiler_calls":0}))
