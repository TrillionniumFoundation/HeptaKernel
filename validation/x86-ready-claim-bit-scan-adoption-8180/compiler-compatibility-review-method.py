# SPDX-License-Identifier: GPL-2.0-only
"""Only whole-file hashes and source text; never executes a retained program."""
from pathlib import Path
import hashlib,json,re
base=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-caller-adoption-k-01")
saved=Path("/workspace/scratch/8180d1087e74/source-review-02/root-compiler-restore-01/restored/ordinary")
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
names={"compiler":"compiler-rebuilt-2","candidate":"candidate/candidate-self.hepta","authoring":"candidate/authoring-source.txt","authoring_report":"candidate/authoring-report.json","bootstrap":"report.json","lock":"inputs/compatibility/hia-link-views-toolchain-lock.json"}
raw={k:(saved/n).read_bytes() for k,n in names.items()}
ids={k:ident(b) for k,b in raw.items()}
lock=json.loads(raw["lock"]);boot=json.loads(raw["bootstrap"]);ar=json.loads(raw["authoring_report"])
assert ids["compiler"]["bytes"]==lock["compiler_bytes"]==810457
assert ids["compiler"]["sha256"]==lock["compiler_sha256"]=="58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
assert ids["candidate"]["sha256"]==lock["compiler_source_sha256"]=="10e7bc6d9161741693042eb51a287a14b193930222e504554bc30eba85e4c05e"
assert ids["authoring"]["sha256"]==ar["authoring_sha256"]=="a1c1ec408e1213c5b1effbdbca3c174ef8fcf36d984749f9b6d5f3b36c7da1a0"
assert boot["status"]=="PASS" and boot["compiler_sha256"]==lock["compiler_sha256"] and boot["compiler_source_sha256"]==lock["compiler_source_sha256"]
src=raw["authoring"].decode("ascii")
def function(name):
 assert src.count("def "+name+"(")==1
 a=src.index("def "+name+"(");b=src.find("\ndef ",a+1)
 return src[a:] if b<0 else src[a:b]
func={n:function(n) for n in ("compile","parse_effects","read_function_name")}
profiles=list(dict.fromkeys(re.findall(r"@(hepta\.hia\.[^@]+)@",func["compile"])))
expected=["hepta.hia.program.link-views.v1","hepta.hia.view-link-compiler.v1","hepta.hia.program.link-scalar.v1","hepta.hia.link-compiler.v1","hepta.hia.program.v8"]
assert profiles==expected
assert "hepta.hia.program.kernel-tlb.v1" not in src and "x86.atomic." not in src and "x86.fence." not in src
assert "if token != @alloc@:" in func["parse_effects"]
assert "if token < @read@ or token > @trap@:" in func["parse_effects"]
assert "privilege" not in func["parse_effects"] and "atomic" not in func["parse_effects"]
for k,n in names.items():assert (saved/n).read_bytes()==raw[k]
result={"schema":"heptakernel.ready-claim-compiler-compatibility-source-review.v1","status":"ORDINARY_COMPILER_PROFILE_MISMATCH_FROM_SOURCE","inputs":ids,"whole_authoring_binds_original_authoring_report":True,"compiler_and_candidate_bind_original_bootstrap_and_lock":True,"exact_functions":func,"admitted_profiles":profiles,"requested_whole_caller_profile":"hepta.hia.program.kernel-tlb.v1","whole_caller_profile_admitted":False,"privilege_atomic_effects_admitted":False,"x86_atomic_fence_tokens_present":False,"ordinary_slice_profile":"hepta.hia.program.link-views.v1","ordinary_slice_profile_in_admitted_set":True,"new_compiler_calls":0,"new_native_calls":0,"project_methods_invoked":0,"guest_boots":0,"inputs_reread_unchanged":True,"scope":"Source admission inspection; not a compiler execution or complete correctness proof."}
data=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
dest=base/"compiler-compatibility-source-review.json"
with dest.open("xb") as f:f.write(data)
assert dest.read_bytes()==data
print(json.dumps({"status":result["status"],"report":ident(data)}))
