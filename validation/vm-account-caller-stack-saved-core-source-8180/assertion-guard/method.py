#!/usr/bin/env python3
"""Data-only import-boundary check: no original loader or proof functions."""
import ast
import hashlib
import json
from pathlib import Path
import sys

BASE = Path("/tmp/heptakernel-8180-caller-stack")
OLD = BASE / "source/review_vm_account_external_stack_saved.py.in"
NEW = BASE / "source/review_vm_account_external_stack_saved_assertions.py.in"
out = Path(sys.argv[1])
expected_optimize = int(sys.argv[2])
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def require(ok,message):
    if not ok:
        raise ValueError(message)
old,new = OLD.read_bytes(),NEW.read_bytes()
require(ident(old)["git_blob"]=="2fcf7e62e9e602e24684c2c0c8a3de3f9ce79878","whole old source")
require(ident(new)["git_blob"]=="6d996fdacb015ceda2867cac9093d6db8f472d68","whole new source")
anchor=b"from types import SimpleNamespace\n\nFIXED_SOURCES = ["
replacement=b'from types import SimpleNamespace\n\nif sys.flags.optimize or not __debug__:\n    raise SystemExit("Saved original stack proofs require enabled assertions")\n\nFIXED_SOURCES = ['
require(old.count(anchor)==1 and old.replace(anchor,replacement)==new
        and new.count(replacement)==1 and new.replace(replacement,anchor)==old,"whole one-patch inverse")
old_tree,new_tree=ast.parse(old),ast.parse(new)
select=lambda tree:[ast.dump(n,include_attributes=False) for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))]
require(select(old_tree)==select(new_tree),"all complete definitions unchanged")
names={node.name for node in ast.walk(new_tree) if isinstance(node,ast.FunctionDef)}
calls=[]
def profile(frame,event,arg):
    if event=="call" and frame.f_code.co_filename==str(NEW) and frame.f_code.co_name in names:
        calls.append(frame.f_code.co_name)
        raise ValueError("candidate function body must not run in guard import check")
namespace={"__name__":"_hepta_assertion_guard_data_probe","__file__":str(NEW)}
sys.setprofile(profile)
caught=None
try:
    exec(compile(new,str(NEW),"exec",dont_inherit=True),namespace)
except SystemExit as error:
    caught=error.code
finally:
    sys.setprofile(None)
require(sys.flags.optimize==expected_optimize,"actual requested optimize flag")
require(not calls,"no candidate function call")
if expected_optimize:
    require(caught=="Saved original stack proofs require enabled assertions","optimized import rejected at guard")
    require("FIXED_SOURCES" not in namespace and "review_external_stacks" not in namespace,"gate precedes original-source tables and proof definitions")
else:
    require(caught is None and namespace["ACTUAL_BINDING"] is None
            and callable(namespace["review_external_stacks"]),"ordinary import retains inactive definitions")
require(OLD.read_bytes()==old and NEW.read_bytes()==new,"whole source bytes unchanged")
report={"schema":"heptakernel.saved-core-assertion-import-check.v1","status":"PASS",
    "baseline":ident(old),"candidate":ident(new),"method":ident(Path(__file__).read_bytes()),
    "requested_optimize":expected_optimize,"actual_optimize":sys.flags.optimize,"actual_debug":__debug__,
    "caught_SystemExit":caught,"complete_definition_ASTs_equal":True,"whole_one_patch_inverse":True,
    "candidate_function_calls":calls,"new_prove_calls":0,"new_Analyzer_calls":0,"new_objdump_calls":0,
    "new_native_entries":0,"new_guest_entries":0,"actual101_qualification":None}
with out.open("xb") as handle:
    handle.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
print(json.dumps({"status":"PASS","optimize":sys.flags.optimize,"caught_SystemExit":caught,"report":str(out)},sort_keys=True))
