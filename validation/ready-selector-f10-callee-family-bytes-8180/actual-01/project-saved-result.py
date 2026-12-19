import json,hashlib,stat
from pathlib import Path
p=Path("/tmp/heptakernel-8180-f10-callee-family-bytes-l-01/data-01/object-byte-relations.json")
a=p.lstat();assert stat.S_ISREG(a.st_mode) and not stat.S_ISLNK(a.st_mode)
b=p.read_bytes();z=p.lstat();i={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
assert i=={"bytes":4450091,"git_blob":"774ad072cca7f53d0fffa751cd294ab03e479e87","sha256":"6cf7cfb4818c9da0b799cf6d804df6e405b526236f7f3b497e705e2d58c0d683"}
assert all(getattr(a,k)==getattr(z,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
r=json.loads(b)
modules=[]
for m in r["modules"]:
 modules.append({"module":m["module"],"source_identity":m["source_identity"],"object_identity":m["object_identity"],"whole_ELF":m["whole_ELF"],"counts":m["counts"],"mapped_bytes":m["mapped_bytes"],"private_function_ranges":{k:{"source":f["source"],"mapped_text_range":f["mapped_text_range"],"mapped_slice":f["mapped_slice"],"translation":f["translation"],"frame_bytes":f["frame_bytes"],"complete_reconstructed_byte_equality":f["complete_reconstructed_byte_equality"]} for k,f in m["private_function_relations"].items()},"direct_calls":m["direct_calls"],"wrapper_status":m["wrapper_status"],"entry_reachability_or_wrapper_to_private_body_proved":m["entry_reachability_or_wrapper_to_private_body_proved"]})
out={"schema":"heptakernel.f10-family-byte-actual-saved-projection.v1","source_full_report":i,"status":r["status"],"totals":r["totals"],"modules":modules,"controls":r["finite_local_refusal_controls"],"calls":r["calls_in_this_observation"],"scope_and_limits":r["scope_and_limits"],"all_public_wrappers_pending":r["all_public_wrappers_pending"],"qualified_runtime_or_kernel_gates":r["qualified_runtime_or_kernel_gates"],"method_identity":r["method_identity"],"manifest_identity":r["manifest_identity"],"complete_whole_before":r["complete_whole_before"],"complete_whole_after":r["complete_whole_after"],"all_37_whole_afterreads_equal":r["all_37_whole_afterreads_equal"],"first_failure":r["first_failure"],"reader_reexecuted_producer":False}
print(json.dumps(out,sort_keys=True,separators=(",",":")))
