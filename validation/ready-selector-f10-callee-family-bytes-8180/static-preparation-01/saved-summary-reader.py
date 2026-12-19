import json,hashlib,os,stat
from pathlib import Path
root=Path("/tmp/heptakernel-8180-f10-family-bytes-preparation-l-01")
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
files={}
for name in ["prepare-source-data.py","preparation-plan.json","preparation-begin.json","preparation-result.json","preparation-01.stdout","preparation-01.stderr","materialization-result.json"]:
 p=root/name;st=p.stat();b=p.read_bytes();aft=p.stat()
 assert all(getattr(st,k)==getattr(aft,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
 files[name]={"identity":ident(b),"mode":oct(stat.S_IMODE(st.st_mode))}
r=json.loads((root/"preparation-result.json").read_bytes())
print(json.dumps({"files":files,"stdout":(root/"preparation-01.stdout").read_text(),"stderr_bytes":(root/"preparation-01.stderr").stat().st_size,"failure_absent":not os.path.lexists(root/"preparation-first-failure.json"),"status":r["status"],"archive_members":r["archive_recovery"]["member_count"],"archive_payload":r["archive_recovery"]["member_payload_bytes"],"objects":r["archive_recovery"]["selected_object_count"],"syntax":r["syntax"],"source_before":len(r["source_inputs_whole_before"]),"source_after":len(r["source_inputs_whole_after"]),"target_before":len(r["target_whole_before"]),"target_after":len(r["target_whole_after"]),"source_equal":r["all_47_source_afterreads_equal"],"target_equal":r["all_37_target_afterreads_equal"],"fresh":r["fresh_target_paths"],"calls":r["calls"],"elapsed_ns":r["elapsed_ns"]},sort_keys=True))
