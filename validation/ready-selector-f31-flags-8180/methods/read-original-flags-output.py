import hashlib,json,os,stat,sys
s=json.loads(sys.argv[1])
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def unique(pairs):
 d={}
 for k,v in pairs:
  assert k not in d;d[k]=v
 return d
def bad(x):raise ValueError("noninteger JSON value")
def read(path,limit,want=None):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and 0<=a.st_size<=limit
  data=b""
  while len(data)<a.st_size:
   p=os.read(fd,min(65536,a.st_size-len(data)));assert p;data+=p
  assert os.read(fd,1)==b""
  b=os.fstat(fd)
  assert (a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_mode,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
  got=identity(data);assert want is None or got==want
  assert stat.S_IMODE(a.st_mode)==0o600
  return data,got
 finally:os.close(fd)
inputs=[]
for row in s["inputs"]:
 data,got=read(row["path"],row["identity"]["bytes"],row["identity"])
 inputs.append({"role":row["role"],"path":row["path"],**got,"mode":"0600"})
assert os.listdir(s["root"]+"/data-01")==["flags-report.json"]
outputs={}
for role,name in (("report","data-01/flags-report.json"),("stdout","data-01.stdout"),("stderr","data-01.stderr")):
 raw,got=read(s["root"]+"/"+name,8388608)
 outputs[role]={"path":s["root"]+"/"+name,**got,"mode":"0600"}
 if role=="report":report=json.loads(raw,object_pairs_hook=unique,parse_float=bad,parse_constant=bad)
 else:outputs[role]["complete_text"]=raw.decode("ascii")
assert outputs["stderr"]["bytes"]==0
summary=json.loads(outputs["stdout"]["complete_text"],object_pairs_hook=unique,parse_float=bad,parse_constant=bad)
assert summary["report"]=={k:outputs["report"][k] for k in ("bytes","sha256","git_blob")}
assert summary["exit_code"]==0
assert report["method"]==s["inputs"][0]["identity"] and report["inputs"]==s["pins"]
assert summary["status"]==report["status"]=="ALL_COMPLETE_F31_CF_ZF_READS_MUST_DEFINED"
assert summary["counts"]==report["counts"]
f=report["function"];c=report["counts"]
assert f["instruction_count"]==f["reachable_instruction_count"]==331
assert c["consumer_flag_pairs"]==c["consumer_sites"]==c["reachable_consumer_flag_pairs"]==21
assert c["consumer_failures"]==len(f["failures"])==0 and f["all_reachable_consumer_reads_must_defined"] is True
assert c["all_reconstructed_edges"]==343 and c["normal_internal_edges"]==333 and c["shifts"]==7
assert c["UD2_endpoints"]==7 and c["RET_endpoints"]==2 and c["conditional_normal_call_returns"]==1
assert len(report["new_finite_data_controls"])==5 and all(x["status"]=="PASS_DATA" for x in report["new_finite_data_controls"])
pairs=[]
for row in f["consumers"]:
 assert row["must_defined"] is True and row["backward_origin_search_equals_forward"] is True
 assert row["origins"] and all(o["is_defined"] is True for o in row["origins"])
 pairs.append({"offset":row["offset"],"flag":row["flag"],"origins":row["origins"]})
catalog={o["token"]:o for o in f["origin_catalog"]}
returned=f["conditional_normal_return_flag_states"]
assert len(returned)==1 and returned[0]["CALL_offset"]==57738
for flag,tokens in returned[0]["conditional_returned_flags"].items():
 assert len(tokens)==1 and catalog[tokens[0]]["kind"]=="UNKNOWN_CALLEE_RETURN"
 assert catalog[tokens[0]]["is_defined"] is False and catalog[tokens[0]]["flag"]==flag
assert report["analysis"]["complete_method_and_five_input_postreads_equal"] is True
print(json.dumps({"schema":"heptakernel.ready-f31-flags-original-output-inventory.v1","status":"SAVED_ORIGINAL_DATA_READBACK_PASS","inputs":inputs,"outputs":outputs,"summary":summary,"all_21_consumer_origin_records":pairs,"conditional_return_state":returned,"flags_program_reruns":0,"target_calls":0},sort_keys=True))
