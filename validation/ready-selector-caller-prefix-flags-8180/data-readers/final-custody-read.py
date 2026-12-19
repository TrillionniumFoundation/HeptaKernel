import hashlib,json,pathlib,stat
root=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-flags-k-01")
specs=[
("checker","check_ready_caller_prefix_flags.py",37224,"237aac7e1d1a225922587bd060f49afe319254229069e1c91a3cebed3d013096","41b7c655912c0cc88f907cf143a74074ddc0520b"),
("input","inputs/decoded-report.json",2384272,"7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378","9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"),
("report","data-01/flags-report.json",1501759,"a1d40408ef5f2a2dd11b708c5c999464ee3c68e84832fd872fcd990e43cdc8a6","82e3a0ca07dc4e7b2d60d7d01357763ab391f3d6"),
("stdout","data-01.stdout",1143,"882e3d4bce25122137cbfd3943a15376dfd0e4217baeb3bce9eda1ffa3dcdc1b","6c347543fca51a367c7b6286c2c9f640af565c30"),
("stderr","data-01.stderr",0,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")]
assert sorted(p.name for p in (root/"data-01").iterdir())==["flags-report.json"]
ids={}; raw_by_role={}
for role,name,size,sha,git in specs:
 p=root/name; a=p.stat(); raw=p.read_bytes(); b=p.stat()
 assert stat.S_ISREG(a.st_mode)
 assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
 got={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
 assert got=={"bytes":size,"sha256":sha,"git_blob":git}
 ids[role]=got; raw_by_role[role]=raw
report=json.loads(raw_by_role["report"]); terminal=json.loads(raw_by_role["stdout"])
assert report["method"]==ids["checker"] and report["decoded_report"]==ids["input"]
assert terminal["report"]==ids["report"] and terminal["counts"]==report["counts"]
assert terminal["exit_code"]==0 and terminal["status"]==report["status"]=="ALL_REACHABLE_CF_ZF_READS_MUST_DEFINED"
rows=[]
for prefix in report["prefixes"]:
 for consumer in prefix["consumers"]:
  rows.append({"prefix":prefix["prefix"],"offset":consumer["offset"],"flag":consumer["flag"],"must_defined":consumer["must_defined"],"writers":[{"offset":o["writer_offset"],"kind":o["kind"],"condition":o["condition"]} for o in consumer["origins"]],"backward_equal":consumer.get("backward_origin_search_equals_forward")})
assert len(rows)==46 and all(row["must_defined"] is True and row["backward_equal"] is True for row in rows)
print(json.dumps({"status":"SAVED_ORIGINALS_FULL_IDENTITY_AND_RECEIPT_JOIN_PASS","identities":ids,"counts":report["counts"],"saved_consumer_origin_table":rows,"new_checker_reruns":0,"target_invocations":0},sort_keys=True))
