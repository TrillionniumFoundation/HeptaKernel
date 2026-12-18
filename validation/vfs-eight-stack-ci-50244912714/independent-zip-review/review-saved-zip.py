import sys,json,urllib.request,hashlib,pathlib,os,zipfile,zlib,tarfile,io,resource,time
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
resource.setrlimit(resource.RLIMIT_FSIZE,(64<<20,64<<20))
cfg=json.load(sys.stdin)
started=time.monotonic()
def need(ok,msg):
    if not ok: raise ValueError(msg)
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def equal(raw,pin):
    got=ident(raw)
    need(all(got[k]==pin[k] for k in ("bytes","sha256","git_blob")),"whole byte identity")
    return got
root=pathlib.Path("/tmp/heptakernel-8180-ci-independent-read-50244912714")
need(str(root.resolve())==str(root),"canonical fresh data-review root")
need(root.is_dir(),"existing original data-review root")
target=root/"original-artifact.zip"
h=hashlib.sha256(); n=0
with target.open("rb") as source:
    while True:
        block=source.read(1<<20)
        if not block: break
        n+=len(block); need(n<=cfg["zip_bytes"],"original ZIP bound")
        h.update(block)
need(n==cfg["zip_bytes"] and h.hexdigest()==cfg["zip_sha256"],"official artifact ZIP digest")
with zipfile.ZipFile(target) as z:
    infos=z.infolist()
    names={i.filename:i for i in infos}
    need(len(names)==len(infos),"unique ZIP names")
    need(all(not i.filename.startswith("/") and all(p not in ("..",".") for p in i.filename.rstrip("/").split("/")) and not i.flag_bits&1 for i in infos),"ordinary nonencrypted ZIP paths")
    manifest_candidates=[i for i in infos if i.file_size==cfg["manifest"]["bytes"] and not i.is_dir()]
    matching=[(i.filename,z.read(i)) for i in manifest_candidates if ident(z.read(i))==cfg["manifest"]]
    need(len(matching)==1,"exact original exporter manifest present in ZIP")
    manifest_name,manifest_raw=matching[0]; m=json.loads(manifest_raw)
    need(m["source_commit"]==cfg["source_commit"] and m["workflow_run_id"]=="50244912714" and len(m["members"])==326,"same complete execution")
    zip_prefix="heptakernel-8180-vfs-eight-ci-01/artifacts/"
    member_raw={}
    for name,pin in m["members"].items():
        zip_name=zip_prefix+name
        need(zip_name in names and not names[zip_name].is_dir(),"every original member in fixed ZIP namespace")
        raw=z.read(zip_name); equal(raw,pin)
        if name in ("stack13/report.json","stack13/analysis-report.json","stack13/whole-image-binding.json","stack13/analysis.elf","controller/report.json","complete/views3/output/report.json"):
            member_raw[name]=raw
    archive_candidates=[i for i in infos if i.file_size==m["artifact"]["bytes"] and not i.is_dir()]
    archives=[(i.filename,z.read(i)) for i in archive_candidates if ident(z.read(i))==m["artifact"]]
    need(len(archives)==1,"exact complete exported gzip present")
    archive_name,compressed=archives[0]
    need(set(names)=={zip_prefix+n for n in m["members"]}|{manifest_name,archive_name},"exact ZIP326 originals plus exporter pair")
    dec=zlib.decompressobj(31)
    plain=dec.decompress(compressed,128<<20)
    need(dec.eof and not dec.unused_data and not dec.unconsumed_tail,"whole gzip EOF/CRC and single member")
    observed={}
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as tf:
        for ti in tf:
            need(ti.name in m["members"] and ti.name not in observed and ti.isreg() and not ti.linkname and not ti.pax_headers and ti.sparse is None,"complete ordinary TAR originals")
            pin=m["members"][ti.name]
            need(ti.size==pin["bytes"] and ti.mode==pin["mode"],"original mode/size")
            raw=tf.extractfile(ti).read((64<<20)+1); equal(raw,pin)
            observed[ti.name]={"mode":ti.mode,**ident(raw)}
    need(observed==m["members"],"all326 whole original TAR records and modes")
    report=json.loads(member_raw["stack13/report.json"]); analysis=json.loads(member_raw["stack13/analysis-report.json"])
    binding=json.loads(member_raw["stack13/whole-image-binding.json"]); compile_report=json.loads(member_raw["complete/views3/output/report.json"])
    need(report["status"]==analysis["status"]==binding["status"]=="PASS" and report["all_original_inputs_final_reread"] is True,"original whole-image and thirteen report PASS")
    need(report["linked_image"]=={**ident(member_raw["stack13/analysis.elf"]),"mode":0o600} and binding["whole_image"]==ident(member_raw["stack13/analysis.elf"]),"whole image receipt")
    need(report["observer"]["git_blob"]=="90327fae820965634232827bfe847c365d2fbb4f","unchanged reviewed driver")
    need(report["complete_analysis_report"]["git_blob"]==ident(member_raw["stack13/analysis-report.json"])["git_blob"],"complete actual Analyzer receipt")
    acceptance=report["thirteen_root_acceptance"]
    need(acceptance==analysis["acceptance"] and len(acceptance)==13 and len({r["export"] for r in acceptance})==13,"same13 roots")
    for row in acceptance:
        need(row["required"]==row["incoming"]*3+4096 and row["capacity"]==65536 and row["fits"] is True and row["margin"]==65536-row["required"]>=0,"unchanged13 policy arithmetic")
    need([c["label"] for c in report["commands"]]==["ld-list","objdump-list","link","objdump"] and all(c["exit_code"]==0 for c in report["commands"]),"all four original commands")
    need([binding[k] for k in ("object_count","public_exports","import_record_count","actual_CALL_relocations","retained_original_objects","replaced_original_objects")]==[99,111,96,136,91,8],"exact image interface")
    need(compile_report["actual_HIA_compiler_calls"]==6 and compile_report["status"]=="THREE_ORIGINAL_VIEWS_DOUBLE_COMPILE_CANONICAL_OBJECT_PASS","real CI six compile result")
    result={"schema":"heptakernel.root-original-eight-ci-artifact-byte-review.v1","status":"PASS","method":"Independent official GitHub artifact ZIP download; full ZIP member reads, complete exported gzip CRC and complete TAR member bytes/modes. Saved report arithmetic; no tool or Analyzer rerun.","official_zip":{"artifact_id":17205966501,"bytes":n,"sha256":h.hexdigest()},"manifest":ident(manifest_raw),"exported_archive":ident(compressed),"whole_tar":ident(plain),"all_original_members":len(observed),"complete_original_member_bytes":sum(r["bytes"] for r in observed.values()),"original_report":ident(member_raw["stack13/report.json"]),"original_analysis":ident(member_raw["stack13/analysis-report.json"]),"original_whole_image_binding":ident(member_raw["stack13/whole-image-binding.json"]),"image":ident(member_raw["stack13/analysis.elf"]),"original_CI_compile_report":ident(member_raw["complete/views3/output/report.json"]),"CI_compile_objects":{name:obj["object"] for name,obj in compile_report["objects"].items()},"thirteen_root_acceptance":acceptance,"report_keys":list(report),"analysis_counts":{k:analysis["stack"][k] for k in ("decoded_instruction_count","analyzed_reachable_instructions","analyzed_reachable_functions","analyzed_direct_call_sites","all_99_objects_byte_bound","unknown_reachable_stack_effects","inconsistent_stack_merges")},"commands":[{k:c.get(k) for k in ("label","exit_code","seconds","started","process_group_absent","pipes_closed")} for c in report["commands"]],"original_physical_budget":m["budget_after_archive"],"seconds":time.monotonic()-started,"subject_executions_in_review":0,"Analyzer_replays":0,"guest_executions":0,"full_linux_acceptance":"HOLD","local_root":str(root)}
    raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    p=root/"root-byte-review.json";p.write_bytes(raw);p.chmod(0o600)
    print(raw.decode(),end="")
