import hashlib,json,pathlib,subprocess,sys
base=pathlib.Path("/tmp/HeptaKernel-current-mm-pending-532aafcf-v1");root=base/"source"
out=base/"author-process";out.mkdir()
records=[]
for i,extra in enumerate(([],["--check"])):
    argv=[sys.executable,"-I","-S","-B",str(root/"tools/author_disk_init_current_mm_pending_v1.py"),*extra]
    cmd=dict(argv=argv,cwd=str(root),timeout_seconds=60,status="PENDING")
    p=out/str(i);p.mkdir();(p/"command.json").write_text(json.dumps(cmd,indent=2,sort_keys=True)+"\n")
    try:
        r=subprocess.run(argv,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=False)
        cmd.update(status="COMPLETED",returncode=r.returncode);stdout,stderr=r.stdout,r.stderr
    except subprocess.TimeoutExpired as e:
        cmd.update(status="TIMEOUT",returncode=None);stdout,stderr=e.stdout or b"",e.stderr or b""
    for name,raw in (("stdout",stdout),("stderr",stderr)):(p/name).write_bytes(raw)
    cmd["streams"]={name:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) for name,raw in (("stdout",stdout),("stderr",stderr))}
    (p/"command.json").write_text(json.dumps(cmd,indent=2,sort_keys=True)+"\n")
    records.append(cmd)
    print(json.dumps(cmd,sort_keys=True));print(stdout.decode(errors="replace"));print(stderr.decode(errors="replace"),file=sys.stderr)
    if cmd["returncode"]!=0:break
(out/"report.json").write_text(json.dumps(dict(commands=records,source_only=True,native_subject_executions=0,guest_executions=0),indent=2,sort_keys=True)+"\n")
sys.exit(0 if len(records)==2 and all(x["returncode"]==0 for x in records) else 1)
