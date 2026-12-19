#!/usr/bin/env python3
"""New data-only copying/preflight. No archived or target method is executed."""
import ast
import hashlib
import json
import os
import shutil
import stat
import sys
import traceback

PLAN = json.loads(r'''{
  "schema": "heptakernel.new-f11-tail-cold-copy-preparation-plan.v1",
  "stage": "/tmp/heptakernel-8180-f11-tail-staging-01",
  "cold": "/tmp/heptakernel-8180-f11-cold-data-01/restored",
  "root": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01",
  "rows": [
    {
      "role": "source",
      "archive_member": "inputs/stack-source.hepta",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/stack-source.hepta",
      "bytes": 85613,
      "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
      "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a",
      "source_path": "/tmp/heptakernel-8180-f11-cold-data-01/restored/inputs/stack-source.hepta",
      "kind": "fixed_original_data"
    },
    {
      "role": "object",
      "archive_member": "inputs/stack-object.data",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/stack-object.data",
      "bytes": 73120,
      "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
      "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd",
      "source_path": "/tmp/heptakernel-8180-f11-cold-data-01/restored/inputs/stack-object.data",
      "kind": "fixed_original_data"
    },
    {
      "role": "decoder",
      "archive_member": "data-01/f11-decoded-report.json",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoded-report.json",
      "bytes": 1119459,
      "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
      "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928",
      "source_path": "/tmp/heptakernel-8180-f11-cold-data-01/restored/data-01/f11-decoded-report.json",
      "kind": "fixed_original_data"
    },
    {
      "role": "execution",
      "archive_member": "original-execution.json",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder-original-execution.json",
      "bytes": 14889,
      "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
      "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4",
      "source_path": "/tmp/heptakernel-8180-f11-cold-data-01/restored/original-execution.json",
      "kind": "fixed_original_data"
    },
    {
      "role": "stdout",
      "archive_member": "decode-01.stdout",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder.stdout",
      "bytes": 1272,
      "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
      "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f",
      "source_path": "/tmp/heptakernel-8180-f11-cold-data-01/restored/decode-01.stdout",
      "kind": "fixed_original_data"
    },
    {
      "role": "stderr",
      "archive_member": "decode-01.stderr",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder.stderr",
      "bytes": 0,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
      "source_path": "/tmp/heptakernel-8180-f11-cold-data-01/restored/decode-01.stderr",
      "kind": "fixed_original_data"
    },
    {
      "role": "decoder_source",
      "archive_member": "decode_ready_f11.py",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder-source.py.txt",
      "bytes": 60763,
      "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
      "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8",
      "source_path": "/tmp/heptakernel-8180-f11-cold-data-01/restored/decode_ready_f11.py",
      "kind": "fixed_original_data"
    },
    {
      "role": "decoder_launch",
      "archive_member": "frozen-launch.json",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder-frozen-launch.json",
      "bytes": 4364,
      "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
      "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c",
      "source_path": "/tmp/heptakernel-8180-f11-cold-data-01/restored/frozen-launch.json",
      "kind": "fixed_original_data"
    },
    {
      "role": "primitive",
      "source_path": "/tmp/heptakernel-8180-f11-tail-staging-01/f11-tail-interface.json",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-tail-interface.json",
      "bytes": 14821,
      "sha256": "ac756bb9b77acf1a557bcd1ab864dc9415de6baa8c8577ab638a11a675b2439e",
      "git_blob": "d40f3cb36507a26d538b9958bd4636af69bb1911",
      "kind": "new_written_interface"
    },
    {
      "role": "method",
      "source_path": "/tmp/heptakernel-8180-f11-tail-staging-01/prove-f11-post-cas-tail.py",
      "destination": "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/prove-f11-post-cas-tail.py",
      "bytes": 60483,
      "sha256": "34aaa65324737bb67f2ac9fe080d92a982489b9e5900630254ec69c881b74d8f",
      "git_blob": "1cfa62de15ff0940d2bc277b7ce5b9c59689e625",
      "kind": "new_checker_text"
    }
  ],
  "output_paths": [
    "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/data-01",
    "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/tail-01.stdout",
    "/tmp/heptakernel-8180-f11-post-cas-tail-r-01/tail-01.stderr"
  ],
  "files": 10,
  "bytes": 1434784
}''')
LIMIT = 2097152

def ident(data):
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(data)).encode("ascii")+b"\0"+data).hexdigest()}

def plain_parents(path):
    if not os.path.isabs(path):
        raise ValueError("nonabsolute path")
    parent = os.path.dirname(path)
    while True:
        st=os.lstat(parent)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise ValueError("nonplain parent "+parent)
        if parent == "/":
            break
        parent=os.path.dirname(parent)

def read_whole(path, expected=None, mode=None):
    plain_parents(path)
    before=os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError("not single-link regular data "+path)
    if mode is not None and stat.S_IMODE(before.st_mode) != mode:
        raise ValueError("mode "+path)
    if before.st_size > LIMIT:
        raise ValueError("byte limit "+path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        opened=os.fstat(fd)
        if (opened.st_dev,opened.st_ino,opened.st_size)!=(before.st_dev,before.st_ino,before.st_size):
            raise ValueError("open changed "+path)
        chunks=[]
        remaining=LIMIT+1
        while remaining:
            piece=os.read(fd,min(65536,remaining))
            if not piece:
                break
            chunks.append(piece)
            remaining-=len(piece)
        data=b"".join(chunks)
        after=os.fstat(fd)
    finally:
        os.close(fd)
    if len(data)>LIMIT or len(data)!=before.st_size:
        raise ValueError("incomplete "+path)
    fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink)
    if fields(before)!=fields(after) or fields(before)!=fields(os.lstat(path)):
        raise ValueError("read changed "+path)
    actual=ident(data)
    if expected is not None and any(actual[k]!=expected[k] for k in ("bytes","sha256","git_blob")):
        raise ValueError("identity "+path)
    return data,{"path":path,**actual,"mode":format(stat.S_IMODE(before.st_mode),"04o"),
                 "device":before.st_dev,"inode":before.st_ino,"size":before.st_size,
                 "mtime_ns":before.st_mtime_ns,"ctime_ns":before.st_ctime_ns}

def create_file(path,data):
    plain_parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view=memoryview(data)
        while view:
            n=os.write(fd,view)
            if n<=0:
                raise OSError("incomplete write")
            view=view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)

def main():
    if sys.flags.isolated!=1 or sys.flags.no_site!=1 or sys.flags.dont_write_bytecode!=1 or sys.flags.optimize!=0:
        raise ValueError("interpreter flags")
    os.umask(0o077)
    if os.path.lexists(PLAN["root"]):
        raise ValueError("fresh root already exists")
    for p in PLAN["output_paths"]:
        if os.path.lexists(p):
            raise ValueError("prior output "+p)
    report_path=PLAN["stage"]+"/preparation-report.json"
    failure_path=PLAN["stage"]+"/preparation-failure.json"
    if os.path.lexists(report_path) or os.path.lexists(failure_path):
        raise ValueError("previous preparation artifact")
    self_data,self_before=read_whole(os.path.abspath(__file__))
    entries=[]
    for row in PLAN["rows"]:
        data,before=read_whole(row["source_path"],row,0o600 if row["kind"]=="fixed_original_data" else None)
        if not row["destination"].startswith(PLAN["root"]+"/"):
            raise ValueError("destination escape")
        entries.append((row,data,before))
    if len(entries)!=PLAN["files"] or sum(len(d) for _,d,_ in entries)!=PLAN["bytes"]:
        raise ValueError("complete input totals")
    method=next(d for r,d,_ in entries if r["role"]=="method")
    ast.parse(method.decode("ascii"),filename=next(r["destination"] for r,_,_ in entries if r["role"]=="method"))
    runtime_path="/usr/local/bin:/usr/bin:/bin"
    runtimes={k:shutil.which(k,path=runtime_path) for k in ("python3","timeout","env")}
    if not all(runtimes.values()):
        raise ValueError("recipe runtime absent")
    plain_parents(PLAN["root"])
    os.mkdir(PLAN["root"],0o700)
    os.mkdir(PLAN["root"]+"/inputs",0o700)
    copied=[]
    for row,data,before in entries:
        create_file(row["destination"],data)
        copied_data,copied_record=read_whole(row["destination"],row,0o600)
        if copied_data!=data:
            raise ValueError("copy differs")
        copied.append({"role":row["role"],"source_before":before,"destination_after":copied_record})
    source_after=[]
    for row,data,before in entries:
        reread,record=read_whole(row["source_path"],row,0o600 if row["kind"]=="fixed_original_data" else None)
        if reread!=data or record!=before:
            raise ValueError("source changed during preparation")
        source_after.append(record)
    new_self,self_after=read_whole(os.path.abspath(__file__))
    if new_self!=self_data or self_before!=self_after:
        raise ValueError("preparation source changed")
    absent={p:not os.path.lexists(p) for p in PLAN["output_paths"]}
    if not all(absent.values()):
        raise ValueError("output created during preparation")
    result={
        "schema":"heptakernel.new-f11-tail-cold-copy-preparation.v1",
        "status":"FRESH_TEN_WHOLE_FILES_READY_NO_CHECKER_INVOCATION",
        "plan":PLAN,"copied":copied,"source_postreads":source_after,
        "preparation_source_before":self_before,"preparation_source_after":self_after,
        "new_checker_AST_parse_only":True,"AST_method_identity":ident(method),
        "frozen_recipe_runtime_paths":runtimes,"fresh_output_paths_absent":absent,
        "root_mode":format(stat.S_IMODE(os.lstat(PLAN["root"]).st_mode),"04o"),
        "inputs_mode":format(stat.S_IMODE(os.lstat(PLAN["root"]+"/inputs").st_mode),"04o"),
        "new_checker_calls":0,"old_method_calls":0,"compiler_calls":0,"target_or_CPU_calls":0,"guest_calls":0}
    output=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode("ascii")
    create_file(report_path,output)
    reread,_=read_whole(report_path,ident(output),0o600)
    if reread!=output:
        raise ValueError("report differs")
    print(json.dumps({"status":result["status"],"files":len(copied),"bytes":sum(x["destination_after"]["bytes"] for x in copied),"report":ident(output),"new_checker_calls":0},sort_keys=True))

if __name__=="__main__":
    try:
        main()
    except BaseException as exc:
        failure={"schema":"heptakernel.new-f11-tail-cold-copy-preparation-failure.v1","error_type":type(exc).__name__,"error":str(exc),"traceback":traceback.format_exc(),"new_checker_calls":0,"old_method_calls":0,"target_or_CPU_calls":0}
        try:
            create_file(PLAN["stage"]+"/preparation-failure.json",(json.dumps(failure,indent=2,sort_keys=True)+"\n").encode("utf-8"))
        except BaseException as write_exc:
            print("failure marker write failed: "+repr(write_exc),file=sys.stderr)
        traceback.print_exc()
        sys.exit(1)
