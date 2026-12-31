#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete only the interrupted third immutable-blob readback; no POST or refs."""
import argparse, base64, hashlib, json, os, signal, stat, subprocess, sys, time
from pathlib import Path

WORK = Path("/home/qian-qi/heptakernel-0095-work")
DELIVERY = WORK / "cpumask-next-wrap-native-v1-delivery-r1"
OUTPUT = WORK / "cpumask-next-wrap-native-v1-blob-read-continuation-r1"
PREVIOUS = WORK / "cpumask-next-wrap-native-v1-blob-upload-r1" / "report.json"
PREVIOUS_SHA = "bd1b5002e0c1b1d20187cb2dadfbdf996343a21ceb8370ef44c7a4c1a774f910"
THIRD_BLOB = "8e60739af1ee928f25f17369fead9f3658221632"
GH = Path("/usr/bin/gh")
BASE = "repos/TrillionniumFoundation/HeptaKernel/git/blobs"
MANIFEST_SHA = "6d28123b24f0a0cc4757a4e9c3fec707cda02caad6592b41084be66b46f2fc1e"
READBACK_SHA = "c332c0facf7be0445a9d185f618af0d0adad31ea7ccd472646bee3290eb8d6f7"
GH_SHA = "2fd925d68889746976958342fb749bf102bc7dc8bcba3abfa533a80ad7791673"
PY_SHA = "665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a"
SIGNALS = []
COMMANDS = []

def require(ok, message):
    if not ok:
        raise ValueError(message)

def stamp(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)

def read_file(path, maximum=33554432):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "Indirect input path")
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= maximum, "Input kind/size refused")
        pieces = []
        count = 0
        while True:
            raw = os.read(fd,1048576)
            if not raw:
                break
            pieces.append(raw); count += len(raw)
            require(count <= maximum, "Input grew")
        require(count == before.st_size and stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat()),
                "Input changed during complete read")
        raw = b"".join(pieces)
        return raw, dict(path=str(path),bytes=count,sha256=hashlib.sha256(raw).hexdigest(),
            git_blob=hashlib.sha1(b"blob "+str(count).encode()+b"\0"+raw).hexdigest(),
            mode=stat.S_IMODE(before.st_mode))
    finally:
        os.close(fd)

def parse(raw):
    def pairs(items):
        out = {}
        for key,value in items:
            require(key not in out, "Duplicate JSON key")
            out[key] = value
        return out
    return json.loads(raw,object_pairs_hook=pairs)

def write_json(path,value):
    raw = (json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    temporary = path.with_name(path.name+".tmp")
    with temporary.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary,path)
    return read_file(path)[1]

def stop_signal(signum,_frame):
    SIGNALS.append(signum)

def gh_identity():
    row = read_file(GH,67108864)[1]
    require(row["bytes"] == 45201664 and row["sha256"] == GH_SHA and row["mode"] == 0o755,
            "GitHub CLI identity changed")
    return row


def api(out,label,method,endpoint,body=None):
    require(not SIGNALS, "Upload interrupted before command")
    require(method == "GET" and endpoint == BASE+"/"+THIRD_BLOB and body is None,
            "Only the incomplete third-blob GET is allowed")
    if method == "GET":
        require(endpoint[-40:] in KNOWN_BLOBS, "Invalid fixed Git object")
    tool = gh_identity()
    argv = [str(GH),"api",endpoint,"--hostname","github.com","--method",method,
            "--header","Accept: application/vnd.github+json"]
    if body is not None:
        require(body.parent == out and body.name == label+".request.json", "Unexpected request body")
        argv.extend(["--input",str(body)])
    rec = dict(label=label,argv=argv,method=method,endpoint=endpoint,pid=None,
               status="STARTING",timeout_seconds=300,tool=tool,cleanup_errors=[])
    if body is not None:
        rec["request_body"] = read_file(body)[1]
    COMMANDS.append(rec)
    target = out/(label+".command.json")
    write_json(target,rec)
    stdout,stderr = out/(label+".stdout"),out/(label+".stderr")
    env = os.environ.copy()
    env.pop("GH_DEBUG",None); env.pop("GH_FORCE_TTY",None)
    env.update(LC_ALL="C",LANG="C",GH_PROMPT_DISABLED="1",GH_NO_UPDATE_NOTIFIER="1")
    proc = None
    observed = None
    original_error = None
    started = time.monotonic_ns()
    with stdout.open("xb") as so, stderr.open("xb") as se:
        try:
            proc = subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=so,stderr=se,
                cwd=out,env=env,start_new_session=True,close_fds=True)
            rec.update(pid=proc.pid,status="RUNNING")
            write_json(target,rec)
            deadline = time.monotonic()+300
            while observed is None:
                observed = os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                if observed is not None:
                    break
                require(not SIGNALS, "Upload interrupted")
                require(time.monotonic()<deadline, "API command exceeded 300 seconds")
                require(stdout.stat().st_size <= 33554432 and stderr.stat().st_size <= 1048576,
                        "API command output exceeded bounds")
                time.sleep(0.1)
        except BaseException as exc:
            original_error = exc
        finally:
            if proc is not None:
                try:
                    if observed is None:
                        try:
                            os.killpg(proc.pid,signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        deadline = time.monotonic()+5
                        while time.monotonic()<deadline:
                            observed = os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                            if observed is not None:
                                break
                            time.sleep(0.05)
                    # Keep the leader unreaped until its process group is closed.
                    try:
                        os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    rec["exit_code"] = proc.wait(timeout=10)
                except BaseException as cleanup:
                    rec["cleanup_errors"].append(repr(cleanup))
            so.flush(); se.flush(); os.fsync(so.fileno()); os.fsync(se.fileno())
    raw = out_id = err_id = None
    capture_errors = []
    try:
        raw,out_id = read_file(stdout)
    except BaseException as capture:
        capture_errors.append(dict(stream="stdout",error=repr(capture)))
    try:
        _,err_id = read_file(stderr,1048576)
    except BaseException as capture:
        capture_errors.append(dict(stream="stderr",error=repr(capture)))
    rec.update(duration_monotonic_ns=time.monotonic_ns()-started,stdout=out_id,stderr=err_id,
               stdout_path=str(stdout),stderr_path=str(stderr),capture_errors=capture_errors,
               signals=list(SIGNALS),error=None if original_error is None else repr(original_error))
    rec["status"] = "PASS" if original_error is None and rec.get("exit_code")==0 and not rec["cleanup_errors"] and not capture_errors and not SIGNALS else "FAIL"
    write_json(target,rec)
    require(rec["status"] == "PASS", "GitHub API command failed: "+label)
    require(gh_identity() == tool, "GitHub CLI changed during command")
    if body is not None:
        require(read_file(body)[1] == rec["request_body"], "Request body changed during API command")
    return parse(raw)


KNOWN_BLOBS = {"17e62cdb8d5f6487b6362bdd9be7bacd8a886e77",
               "a7c56a9efde07ebffc081d74d88f29ff24f11b55",
               "8e60739af1ee928f25f17369fead9f3658221632"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",required=True)
    p.add_argument("--expected-script-sha256",required=True)
    args=p.parse_args()
    require(Path(args.output)==OUTPUT and WORK.resolve(strict=True)==WORK,"Wrong fresh readback output")
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"Use -I -S -B")
    own=read_file(Path(__file__).resolve(strict=True))[1]
    require(own["sha256"]==args.expected_script_sha256,"Continuation source differs")
    py=read_file(Path(sys.executable).resolve(strict=True))[1]
    require(py["bytes"]==8014048 and py["sha256"]==PY_SHA,"Python identity differs")
    OUTPUT.mkdir(mode=0o700)
    for sig in (signal.SIGINT,signal.SIGTERM):
        signal.signal(sig,stop_signal)
    report=dict(schema="heptakernel.cpumask-capsule-third-blob-read-continuation.v1",
        status="RUNNING",source=own,python=py,commands=COMMANDS,
        repository="TrillionniumFoundation/HeptaKernel",new_blob_creations=0,
        new_get_attempts=0,git_ref_updates=0,new_compilers=0,new_targets=0,
        new_decoders=0,new_guests=0,original_qualification_reexecuted=False)
    try:
        report["gh"]=gh_identity()
        raw,previous_id=read_file(PREVIOUS)
        require(previous_id["bytes"]==17621 and previous_id["sha256"]==PREVIOUS_SHA,
                "Previous terminal receipt changed")
        old=parse(raw)
        require(old["status"]=="FAIL" and old["confirmed_creations"]==3
                and old["confirmed_complete_remote_readbacks"]==2
                and old["direct_gh_api_processes"]==6 and old["git_ref_updates"]==0,
                "Previous upload is not the expected terminal result")
        require(len(old["commands"])==6 and all(c["status"]=="PASS" for c in old["commands"][:5])
                and old["commands"][-1]["label"]=="part-0002-read"
                and old["commands"][-1]["status"]=="FAIL"
                and old["commands"][-1]["exit_code"]==1
                and not old["commands"][-1]["cleanup_errors"],"Wrong failed command")
        raw,manifest_id=read_file(DELIVERY/"capsule/capsule.json")
        require(manifest_id["sha256"]==MANIFEST_SHA,"Capsule manifest changed")
        manifest=parse(raw)
        raw,readback_id=read_file(DELIVERY/"readback-report.json")
        require(readback_id["sha256"]==READBACK_SHA,"Original complete recovery changed")
        rb=parse(raw)
        require(rb["status"]=="PASS" and rb["manifest"]["sha256"]==MANIFEST_SHA
                and rb["archive"]==manifest["archive"]
                and rb["restored"]["status"]=="FILE_ONLY_RESTORED"
                and rb["original_qualification_reexecuted"] is False,"Original recovery is incomplete")
        require(old["manifest"]==manifest_id and old["readback"]==readback_id,"Frozen identities differ")
        parts=manifest["parts"]
        require(len(parts)==3 and len(old["blobs"])==3,"Wrong part count")
        local_ids=[]
        third_raw=None
        for index,row in enumerate(parts):
            raw,identity=read_file(DELIVERY/"capsule"/row["path"],8388480)
            require(row["index"]==index and row["path"]=="archive.part-%04d"%index
                    and all(identity[k]==row[k] for k in ("bytes","sha256","git_blob","mode")),
                    "Original part identity changed")
            prior=old["blobs"][index]
            require(prior["index"]==index and prior["source"]==identity
                    and prior["git_blob"]==row["git_blob"] and prior["creation_confirmed"] is True
                    and prior["complete_remote_readback"] is (index<2),"Previous per-part state differs")
            if index<2:
                require(prior["remote_bytes"]==row["bytes"] and prior["remote_sha256"]==row["sha256"],
                        "Previous full byte-readback identity differs")
            else:
                require(row["git_blob"]==THIRD_BLOB,"Unexpected remaining object")
                third_raw=raw
            local_ids.append(identity)
        report.update(previous=previous_id,manifest=manifest_id,readback=readback_id,
                      previously_completed_readbacks=old["blobs"][:2],source_parts=local_ids)
        write_json(OUTPUT/"report.json",report)
        answer=api(OUTPUT,"part-0002-read-continuation","GET",BASE+"/"+THIRD_BLOB)
        row=parts[2]
        require(type(answer) is dict and answer.get("sha")==THIRD_BLOB
                and type(answer.get("size")) is int and answer["size"]==len(third_raw)
                and answer.get("encoding")=="base64" and type(answer.get("content")) is str,
                "Remote blob metadata differs")
        encoded=answer["content"].replace("\n","").replace("\r","")
        remote=base64.b64decode(encoded,validate=True)
        require(base64.b64encode(remote).decode("ascii")==encoded and remote==third_raw,
                "Complete remote blob bytes differ")
        require(not SIGNALS and len(COMMANDS)==1 and COMMANDS[0]["status"]=="PASS",
                "Single GET did not complete")
        for before in local_ids:
            require(read_file(Path(before["path"]),8388480)[1]==before,"Part changed during continuation")
        require(read_file(PREVIOUS)[1]==previous_id
                and read_file(DELIVERY/"capsule/capsule.json")[1]==manifest_id
                and read_file(DELIVERY/"readback-report.json")[1]==readback_id
                and read_file(Path(__file__).resolve(strict=True))[1]==own,
                "Frozen input changed during continuation")
        report.update(status="PASS",completed_readback=dict(git_blob=THIRD_BLOB,
            bytes=len(remote),sha256=hashlib.sha256(remote).hexdigest(),complete_bytes_equal=True),
            combined_complete_remote_readbacks=3)
    except BaseException as exc:
        report.update(status="FAIL",error_type=type(exc).__name__,error=str(exc))
    blocked={signal.SIGINT,signal.SIGTERM}
    signal.pthread_sigmask(signal.SIG_BLOCK,blocked)
    sealed=dict(received=list(SIGNALS),pending=sorted(signal.sigpending() & blocked))
    report.update(terminal_signal_seal=sealed,new_get_attempts=sum(c["pid"] is not None for c in COMMANDS))
    if sealed["received"] or sealed["pending"]:
        report["status"]="FAIL"
    result=write_json(OUTPUT/"report.json",report)
    print(json.dumps(dict(status=report["status"],report=result,new_blob_creations=0,
        complete_remote_readback=report.get("completed_readback"),
        combined_complete_remote_readbacks=report.get("combined_complete_remote_readbacks",2),
        git_ref_updates=0),sort_keys=True))
    return 0 if report["status"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
