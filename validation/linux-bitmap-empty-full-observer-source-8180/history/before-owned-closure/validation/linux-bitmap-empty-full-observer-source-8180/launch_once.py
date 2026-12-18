#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One frozen empty/full observer with unchanged provider, followed by full original-byte capture."""
from pathlib import Path, PurePosixPath
import base64,gzip,hashlib,io,json,os,resource,signal,subprocess,sys,tarfile,termios,time,traceback,types
PAYLOAD={"bytes":2686113,"sha256":"3630b7c4f8ea24b4097febe4e48e4abc5094b6fd9015b7b414f4773ee42d1004","git_blob":"9e5c4772d9abba5f00123311ff89b7564aabc78f"}
PLAN={"bytes":22459,"sha256":"ab6f45b244d1ddf690c7bbe78315908e54d7cecbf25df72e5944566ab5c37f0e","git_blob":"b00e749d1c64202e7e2ed54d268e28cee27b1966"}
ROOT=Path("/tmp/heptakernel-8180-bitmap-empty-full-native-01")
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
        "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def need(ok,message):
    if not ok: raise ValueError(message)
def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize,
         "Python -I -S -B")
    if sys.stdin.isatty():
        s=termios.tcgetattr(sys.stdin.fileno());s[0]=s[1]=s[3]=0
        s[6][termios.VMIN]=1;s[6][termios.VTIME]=0;termios.tcsetattr(sys.stdin.fileno(),termios.TCSANOW,s)
    print("BITMAP_EMPTY_FULL_SESSION_READY",flush=True)
    header=sys.stdin.buffer.readline(32);need(header.endswith(b"\n") and header[:-1].isdigit(),"payload length")
    count=int(header);need(0<count<=4*1024**2,"bounded payload")
    raw=sys.stdin.buffer.read(count);need(len(raw)==count and identity(raw)==PAYLOAD,"whole frozen payload")
    payload=json.loads(raw);planraw=payload["plan"].encode();need(identity(planraw)==PLAN,"whole frozen plan")
    plan=json.loads(planraw);files=payload["files"]
    cfg=json.loads(files["checkout/tools/linux_bitmap_empty_full.json"]["content"])
    expected={"checkout/"+v["path"]:{k:v[k] for k in PLAN} for v in cfg["inputs"].values()}
    expected["checkout/tools/linux_bitmap_empty_full.json"]={k:plan["configuration"][k] for k in PLAN}
    expected["checkout/tools/observe_linux_bitmap_empty_full_native.py.in"]={k:plan["observer"][k] for k in PLAN}
    expected["original-compiler"]=plan["original_compiler"]
    need(len(expected)==34 and set(files)==set(expected),"exact thirty-four staged files")
    hr=files["checkout/"+cfg["inputs"]["runner"]["path"]]["content"].encode()
    need(identity(hr)=={k:cfg["inputs"]["runner"][k] for k in PLAN},"whole original data-helper source")
    h=types.ModuleType("bitmap_empty_full_original_data_helpers");exec(compile(hr,"<e0a8>","exec"),h.__dict__)
    h.ROOT=ROOT;h.TOOLS=[];h.INPUTS={};h.EXPANDED_TAR_CHARGE=0
    signal.signal(signal.SIGALRM,h.alarm_handler);signal.alarm(750)
    need(Path("/tmp").resolve(strict=True)==Path("/tmp") and not ROOT.exists() and not ROOT.is_symlink(),
         "fresh canonical /tmp target")
    need(os.getuid()==1000,"fixed unprivileged execution UID")
    for role,wanted in cfg["measured_tools"].items():
        p=Path(wanted["path"]).resolve(strict=True);_,row=h.read(p)
        need(str(p)==wanted["path"] and {k:row[k] for k in PLAN}=={k:wanted[k] for k in PLAN},
             "whole measured host tool before any subject: "+role)
        if str(p) not in {r["path"] for r in h.TOOLS}: h.TOOLS.append({"path":str(p),**row})
    need(Path(sys.executable).resolve(strict=True)==Path(cfg["measured_tools"]["python"]["path"]),
         "actual measured Python")
    os.umask(0o077);ROOT.mkdir(mode=0o700)
    for name,row in files.items():
        p=PurePosixPath(name)
        need(p.as_posix()==name and not p.is_absolute() and ".." not in p.parts and row["mode"]==0o600,
             "ordinary staged path/mode")
        b=row["content"].encode() if row["encoding"]=="utf-8" else base64.b64decode(row["content"],validate=True)
        need(identity(b)==expected[name],"complete staged identity");h.save(name,b)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(150,150))
    resource.setrlimit(resource.RLIMIT_FSIZE,(h.MAX_FILE,h.MAX_FILE))
    start={"argv":plan["command"],"cwd":str(ROOT/"checkout"),"environment":{"PATH":"/usr/bin:/bin","LC_ALL":"C"},
        "timeout_seconds":660,"time_ns":time.time_ns(),"observed_in_memory_before_start":True,
        "persisted_after_terminal":True,"automatic_retry":False}
    p=None;out=b"";err=b"";failure=None;t=time.monotonic()
    try:
        p=subprocess.Popen(start["argv"],cwd=start["cwd"],env=start["environment"],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True,start_new_session=True)
        out,err=p.communicate(timeout=660)
        need(len(out)<=h.MIB and len(err)<=h.MIB and not h.group_alive(p.pid),"bounded complete observer streams and group closure")
    except BaseException as e:
        failure={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
        if p is not None:
            try: os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError: pass
            out,err=p.communicate(timeout=5)
            need(not h.group_alive(p.pid),"observer group closure before sealing")
    result={"started":p is not None,"pid":p.pid if p else None,"exit_code":p.returncode if p else None,
        "seconds":round(time.monotonic()-t,6),"owned_group_absent":p is None or not h.group_alive(p.pid),
        "error":failure,"stdout":identity(out),"stderr":identity(err)}
    reportpath=ROOT/"output/report.json";report=json.loads(h.read(reportpath)[0]) if reportpath.exists() else None
    if report:
        for name,row in report.get("inputs",{}).items():
            if not Path(name).is_relative_to(ROOT) and name not in {r["path"] for r in h.TOOLS}:
                h.TOOLS.append({"path":name,**row})
    for name,b in {"execution/plan.json":planraw,"execution/launcher.py":FROZEN_SOURCE,
        "execution/observer-start.json":h.serial(start),"execution/observer-result.json":h.serial(result),
        "execution/observer.stdout":out,"execution/observer.stderr":err}.items(): h.save(name,b)
    passed=bool(result["exit_code"]==0 and failure is None and report and
        report["status"]=="LINUX_BITMAP_EMPTY_FULL_8410_RETURNED_8_TRAPS_PASS" and report["actual_HIA_compiler_calls"]==2 and report["provider_compiler_invocations"]==0 and
        report["actual_GCC_builds"]==1 and report["actual_native_runs"]==1 and report["actual_native_entries"]==8418 and
        report["actual_native_returned_entries"]==8410 and report["actual_native_trap_entries"]==8)
    members={};buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w",format=tarfile.USTAR_FORMAT) as a:
        for p in sorted(ROOT.rglob("*")):
            if p.is_dir(): continue
            b,row=h.read(p);name=str(p.relative_to(ROOT));members[name]=row
            m=tarfile.TarInfo(name);m.size=len(b);m.mode=row["mode"]
            m.uid=m.gid=m.mtime=0;m.uname=m.gname="";a.addfile(m,io.BytesIO(b))
    tarraw=buf.getvalue();need(len(tarraw)<=h.MAX_FILE,"complete USTAR cap")
    packed=gzip.compress(tarraw,mtime=0)
    need(len(packed)<=32*h.MIB and gzip.decompress(packed)==tarraw,"complete gzip EOF/CRC and TAR bytes")
    seen=set()
    with tarfile.open(fileobj=io.BytesIO(tarraw),mode="r:") as a:
        for m in a:
            need(m.isfile() and m.name in members and m.name not in seen,"exact archive member")
            need({**identity(a.extractfile(m).read()),"mode":m.mode}==members[m.name],"whole archived bytes/mode")
            seen.add(m.name)
    need(seen==set(members),"complete original archive")
    h.save("originals.tar.gz",packed)
    receipt={"schema":"heptakernel.linux-bitmap-empty-full-native-actual-custody.v1",
        "status":"BITMAP_EMPTY_FULL_TYPED_8410_RETURNED_8_TRAPS_PASS" if passed else "BITMAP_EMPTY_FULL_CAMPAIGN_FAIL",
        "launcher":identity(FROZEN_SOURCE),"payload":PAYLOAD,"plan":PLAN,"observer":result,
        "report":identity(h.read(reportpath)[0]) if reportpath.exists() else None,
        "archive":identity(packed),"uncompressed_TAR":identity(tarraw),"members":members,
        "complete_originals_retained":True,"original_local_files_deleted":False,
        "scope":"Two new empty/full exports linked to an unchanged qualified find provider, with separate ordinary, zero, early-return and checked-trap counts; no provider compilation, original bootstrap, prior subject replay, kernel or guest activation.",
        "system_libraries_complete_custody":False,"actual_external_tools":h.TOOLS,"budget_before_receipt":h.budget()}
    rr=h.serial(receipt);h.save("custody.json",rr);h.budget()
    print("BITMAP_EMPTY_FULL_RESULT "+json.dumps({"status":receipt["status"],"observer_exit_code":result["exit_code"],
        "report":receipt["report"],"archive":receipt["archive"],"receipt":identity(rr)},sort_keys=True),flush=True)
    for i,at in enumerate(range(0,len(packed),8190)):
        print("BITMAP_EMPTY_FULL_ARCHIVE_PART "+str(i)+" "+base64.b64encode(packed[at:at+8190]).decode(),flush=True)
        need(sys.stdin.buffer.readline(32)==b"ACK\n","archive acknowledgement")
    print("BITMAP_EMPTY_FULL_ARCHIVE_RECEIPT "+base64.b64encode(rr).decode(),flush=True)
    print("BITMAP_EMPTY_FULL_ARCHIVE_DONE "+json.dumps(identity(packed),sort_keys=True),flush=True)
    signal.alarm(0);return 0 if passed else 1
try:
    raise SystemExit(main())
except SystemExit:
    raise
except BaseException as e:
    print("BITMAP_EMPTY_FULL_CAPTURE_FAILURE "+json.dumps({"type":type(e).__name__,"message":str(e),
        "automatic_retry":False,"original_local_files_deleted":False},sort_keys=True),flush=True)
    raise SystemExit(1)
