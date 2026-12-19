# SPDX-License-Identifier: MIT
"""Fresh data copies and AST parsing only; no producer or observer loading."""
import ast
from decimal import Decimal
import hashlib,json,os,pathlib,signal,stat,sys,time,traceback
ROOT=pathlib.Path("/tmp/heptakernel-8180-f10-callee-compose-l-03")
STAGE=ROOT/"preparation-01"
BUNDLE=STAGE/"preparation-bundle.json"
OBSERVER={"bytes":32552,"sha256":"97c2d3c07a456e346ec7fcb86c35c92226d3bc5677b7b8b78b12c9ea6f3fa355","git_blob":"d2215eb65cea72ce352d446ed62cb850ff79be91"}
MODULE={"bytes":45752,"sha256":"6bc2b393f98439d51eac5b05f081347480817c2a5fc54ff8cfe48d6890937619","git_blob":"edf5a4c565f402ad67255017ba0a9b705d3670ae"}
def need(v,label):
    if not v:raise RuntimeError(label)
def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def trio(v):return {k:v[k] for k in ("bytes","sha256","git_blob")}
def snap(s):return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")}
def pairs(items):
    out={}
    for k,v in items:
        need(k not in out,"duplicate JSON key");out[k]=v
    return out
def reject(t):raise RuntimeError("nonfinite JSON")
def decode(b):return json.loads(b.decode("ascii"),object_pairs_hook=pairs,parse_float=Decimal,parse_constant=reject)
def equal(a,b):
    if type(a) is not type(b):return False
    if type(a) is dict:return a.keys()==b.keys() and all(equal(a[k],b[k]) for k in a)
    if type(a) is list:return len(a)==len(b) and all(equal(x,y) for x,y in zip(a,b))
    return a==b
def at(v,path):
    need(type(path) is list and len(path)<=16,"bounded field path")
    for k in path:
        if type(k) is str:need(type(v) is dict and k in v,"saved field")
        else:need(type(k) is int and type(v) is list and 0<=k<len(v),"saved list index")
        v=v[k]
    return v
def checks(v,items):
    for x in items:need(equal(at(v,x["path"]),x["value"]),"literal saved metadata")
def nonsymlink(p):
    need(p.is_absolute() and ".." not in p.parts,"absolute file")
    for x in reversed((p,)+tuple(p.parents)):need(not stat.S_ISLNK(x.lstat().st_mode),"no symlink")
def read(p,pin=None,mode=0o600,cap=64*1024*1024):
    nonsymlink(p);a=p.lstat()
    need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and stat.S_IMODE(a.st_mode)==mode,"regular fixed mode")
    need(a.st_size<=cap and (pin is None or a.st_size==pin["bytes"]),"whole bound/size")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        need(snap(os.fstat(fd))==snap(a),"stable fd");parts=[];remain=a.st_size
        while remain:
            b=os.read(fd,min(1048576,remain));need(b,"complete input");parts.append(b);remain-=len(b)
        need(not os.read(fd,1),"EOF");need(snap(os.fstat(fd))==snap(a),"stable fd after");b=b"".join(parts)
    finally:os.close(fd)
    need(snap(p.lstat())==snap(a),"stable path after")
    i=ident(b);need(pin is None or i==trio(pin),"full identity")
    return b,{"path":str(p),**i,"stat":snap(a)}
def write(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(b)
        while v:
            n=os.write(fd,v);need(n>0,"whole output");v=v[n:]
        os.fsync(fd)
    finally:os.close(fd)
    back,r=read(p,ident(b));need(back==b,"full copy readback");return r
def encoded(v):return (json.dumps(v,sort_keys=True,ensure_ascii=True,indent=2,allow_nan=False)+"\n").encode("ascii")

def metadata_check(plan,raw):
    docs={e["role"]:decode(raw[e["role"]]) for e in plan["inputs"] if e["format"]=="json"}
    table={e["role"]:e for e in plan["inputs"]}
    records=[]
    for c in plan["producer_contracts"]:
        o=docs[c["original_role"]];r=at(o,c["record_path"]);target=c["data_role"]
        need(o["schema"]==c["original_schema"],"original schema")
        checks(o,c["original_checks"])
        t=at(r,c["terminal_path"]);need(t["chunk_id"]==c["terminal_chunk"] and type(t["exit_code"]) is int and t["exit_code"]==0,"original exit")
        need(trio(at(r,c["result_path"]))==trio(table[target]),"original result identity")
        need(trio(at(o,c["source_path"]))==c["producer_source"],"original source pin")
        out=at(r,c["stdout_path"]);err=at(r,c["stderr_path"])
        need(trio(out)==trio(table[c["stdout_role"]]) and trio(err)==trio(table["empty_stderr"]),"whole streams")
        text=raw[c["stdout_role"]].decode("ascii")
        if c["stdout_text_key"] is not None:need(out[c["stdout_text_key"]]==text,"full stdout text")
        summary=decode(raw[c["stdout_role"]]);need(summary["status"]==docs[target]["status"],"summary status")
        need(trio(summary[c["summary_identity_key"]])==trio(table[target]),"summary result")
        checks(summary,c["summary_checks"]);records.append({"role":target,"original_terminal":t["chunk_id"],"literal_schema_fields_match":True})
    for c in plan["independent_reviews"]:
        o=docs[c["original_role"]];r=docs[c["result_role"]];target=c["data_role"]
        need(o["schema"]==c["original_schema"] and r["schema"]==c["report_schema"] and r["status"]==c["report_status"],"peer schema")
        checks(o,c["original_checks"]);checks(r,c["report_checks"])
        t=at(o,c["terminal_path"]);need(t["chunk_id"]==c["terminal_chunk"] and type(t["exit_code"]) is int and t["exit_code"]==0,"peer exit")
        need(trio(at(o,c["result_path"]))==trio(table[c["result_role"]]),"peer result")
        need(trio(at(r,c["author_report_path"]))==trio(table[target]),"peer exact author")
        out=at(o,c["stdout_path"]);err=at(o,c["stderr_path"])
        need(trio(out)==trio(table[c["stdout_role"]]) and trio(err)==trio(table["empty_stderr"]),"peer streams")
        text=raw[c["stdout_role"]].decode("ascii")
        if c["stdout_text_key"] is not None:need(out[c["stdout_text_key"]]==text,"peer stdout")
        summary=decode(raw[c["stdout_role"]]);need(summary["status"]==r["status"],"peer stdout status")
        need(trio(summary[c["summary_identity_key"]])==trio(table[c["result_role"]]),"peer stdout result")
        checks(summary,c["summary_checks"]);records.append({"role":target+"_independent","original_terminal":t["chunk_id"],"literal_schema_fields_match":True})
    need(len(records)==13,"ten originals and three independent reviews")
    return records

def main():
    need(sys.implementation.name=="cpython" and sys.version_info[:2]==(3,12) and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"isolated static preparation")
    need(len(sys.argv)==5 and sys.argv[1]=="--bundle-sha256" and sys.argv[3]=="--self-sha256","fixed preparation args")
    os.umask(0o077);signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(60)
    start=time.monotonic_ns();sources={};copies={};after={};error=None;report={}
    own=pathlib.Path(__file__).absolute()
    try:
        nonsymlink(ROOT);nonsymlink(STAGE);ROOT.chmod(0o700);STAGE.chmod(0o700)
        need(not (STAGE/"preparation-report.json").exists() and not (STAGE/"first-failure.json").exists(),"fresh preparation outputs")
        me,merec=read(own);need(ident(me)["sha256"]==sys.argv[4],"whole new preparation source")
        bb,br=read(BUNDLE,cap=16*1024*1024);need(ident(bb)["sha256"]==sys.argv[2],"whole frozen bundle")
        bundle=decode(bb)
        need(set(bundle)=={"schema","observer","plan","materials"} and bundle["schema"]=="heptakernel.f10-callee-data-preparation-bundle.v1","bundle schema")
        ob=bundle["observer"]["text"].encode("ascii");pb=bundle["plan"]["text"].encode("ascii")
        need(ident(ob)==OBSERVER==trio(bundle["observer"]),"observer whole source")
        need(ident(pb)==trio(bundle["plan"]),"whole plan")
        plan=decode(pb)
        need(plan["schema"]=="heptakernel.f10-callee-observer-input-plan.v1" and plan["name"]=="fixed-first-f10-callee-composition","fixed observer plan schema/name")
        entries={e["role"]:e for e in plan["inputs"]}
        need(len(entries)==len(plan["inputs"])==45,"45 complete unique inputs")
        materials={m["role"]:m for m in bundle["materials"]}
        need(len(materials)==len(bundle["materials"])==45 and materials.keys()==entries.keys(),"exact materials")
        fresh=[ROOT/"inputs",ROOT/"input-plan.json",ROOT/"observe-callee-composition-once.py",
               ROOT/"data-01",ROOT/"observation-01.stdout",ROOT/"observation-01.stderr"]
        need(all(not p.exists() and not p.is_symlink() for p in fresh),"all new scene paths absent")
        raw={};file_specs={}
        for role,e in entries.items():
            need(e["filename"]==role+".data" and set(role)<=set("abcdefghijklmnopqrstuvwxyz0123456789_"),"safe data filename")
            need(e["bytes"]<=8*1024*1024,"individual input cap")
            m=materials[role];need(trio(m)==trio(e),"material pin")
            if m["kind"]=="file":
                p=pathlib.Path(m["path"]);b,r=read(p,e,cap=8*1024*1024);sources[role]=r;file_specs[role]=(p,e)
            else:
                need(m["kind"]=="text" and type(m["text"]) is str,"text material")
                b=m["text"].encode("ascii");need(ident(b)==trio(e),"whole Git text material")
                sources[role]={"transport_bundle":trio(br),**ident(b)}
            raw[role]=b
        need(sum(map(len,raw.values()))==plan["total_input_bytes"]<=32*1024*1024,"complete aggregate")
        need(ident(raw["module"])==MODULE,"fixed new module")
        host={}
        for h in plan["host_files"]:
            need(h["role"] not in host,"unique host")
            _,r=read(pathlib.Path(h["path"]),h,mode=h["mode"]);host[h["role"]]=r
        need(set(host)=={"python","bash","env","timeout"},"complete host set")
        need(pathlib.Path(sys.executable).resolve()==pathlib.Path(host["python"]["path"]),"actual interpreter")
        source_ast=ast.parse(raw["module"].decode("ascii"),filename="new-module-only",mode="exec")
        observer_ast=ast.parse(ob.decode("ascii"),filename="new-observer-only",mode="exec")
        need(len([n for n in source_ast.body if isinstance(n,ast.FunctionDef)])==24,"new module declarations")
        need(len([n for n in observer_ast.body if isinstance(n,ast.FunctionDef)])==28,"new observer declarations")
        schema=metadata_check(plan,raw)
        (ROOT/"inputs").mkdir(mode=0o700)
        for role,e in entries.items():copies[role]=write(ROOT/"inputs"/e["filename"],raw[role])
        copies["observer"]=write(ROOT/"observe-callee-composition-once.py",ob)
        copies["input_plan"]=write(ROOT/"input-plan.json",pb)
        need(len(copies)==47,"47 complete copies")
        for role,(p,e) in file_specs.items():
            _,r=read(p,e);need(r==sources[role],"original file unchanged");after[role]=r
        for role,m in materials.items():
            if m["kind"]=="text":
                need(ident(m["text"].encode("ascii"))==trio(entries[role]),"transport text unchanged")
                after[role]=sources[role]
        for h in plan["host_files"]:
            _,r=read(pathlib.Path(h["path"]),h,mode=h["mode"])
            need(r==host[h["role"]],"host unchanged")
        for role,r in copies.items():
            _,again=read(pathlib.Path(r["path"]),r);need(again==r,"all new copies unchanged")
        _,again=read(own,trio(merec));need(again==merec,"preparer unchanged")
        _,again=read(BUNDLE,trio(br));need(again==br,"bundle unchanged")
        final_fresh=[ROOT/"data-01",ROOT/"observation-01.stdout",ROOT/"observation-01.stderr"]
        need(all(not p.exists() and not p.is_symlink() for p in final_fresh),"all three observation paths fresh")
        report={"schema":"heptakernel.f10-callee-observer-static-preparation.v1",
                "status":"ALL_45_INPUTS_OBSERVER_PLAN_COPIED_AND_AST_PARSED_NO_OBSERVATION",
                "method":trio(merec),"bundle":trio(br),"observer":OBSERVER,"module":MODULE,
                "input_plan":ident(pb),"saved_input_count":45,"saved_input_bytes":plan["total_input_bytes"],
                "complete_copy_count":47,"complete_copy_bytes":sum(x["bytes"] for x in copies.values()),
                "complete_sources_before":sources,"complete_sources_after":after,
                "complete_copies":copies,"host_before_and_after":host,"literal_original_schema_bindings":schema,
                "all_sources_and_copies_unchanged":True,"new_module_AST_definitions":24,
                "new_observer_AST_definitions":28,"fresh_observation_paths":[str(p) for p in final_fresh],
                "observer_calls":0,"new_module_calls":0,"old_producer_decoder_or_target_calls":0,
                "elapsed_ns":time.monotonic_ns()-start}
        receipt=write(STAGE/"preparation-report.json",encoded(report))
        print(json.dumps({"status":report["status"],"report":trio(receipt),"copied_files":47,
                          "saved_input_bytes":plan["total_input_bytes"],"original_schema_bindings":13,
                          "source_and_copy_postreads_equal":True,"module_and_observer_calls":0},sort_keys=True),flush=True)
        return 0
    except BaseException as e:
        failure={"schema":"heptakernel.f10-callee-static-preparation-failure.v1","status":"FAIL",
                 "type":type(e).__name__,"message":str(e),"trace":traceback.format_exc(),
                 "sources_seen":sources,"copies_written":copies,"afterreads":after,
                 "observer_or_module_calls":0}
        try:write(STAGE/"first-failure.json",encoded(failure))
        except BaseException:pass
        print(failure["trace"],file=sys.stderr,flush=True);return 1
if __name__=="__main__":
    raise SystemExit(main())
