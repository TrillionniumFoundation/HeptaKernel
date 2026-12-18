#!/usr/bin/env python3
"""Authored ordinary-file data for the exact original budget functions only."""
import ast, hashlib, json, stat, tempfile, time
from pathlib import Path, PurePosixPath
BASE=Path("/tmp/heptakernel-8180-caller-suffix-budget-test")
PINS=[
 ("/tmp/heptakernel-8180-caller-suffix-observer-source-01/tools/observe_disk_init_vm_account_boot_suffix.py.in","3fa5e13bb34bfaad595bc53c7a024c334a4a282e"),
 ("/tmp/heptakernel-8180-caller-suffix-observer-source-02/tools/observe_disk_init_vm_account_boot_suffix.py.in","93b04a06ce45bc9766578795935d6aa3e233324c")]
CAP=128*1024*1024
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def need(ok,why):
    if not ok: raise AssertionError(why)
def load(pin):
    path,sha=pin;raw=Path(path).read_bytes();need(ident(raw)["git_blob"]==sha,"exact whole original source")
    functions={"need","relative","tree_inventory","budget"}
    constants={"TOOL","MAX_MEMBER_BYTES","MAX_ALL_BYTES","MAX_OUTPUT_FILES","MAX_EXPORT_BYTES"}
    nodes=[];names=[]
    for node in ast.parse(raw,filename=path).body:
        if isinstance(node,ast.FunctionDef) and node.name in functions:
            nodes.append(node);names.append(node.name)
        elif isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in constants:
            nodes.append(node);names.append(node.targets[0].id)
    need(set(names)==functions|constants,"only four exact helpers and five data assignments")
    ns={"Path":Path,"PurePosixPath":PurePosixPath,"stat":stat}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),path,"exec",dont_inherit=True),ns)
    need("capture_once" not in ns and "observe_saved_suffix" not in ns,"no context/process entry available")
    return ns,raw
def main():
    old,oldraw=load(PINS[0]);new,newraw=load(PINS[1]);cases=[];began=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="authored-",dir=BASE) as folder:
        root=Path(folder).resolve();roots={k:root/k for k in ("task","checkout","setup")}
        for path in roots.values():path.mkdir()
        output=roots["task"]/"out";output.mkdir()
        data=output/"stdout";data.write_bytes(b"abc");data.chmod(0o600)
        src=roots["checkout"]/"source";src.write_bytes(b"input");src.chmod(0o600)
        ext={str(src):{"identity":{**ident(b"input"),"mode":0o600},"roles":["authored"]}}
        def actual(*,pending_bytes=0,external_files=()):
            inventory={}
            for directory in roots.values():
                for f in directory.rglob("*"):
                    if f.is_file():
                        st=f.stat();inventory[str(f)]={"bytes":st.st_size,"mode":stat.S_IMODE(st.st_mode)}
            total=sum(row["bytes"] for row in inventory.values())
            return {"roots":{k:str(v) for k,v in roots.items()},"inventory":inventory,
                    "physical_files":len(inventory),"physical_bytes":total,
                    "pending_output_bytes":pending_bytes,"total_with_pending":total+pending_bytes,
                    "maximum_total_bytes":CAP}
        def case(name,mutate=None,wanted="reject",out=output):
            def callback(**kw):
                result=actual(**kw)
                if mutate:mutate(result)
                return result
            try:
                result=new["budget"](out,ext,callback,additional=17,reserve=31)
                need(result["all_local_input_and_output_paths_present_in_global_inventory"] is True,"full result flag")
                observed,error="accept",None
            except ValueError as e:observed,error="reject",str(e)
            cases.append({"case":name,"expected":wanted,"observed":observed,"error":error,
                          "status":"PASS" if observed==wanted else "FAIL"})
        case("complete-inventory-with48-pending",wanted="accept")
        outside=root/"outside";outside.mkdir()
        (outside/"stdout").write_bytes(b"abc");(outside/"stdout").chmod(0o600)
        need(type(old["budget"](outside,ext,actual,additional=17,reserve=31)) is dict,"old source accepts outside-output counterexample")
        case("outside-task-output",out=outside)
        case("omitted-output",lambda j:j["inventory"].pop(str(data)))
        case("omitted-input",lambda j:j["inventory"].pop(str(src)))
        case("wrong-output-size",lambda j:j["inventory"][str(data)].update(bytes=4))
        case("wrong-output-mode",lambda j:j["inventory"][str(data)].update(mode=0o644))
        case("wrong-input-size",lambda j:j["inventory"][str(src)].update(bytes=6))
        case("wrong-input-mode",lambda j:j["inventory"][str(src)].update(mode=0o644))
        case("wrong-file-count",lambda j:j.update(physical_files=3))
        case("wrong-physical-sum",lambda j:j.update(physical_bytes=7))
        case("wrong-pending-reserve",lambda j:j.update(pending_output_bytes=47))
        case("wrong-total-with-pending",lambda j:j.update(total_with_pending=55))
        case("changed-original-cap",lambda j:j.update(maximum_total_bytes=CAP+1))
        case("negative-member-size",lambda j:j["inventory"][str(src)].update(bytes=-1))
    need(Path(PINS[0][0]).read_bytes()==oldraw and Path(PINS[1][0]).read_bytes()==newraw,"sources unchanged")
    result={"schema":"heptakernel.vm-account-suffix-global-budget-authored-data-regression.v1",
            "status":"PASS" if all(c["status"]=="PASS" for c in cases) else "FAIL",
            "method":ident(Path(__file__).read_bytes()),"baseline":ident(oldraw),"candidate":ident(newraw),
            "cases":cases,"case_count":len(cases),"positive":1,"negative":13,
            "baseline_outside_output_accepted":True,"candidate_outside_output_rejected":True,
            "elapsed_seconds":time.monotonic()-began,"selected_helpers":["need","relative","tree_inventory","budget"],
            "actual_context":0,"objdump_processes":0,"Analyzer_calls":0,"actual_guest":0,
            "actual_workflow_budget":None,"authored_ordinary_files_only":True}
    raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    with (BASE/"report-02.json").open("xb") as stream:stream.write(raw)
    print(json.dumps({"status":result["status"],"cases":len(cases),"report":ident(raw)},sort_keys=True))
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
