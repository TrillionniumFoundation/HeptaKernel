#!/usr/bin/env python3
"""Read immutable failed boot data and exercise only ELF/metadata admission."""
from pathlib import Path
import ast, copy, hashlib, json, re, stat, struct, sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT=Path("/tmp/heptakernel-8180-boot101-custody-50253946205/original-files/__w/_temp/heptakernel-vm-account-boot101-build")
NEW=Path("/tmp/heptakernel-8180-boot101-typed-gate-repair/source/check_disk_init_vm_account_boot_objects_terminal.py.in")
OUT=Path("/tmp/heptakernel-8180-boot101-typed-gate-repair/saved-data-regression-01")
SEEN={}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def ident(b):
    return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def read(p,pin=None):
    a=p.lstat();need(stat.S_ISREG(a.st_mode) and not p.is_symlink(),"regular original")
    b=p.read_bytes();z=p.lstat()
    need((a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
         (z.st_dev,z.st_ino,z.st_mode,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"stable original")
    row={**ident(b),"mode":stat.S_IMODE(z.st_mode)}
    if pin is not None:need(row["git_blob"]==pin,"fixed original identity")
    need(str(p) not in SEEN or SEEN[str(p)]==row,"unchanged final read")
    SEEN[str(p)]=row
    return b
def load(raw):
    names={"need","identity","elf","metadata","object_record","signature","admit_objects"}
    t=ast.parse(raw.decode());nodes=[n for n in t.body if isinstance(n,ast.FunctionDef) and n.name in names]
    need({n.name for n in nodes}==names,"complete original byte functions")
    profile=[n for n in t.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="PROFILE"]
    need(len(profile)==1,"one original PROFILE")
    ns={"__name__":"saved_bytes_only","hashlib":hashlib,"struct":struct,"re":re,"PROFILE":ast.literal_eval(profile[0].value)}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),"<byte-functions>","exec"),ns)
    return ns
def main():
    need(not OUT.exists(),"fresh output");OUT.mkdir(parents=True,mode=0o700)
    failure_raw=read(ROOT/"failure.json","e13de65806a755ee0283c5b3d0d43aae4db1f308");f=json.loads(failure_raw)
    inv=f["partial_output_inventory"]
    need({str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file()}==set(inv)|{"failure.json"},"whole156 original set")
    for name,row in inv.items():
        read(ROOT/name);need(SEEN[str(ROOT/name)]==row,"whole155 identity and mode")
    need(f["status"]=="FAILED" and f["error"]["message"]=="unchanged exact typed import/export gate","original failed status")
    commands=f["commands_attempted"]
    need([x["command"]["label"] for x in commands]==["gcc-version","gcc-target","ld-version","nm-version","objcopy-version","objdump-version"],"six metadata commands")
    for c in commands:
        need(c["exit_code"]==0 and c["process_starts"]==c["spawn_attempts"]==1,"actual metadata completion")
        for stream in ("stdout","stderr"):
            need(ident(read(ROOT/"run/streams"/(c["command"]["label"]+"."+stream)))==c[stream],"whole raw stream")
    need(not any("/products/" in p or p=="run/observations/object-admission.json" for p in inv),"no completed build products")
    inputs=ROOT/"run/inputs"
    oldraw=read(inputs/"tools/check_disk_init_vm_account_boot_objects.py.in","1fc2264de14a8145bd307debf9a09318de28ac68")
    newraw=read(NEW,"54498df245da9d92e20b42e617ccdde9489fd9fe")
    builderraw=read(inputs/"tools/build_disk_init_vm_account_boot_bound.py.in","5cd83ae1467d08ebd7f56ce6e4e15b6c16f52fee")
    parentraw=read(inputs/"validation/vm-stat-account-boot-build-source-8180/inputs/original99-report.json","c21a504dafc0774eb87059221eea8138f732f3ba")
    compr=read(inputs/"validation/vm-account-boot101-eight-source-8180/prerequisites/component-stack-report.json","ed196cd213936dfcfe6f3536d142c1d1a67f6fd3")
    parent,comp=json.loads(parentraw),json.loads(compr)
    need(parent["status"]==comp["status"]=="PASS","saved component status")
    rows=comp["input_graph"]["ordered_objects"]
    need(len(rows)==99 and comp["input_graph"]["parent_report"]==ident(parentraw),"exact current99 origin")
    need(comp["input_graph"]["replaced"]==["original-04","original-15","original-18","original-19","original-20","original-21","original-22","original-26"],"exact8 replacements")
    olds={r["label"]:r for r in parent["candidate_objects"]}
    for r in rows:
        old=olds[r["label"]]
        if r["label"] not in comp["input_graph"]["replaced"]:
            need(all(r[k]==old[k] for k in ("identity","text","exports","metadata")),"retained91 exact")
        else:
            need(r["metadata"]["imports"]==old["metadata"]["imports"] and r["metadata"]["exports"]==old["metadata"]["exports"] and r["metadata"]["section"]==old["metadata"]["section"],"eight public metadata unchanged")
    raws=[read(ROOT/"run/original-graph/objects"/(r["label"]+".o")) for r in rows]
    old,new=load(oldraw),load(newraw)
    for r,b in zip(rows,raws):
        need(new["object_record"](b,new["elf"],r["label"],r["origin"],r["original_path"])==r,"whole consumed object record")
    graph={"schema":parent["schema"],"status":"PASS","candidate_objects":rows,
           "unique_exports":111,"import_record_count":96,"actual_external_CALL_relocations":136}
    seed=read(ROOT/"run/seed/original.o")
    seedr=read(inputs/"validation/shared-vm-seed-compilation-8180/report.json")
    sr=json.loads(seedr)
    try:old["admit_objects"](graph,raws,seed,sr)
    except ValueError as e:
        need(str(e)=="unchanged exact typed import/export gate","same original data failure")
        old_failure=str(e)
    else:raise ValueError("old guard accepted")
    result=new["admit_objects"](graph,raws,seed,sr)
    need(len(result)==100,"same100 originals")
    providers={n:r for r,_,b in result for n in r["exports"]}
    exceptional=[];typed=0
    for r,_,b in result:
        for n,e in r["metadata"]["imports"].items():
            p=providers[n]
            if n in p["metadata"]["exports"]:
                need(new["signature"](e)==new["signature"](p["metadata"]["exports"][n]),"typed signature unchanged");typed+=1
            else:exceptional.append(dict(caller=r["label"],provider=p["label"],name=n,caller_identity=r["identity"],
                provider_identity=p["identity"],provider_text=p["text"],provider_symbol=p["exports"][n],import_record=e,
                CALL_relocations=[x for x in r["metadata"]["relocations"] if x["name"]==n],historical_terminal=parent["terminal_byte_bindings"][n]))
    need(typed==93 and len(exceptional)==3 and sum(len(x["CALL_relocations"]) for x in exceptional)==10,"93 exact3 terminals10 calls")
    indices={r["label"]:i for i,r in enumerate(rows)};controls=[]
    def mutate(changes=(),labels=()):
        g,b=copy.deepcopy(graph),list(raws)
        for label,data in changes:
            i=indices[label];b[i]=data;r=g["candidate_objects"][i]
            g["candidate_objects"][i]=new["object_record"](data,new["elf"],r["label"],r["origin"],r["original_path"])
        for before,after in labels:g["candidate_objects"][indices[before]]["label"]=after
        return g,b
    def reject(name,inputs,message):
        try:new["admit_objects"](inputs[0],inputs[1],seed,sr)
        except ValueError as e:
            need(message in str(e),"intended negative gate")
            controls.append(dict(case=name,rejected=True,message=str(e)))
        else:raise ValueError("accepted negative "+name)
    def change_effect(raw,name,value):
        found=[]
        for section in new["elf"](raw)["sections"].values():
            if section["name"].startswith(".hia."):
                for relative in range(32,section["size"],320):
                    at=section["offset"]+relative;length=struct.unpack_from("<Q",raw,at+8)[0]
                    if raw[at+168:at+168+length].decode()==name:found.append(at+32)
        need(len(found)==1,"one metadata effect");out=bytearray(raw);struct.pack_into("<Q",out,found[0],value);return bytes(out)
    gate="exact fixed original terminal object/import/CALL binding"
    for e in exceptional:
        label=e["provider"];b=bytearray(raws[indices[label]]);offset=new["elf"](b)["sections"][".text"]["offset"];b[offset]^=1
        reject("changed-provider-byte:"+label,mutate(((label,bytes(b)),)),gate)
    for e in exceptional:
        label=e["caller"];b=change_effect(raws[indices[label]],e["name"],14)
        reject("changed-import-effect:"+e["name"],mutate(((label,b),)),gate)
    for label in ("shared-user-frame","brk-mlock-account-vm-frame"):
        reject("wrong-caller:"+label,mutate(labels=((label,label+"-spoof"),)),gate)
    for label in ("shared-transfer","shared-heap","original-62"):
        reject("wrong-provider:"+label,mutate(labels=((label,label+"-spoof"),)),gate)
    oldname=b"native_disk_init_usercopy\0";newname=b"native_disk_init_usercopZ\0";changes=[]
    for label in ("shared-user-frame","shared-transfer"):
        b=raws[indices[label]];need(oldname in b,"original name");changes.append((label,b.replace(oldname,newname)))
    reject("unlisted-untyped-name",mutate(changes),gate)
    tr=next((r,n) for r in rows for n in r["metadata"]["imports"] if n in providers[n]["metadata"]["exports"])
    provider=providers[tr[1]];effect=provider["metadata"]["exports"][tr[1]]["effects"]
    b=change_effect(raws[indices[provider["label"]]],tr[1],14 if effect!=14 else 10)
    reject("typed-signature-still-exact",mutate(((provider["label"],b),)),"unchanged exact typed import/export gate")
    method=ident(read(Path(__file__)));snapshot=dict(SEEN)
    for name in snapshot:read(Path(name))
    need(snapshot==SEEN,"all original source and data final read")
    report=dict(schema="heptakernel.boot101-fixed-terminal-saved-data-diagnostic.v1",
        status="SAVED_DATA_GATE_REGRESSION_PASS",original_failure=ident(failure_raw),original_failure_status_preserved="FAILED",
        original_guard_saved_data_failure=old_failure,phase="After91+8 restoration and six metadata commands; before assembly.",
        baseline_native_helper=ident(oldraw),candidate_native_helper=ident(newraw),original_builder=ident(builderraw),
        historical_graph=ident(parentraw),actual_component=ident(compr),original156_whole_inventory_verified=True,
        original_partial_files=len(inv),actual99_whole_records_equal_projection=True,
        consumed_object_rows=[dict(label=r["label"],identity=r["identity"]) for r,_,b in result],
        object_count=100,public_exports=len(providers),import_records=96,external_CALLs=136,
        exact_metadata_signature_rows=typed,fixed_terminal_edges=exceptional,negative_controls=controls,
        all_original_data_final_reread=True,new_assembly_or_linker_calls=0,new_HIA_native_guest_Analyzer_calls=0,
        new_boot_products=None,seven_success_roles=None,actual_new_boot101_acceptance=None,method=method)
    raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode();path=OUT/"report.json"
    with path.open("xb") as f:f.write(raw)
    path.chmod(0o600);need(path.read_bytes()==raw,"saved complete diagnostic")
    print(json.dumps(dict(status=report["status"],report=ident(raw),negative_controls=len(controls),original_failure="FAILED",new_subject_calls=0),sort_keys=True))
if __name__=="__main__":main()
