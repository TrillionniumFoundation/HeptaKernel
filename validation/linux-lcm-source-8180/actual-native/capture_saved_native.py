from pathlib import Path
import base64,hashlib,json,stat,sys
ROOT=Path("/tmp/heptakernel-lcm-8180-01")
OUT=ROOT/"native-01"
DEST=ROOT/"native-saved-data-01"
PINS=json.loads(r'''{"native_once.py":{"bytes":8351,"sha256":"13778f0f890f4ec1f7b5ec60d4cf470d032d21ffec9c016a2ca6a1edc8177cf7","git_blob":"a7a5535098303e097e32b85a21ac9bacadf4e82f"},"native-request.json":{"bytes":7263,"sha256":"7bb7f34b380d51aea4b1054293e3d4a2553519ad92fe777514e74ac2099c5c32","git_blob":"78132fcd9937dff352a66164ef2b745372ee4664"},"native-preflight.json":{"bytes":53365,"sha256":"e31f572fadb985e6e9bcd808382b201190bd1b8f2978130d48732fc2424bb1c0","git_blob":"9a8b343941b4c1f1807f16ccb15590febc86a4c0"},"original-native-execution.json":{"bytes":13301,"sha256":"69f0fd8615e6dcf059329046b18a59d08621cef7c9595794370a94126312597b","git_blob":"2aab726b59e1a4ed8804f9a053332b6f96880e64"},"compile-01/lcm.o":{"bytes":5248,"sha256":"b3b744f93e01c5f325a9fc1ca771816fb144ecd6bff1c6f9de98c127682df57b","git_blob":"e5c62bf20820596f019067dbf1d59099d666643a"},"native-01/lcm-native":{"bytes":21208,"git_blob":"c55ad74eec8f4016da23709d6eb005b9d9c6ad42","sha256":"fe6341726587a7e819ee0f975b408da90de93540fca072d8ff5f26d1202b4006"},"source/validation/linux-lcm-source-8180/expected-native-stdout.txt":{"bytes":336,"sha256":"ab76c7485750b4b646fa5ba272cc4279cb46e3d7c90988e260e129319cf20036","git_blob":"1e1f45c985014401fb88cbec36b669820c96bd8c"}}''')
MAX_FILE=64*1024*1024
def need(value,message):
    if not value:raise ValueError(message)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_nlink==1,"regular file: "+str(path))
    need(st.st_size<=MAX_FILE,"bounded file: "+str(path))
    raw=path.read_bytes();after=path.lstat()
    need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"unchanged read: "+str(path))
    return raw,{"path":str(path),"mode":stat.S_IMODE(st.st_mode),**identity(raw)}
def fixed(row):
    return {k:row[k] for k in ("bytes","sha256","git_blob")}
def inventory(root):
    need(root.resolve(strict=True)==root and root.is_dir() and not root.is_symlink(),"ordinary root")
    rows={}
    for p in sorted(root.rglob("*")):
        st=p.lstat();need(not p.is_symlink(),"no symlinks")
        if stat.S_ISDIR(st.st_mode):continue
        rows[str(p)]=read(p)[1]
    return rows
def write(path,raw):
    with path.open("xb") as f:f.write(raw)
    path.chmod(0o600)
    need(read(path)[0]==raw,"complete data write")
def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,"isolated Python data reader")
    need(not DEST.exists() and not DEST.is_symlink(),"fresh data output")
    frozen={}
    for rel,expected in PINS.items():
        raw,row=read(ROOT/rel);need(fixed(row)==expected,"fixed input "+rel);frozen[rel]=row
    req=json.loads(read(ROOT/"native-request.json")[0])
    pre=json.loads(read(ROOT/"native-preflight.json")[0])
    execution_raw=read(ROOT/"original-native-execution.json")[0]
    execution=json.loads(execution_raw)
    first=execution["initial_result"];terminal=execution["terminal_result"]
    need(first==terminal and terminal["chunk_id"]=="053a98" and terminal["exit_code"]==0,"original complete tool terminal")
    observed=json.loads(terminal["output"])
    report_raw,report_row=read(OUT/"report.json");report=json.loads(report_raw)
    need(report==observed and report["status"]=="NATIVE_ARITHMETIC_SEMANTICS_PASS","entire saved original report equals tool output")
    need(report["new_hia_compilations"]==0 and report["new_guest_entries"]==0 and report["inputs_and_native_unchanged"] is True,"fixed native scope")
    need(report["object"]==PINS["compile-01/lcm.o"] and report["native"]==PINS["native-01/lcm-native"],"object and actual native binding")
    expected=read(ROOT/"source/validation/linux-lcm-source-8180/expected-native-stdout.txt")[0]
    need(report["result"]==json.loads(expected),"exact observed results")
    commands=report["commands"]
    need(len(commands)==2 and [x["label"] for x in commands]==["gcc-build","native"],"one GCC and one native")
    need(commands[0]["argv"]==[req["host_executables_and_helpers"][1]["path"],"-std=gnu11","-O2","-Wall","-Wextra","-Werror","-fno-builtin","-fno-pie","-no-pie","-Wl,-z,noexecstack",str(ROOT/"source/tests/linux_lcm_native.c"),str(ROOT/"compile-01/lcm.o"),"-o",str(OUT/"lcm-native")],"exact original GCC argv")
    need(commands[1]["argv"]==[str(OUT/"lcm-native")],"exact original native argv")
    closures=[report["final_cleanup"]]
    for cmd in commands:
        need(cmd["exit_code"]==0 and cmd["timeout_seconds"]==60 and cmd["cwd"]==str(ROOT) and cmd["environment"]=={"PATH":"/usr/bin:/bin","LC_ALL":"C"},"original command result")
        closures.append(cmd["cleanup"])
        for name in ("stdout","stderr"):
            raw,row=read(OUT/(cmd["label"]+"."+name))
            need(identity(raw)==cmd[name],"complete original "+name)
            if name=="stderr" or cmd["label"]=="gcc-build":need(raw==b"","empty original stream")
            else:need(raw==expected,"all336 original stdout bytes")
    need(all(x["closed"] is True and x["signals"]==[] and x["reaped"]==[] for x in closures),"all original ownership closures")
    need(report["ownership"]["subreaper_enabled"] is True and report["ownership"]["initial_children"]==[],"original ownership start")
    needed={"gcc-build.stdout","gcc-build.stderr","native.stdout","native.stderr","lcm-native","report.json"}
    need({p.name for p in OUT.iterdir()}==needed,"all six native output roles")
    outputs={};raws={}
    for p in sorted(OUT.iterdir()):
        raw,row=read(p);outputs[p.name]=row;raws[p.name]=raw
    tools={}
    for expected_tool in req["host_executables_and_helpers"]:
        p=Path(expected_tool["requested"]).resolve(strict=True)
        need(str(p)==expected_tool["path"],"host resolution after run")
        raw,row=read(p)
        need(fixed(row)==fixed(expected_tool) and row["mode"]==expected_tool["mode"],"full host tool after run")
        tools[str(p)]=row
    need(len(tools)==8,"six tools and two helpers")
    rows=dict(tools)
    for path in req["charged_roots"].values():
        for p,row in inventory(Path(path)).items():
            if p in rows:need(rows[p]==row,"one physical identity")
            rows[p]=row
    old=pre["inventory_before_this_receipt"]
    need(len(old)==115 and all(rows.get(path)==row for path,row in old.items()),"all115 prior complete input bytes and modes unchanged")
    physical=sum(row["bytes"] for row in rows.values())
    native_b64=base64.b64encode(raws["lcm-native"])+b"\n"
    result={"schema":"heptakernel.lcm-native-post-custody.v1","status":"ORIGINAL_NATIVE_PASS_AND_ALL_PRIOR_INPUTS_UNCHANGED",
        "request":frozen["native-request.json"],"observer":frozen["native_once.py"],"preflight":frozen["native-preflight.json"],
        "original_tool_execution":frozen["original-native-execution.json"],"original_report":report_row,
        "original_outputs":outputs,"observed":report["result"],"original_closures":closures,
        "all_original_tool_and_command_records_checked":True,"original_stdout_all336_bytes_equal":True,
        "all115_prior_file_bytes_and_modes_unchanged":True,"original49_qualification_preserved":True,
        "six_host_executables_and_two_helpers_after_run":tools,
        "complete_current_physical_inventory_before_this_data_receipt":rows,"physical_files":len(rows),"physical_bytes":physical,
        "actual_native_base64":identity(native_b64),"actual_native":report["native"],
        "actual_GCC_calls":1,"actual_native_calls":1,"new_HIA_calls":0,"guest_calls":0,"new_subject_calls_in_this_data_reader":0,
        "scope":"Complete saved-original byte reads and mode checks. No HIA, C, native binary, compiler or guest is executed by this reader. Host shared libraries/SDK are not claimed hermetic."}
    post_raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
    need(physical+len(native_b64)+len(post_raw)<req["whole_physical_budget_bytes"],"post saved-data physical admission")
    DEST.mkdir(mode=0o700)
    write(DEST/"lcm-native.b64",native_b64)
    write(DEST/"post-custody.json",post_raw)
    need(read(OUT/"report.json")[0]==report_raw and read(OUT/"lcm-native")[0]==raws["lcm-native"],"original output unchanged after data save")
    print(json.dumps({"post_custody":post_raw.decode(),"post_custody_identity":identity(post_raw),"original_report":report_raw.decode(),
        "original_execution":execution_raw.decode(),"original_streams":{name:raws[name].decode() for name in sorted(needed-{"lcm-native","report.json"})},
        "native_base64":native_b64.decode(),"actual_native":report["native"],"new_subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
