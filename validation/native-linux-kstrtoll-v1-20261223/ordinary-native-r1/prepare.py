import ast,hashlib,json,os,shutil,stat,sys,traceback
from pathlib import Path
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
raw_input=sys.stdin.buffer.read();S=json.loads(raw_input)
B=Path(S["target_base"]);R=B/"HeptaKernel";Q=B/"qualified-tools";OUT=B/"preparation-r1"
C=S["component"]
SPECS={
 "kstrtoll":dict(tests=19,source_tests=19,physical=42,source_physical=30,author_pins=21,linux_inputs=18,case_rows=12764,exports=1,metadata=352,functions=5,blocks=53,instructions=235,adapter_git="b6e1c9b2b3522f98d56101989209f5bddd031f1d",hia_git="11b607515db47e0d8a22a383c1922107e8e9b145",abi_git="1e5ef7bfdf5f42fb9a8ff4e5c72dc1085bbe4fe4")}
assert C in SPECS
SPEC=SPECS[C]
FORBIDDEN={"subprocess.Popen","ctypes.dlopen","ctypes.call_function","os.system","os.fork","os.forkpty","os.exec","os.posix_spawn","os.posix_spawnp","os.spawn","socket.__new__","socket.connect","socket.getaddrinfo"}
events=[]
def audit(event,args):
    if event in FORBIDDEN:events.append({"event":event,"arguments":repr(args)});raise AssertionError(("forbidden",event))
sys.addaudithook(audit)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def identity(raw,mode):return dict(bytes=len(raw),sha256=sha(raw),git_blob=git(raw),mode=mode)
def subset(row):return {k:row[k] for k in ("bytes","sha256","git_blob","mode")}
def read(p):
    p=Path(p);assert p.is_absolute() and p.resolve()==p
    a=p.lstat();assert stat.S_ISREG(a.st_mode) and a.st_nlink==1
    raw=p.read_bytes();z=p.lstat()
    fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode")
    assert tuple(getattr(a,k) for k in fields)==tuple(getattr(z,k) for k in fields),str(p)
    return raw,stat.S_IMODE(z.st_mode)
originals={}
def original(p):
    p=Path(p);v=read(p);assert originals.setdefault(str(p),v)==v;return v
def write(p,raw,mode=0o644):
    assert p.resolve().is_relative_to(B);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(raw)
    p.chmod(mode);assert read(p)==(raw,mode)
def save(p,v):write(p,(json.dumps(v,indent=2,sort_keys=True)+"\n").encode())
def inventory(root):
    result={}
    for p in sorted(root.rglob("*")):
        st=p.lstat();assert not stat.S_ISLNK(st.st_mode)
        if stat.S_ISDIR(st.st_mode):continue
        assert stat.S_ISREG(st.st_mode) and st.st_nlink==1
        result[p.relative_to(root).as_posix()]=p
    return result
assert B.is_absolute() and B.resolve()==B and not B.exists()
assert S["available_sources"]["tests/linux_time64_native.py"]["path"]==str(OUT/"input-private-native.py.txt")
for p in [Path(S["parent_base"]),*(Path(row["path"]).parents[1] for name,row in S["available_sources"].items() if name!="tests/linux_time64_native.py")]:
    assert B!=p and not B.is_relative_to(p) and not p.is_relative_to(B)
B.mkdir(mode=0o700);OUT.mkdir(mode=0o700)
result={"schema":"heptakernel.kstrtoll-ordinary-source-preparation.v1","status":"FAIL","project_imports":0,"tests":0,"HIA_compilers":0,"decoders":0,"gate_calls":0,"subject_loads":0,"native_calls":0,"guests":0,"privileged_actions":0}
exit_code=1
try:
    write(OUT/"selection-and-driver-input.json",raw_input)
    write(OUT/"preparation-driver.py",S["driver_text"].encode())
    inline_expected={
      "input-private-native.py.txt":"99d3f0333cabbe557e6981f61138e855cf86e0df",
      "input-native-parent.py.txt":"b59b75cf7ed4d3f7cb8dbcb33aa1b91f17467f9c",
      "input-ancestor-preparer.py.txt":"72d4ec52cb2cab10300cd5ecd14bccbea730931a",
      "input-native-inverse.json":"fdb48aa5953b52b26aa12c720a4ec5ab46b235fb"}
    assert set(S["inlined_metadata"])==set(inline_expected)
    for name,wanted in inline_expected.items():
        row=S["inlined_metadata"][name];raw=row["text"].encode()
        assert row["mode"]==0o644 and identity(raw,row["mode"])==subset(row) and git(raw)==wanted
        write(OUT/name,raw,row["mode"])
    assert S["parent_native_path"]==str(OUT/"input-native-parent.py.txt")
    assert S["ancestor_driver_path"]==str(OUT/"input-ancestor-preparer.py.txt")
    assert S["private_native_inverse_path"]==str(OUT/"input-native-inverse.json")
    metadata={}
    for label,pathfield,gitfield in (
      ("qualification-manifest","parent_manifest_path","parent_manifest_git"),
      ("adapter-preparation","source_preparation_report_path","source_preparation_report_git"),
      ("adapter-inputs","source_control_inputs_path","source_control_inputs_git"),
      ("source19-qualification","source19_report_path","source19_report_git"),
      ("adapter19-qualification","source_control_report_path","source_control_report_git")):
        raw,mode=original(S[pathfield]);assert git(raw)==S[gitfield],label
        metadata[label]=json.loads(raw);write(OUT/("original-"+label+".json"),raw,mode)
    M=metadata["qualification-manifest"]
    prepared=metadata["adapter-preparation"];controlled=metadata["adapter-inputs"]
    source19=metadata["source19-qualification"];adapter19=metadata["adapter19-qualification"]
    assert S["parent_manifest_git"]=="b35f21774bce36bbef459cde0736cf673f83370c"
    assert len(M["sources"])==116 and len(M["tools"])==9
    assert S["source_preparation_report_git"]=="de4cd0372553620ebb21e5401360c41859ccd9a1"
    assert S["source_control_inputs_git"]=="04f582efce7eed81ba1fb019671565dcae35c39a"
    assert prepared["status"]=="PREPARED" and prepared["physical_source_count"]==len(controlled["files"])==SPEC["physical"]
    assert prepared["source_inputs_before"]==prepared["source_inputs_after"]==controlled["files"]
    assert prepared["root"]==controlled["root"]==S["revised_source_root"]
    assert prepared["python_ast_count"]==7 and prepared["functional_ast_count"]==len(prepared["functional_ast_modules"])==4
    assert prepared["functional_source_count"]==len(prepared["functional_source_paths"])==40
    assert all(value==0 for value in prepared["execution"].values())
    assert prepared["test_methods"]==S["expected_source_test_methods"] and len(prepared["test_methods"])==SPEC["tests"]
    assert S["source19_report_git"]=="b18617375aa82d3ec5f252fcfa7d4eb1a43fb900"
    assert source19["schema"]=="heptakernel.linux-kstrtoll-v1-source-audit.v1"
    assert source19["status"]=="PASS" and source19["tests"]==SPEC["source_tests"]
    assert source19["failures"]==source19["errors"]==0 and source19["forbidden_attempts"]==[] and source19["fatal"] is None
    assert source19["root"]==S["source19_root"]==prepared["original_root"]
    assert source19["source_input_count"]==len(source19["source_inputs_before"])==SPEC["source_physical"]
    assert source19["source_inputs_before"]==source19["source_inputs_after"]==prepared["original_before"]==prepared["original_after"]
    assert source19["raw_observations"]["CORPUS_OBSERVATIONS"]["rows"]==SPEC["case_rows"]
    assert source19["source_bytes_modes_unchanged"] is True
    assert S["source_control_report_git"]=="a60a684a4293e9d6e26c76300d5b51b599aa5b85"
    assert adapter19["schema"]=="heptakernel.kstrtoll-native-adapter-controls.v1"
    assert adapter19["status"]=="PASS" and adapter19["tests"]==SPEC["tests"]
    assert adapter19["failures"]==adapter19["errors"]==adapter19["forbidden_attempts"]==[] and adapter19["fatal"] is None
    assert adapter19["source_inputs_before"]==adapter19["source_inputs_after"]==controlled["files"]
    assert adapter19["source_input_count"]==SPEC["physical"] and adapter19["source_bytes_modes_unchanged"] is True
    assert adapter19["root"]==prepared["root"] and adapter19["functional_read_paths"]==prepared["functional_source_paths"]
    assert adapter19["loaded_project_module_count"]==4
    assert set(adapter19["loaded_project_modules"])==set(prepared["functional_ast_modules"])
    assert adapter19["adapter_facts"]=={"corpus_rows":SPEC["case_rows"],"planned_offsets":[0,1,2,3,4,5,6,7],"planned_native_calls":SPEC["case_rows"]*8,"actual_native_calls":0,"text_interpreter_executions":0}
    assert adapter19["original_source19_reruns"]==0
    for observed in (source19,adapter19):
        assert all(observed["execution"][key]==0 for key in ("compiler","decoder","gate","subject_loads","subject_calls","guest"))
    source_method_bindings={}
    for label,source_root,pins,test_name,wanted,names in (
      ("source19",Path(S["source19_root"]),source19["source_inputs_before"],"tests/test_linux_kstrtoll_v1.py",19,S["expected_source19_test_methods"]),
      ("adapter19",Path(S["revised_source_root"]),controlled["files"],"tests/test_linux_kstrtoll_native_cases.py",19,S["expected_source_test_methods"])):
        control_raw,control_mode=original(source_root/test_name)
        assert identity(control_raw,control_mode)==pins[test_name]
        candidates=[]
        for node in ast.parse(control_raw,filename=test_name).body:
            if isinstance(node,ast.ClassDef):
                found=[n.name for n in node.body if isinstance(n,ast.FunctionDef) and n.name.startswith("test_")]
                if found:candidates.append((node.name,found))
        assert len(candidates)==1
        class_name,methods=candidates[0]
        assert methods==names and len(methods)==len(set(methods))==wanted
        write(OUT/("complete-"+label+"-controls.py.txt"),control_raw,control_mode)
        source_method_bindings[label]={"path":test_name,**identity(control_raw,control_mode),"class":class_name,"methods":methods,"executed_by_preparation":False}
    ancestor,ancestor_mode=original(S["ancestor_driver_path"])
    assert git(ancestor)=="72d4ec52cb2cab10300cd5ecd14bccbea730931a" and ancestor_mode==0o644
    write(OUT/"ancestor-preparation-driver.py.txt",ancestor,ancestor_mode)
    assert S["source_commit"]=="a44a18c3a06dcdf686b2f74be3d96fcb4cd625b1"
    assert S["parent_native_git"]=="b59b75cf7ed4d3f7cb8dbcb33aa1b91f17467f9c"
    assert S["shared_native_git"]=="99d3f0333cabbe557e6981f61138e855cf86e0df"
    assert S["private_native_inverse_git"]=="fdb48aa5953b52b26aa12c720a4ec5ab46b235fb"
    assert len(S["published_pool_rows"])==len(S["available_sources"])==S["source_pool_count"]
    changed=S["revised_sources"];assert "tests/linux_time64_native.py" in changed
    for name,pin in S["available_sources"].items():
        row=S["published_pool_rows"][name]
        if name in changed:
            change=changed[name]
            assert subset(pin)==subset(change["after"])
            if name=="tests/linux_time64_native.py":
                assert change["before"]["git_blob"]==S["parent_native_git"]
                assert change["after"]["git_blob"]==S["shared_native_git"]
            else:
                assert subset(pin)==controlled["files"][name] and pin["path"]==str(Path(S["revised_source_root"])/name)
            if change["before"] is None:
                assert row is None
            else:
                assert row["type"]=="blob" and row["mode"]=="100644"
                assert row["sha"]==change["before"]["git_blob"] and row["size"]==change["before"]["bytes"]
        else:
            assert row["type"]=="blob" and row["mode"]=="100644",name
            assert row["sha"]==pin["git_blob"] and row["size"]==pin["bytes"],name
    save(OUT/"published-source-tree-bindings.json",S["published_pool_rows"])
    pool=S["available_sources"];assert len(pool)==S["source_pool_count"]
    loaded={}
    def safe(name):
        p=Path(name);assert type(name) is str and p.as_posix()==name and not p.is_absolute() and ".." not in p.parts and ".git" not in p.parts
        return name
    def source(name):
        safe(name);assert name in pool,("missing exact source",name)
        if name not in loaded:
            raw,mode=original(pool[name]["path"]);assert identity(raw,mode)==subset(pool[name]),name
            loaded[name]=(raw,mode)
        return loaded[name][0]
    def tree(name):return ast.parse(source(name),filename=name)
    def literal(name,key):
        found=[n.value for n in tree(name).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==key for t in n.targets)]
        assert len(found)==1,(name,key);return ast.literal_eval(found[0])
    def body(raw,name):
        s=raw.decode();nodes=[n for n in ast.parse(s).body if isinstance(n,ast.FunctionDef) and n.name==name]
        assert len(nodes)==1,name;return ast.get_source_segment(s,nodes[0]).encode()
    native="tests/linux_time64_native.py";helper="tests/linux_time64_native_static.py"
    assert git(source(native))==S["shared_native_git"]
    assert git(source(helper))=="8ee2dcae191015a71a8301a4559e853da09a16a6"
    components=literal(native,"COMPONENTS");corpus=literal(native,"CORPUS_MODULES")
    parent_native_raw,parent_native_mode=original(S["parent_native_path"])
    assert git(parent_native_raw)==S["parent_native_git"] and parent_native_mode==0o644
    write(OUT/"published-native-parent.py.txt",parent_native_raw,parent_native_mode)
    native_inverse_raw,native_inverse_mode=original(S["private_native_inverse_path"])
    assert git(native_inverse_raw)==S["private_native_inverse_git"] and native_inverse_mode==0o644
    native_inverse=json.loads(native_inverse_raw)
    assert native_inverse["parent_identity"]["git_blob_sha"]==S["parent_native_git"]
    assert native_inverse["candidate_identity"]["git_blob_sha"]==S["shared_native_git"]
    assert len(native_inverse["edits"])==4
    forward=parent_native_raw.decode()
    for edit in native_inverse["edits"]:
        pos=edit["position"];old=edit["old"];new=edit["new"]
        assert edit["count"]==1 and forward.count(old)==1 and forward[pos:pos+len(old)]==old
        forward=forward[:pos]+new+forward[pos+len(old):]
    assert forward.encode()==source(native)
    reverse=forward
    for edit in reversed(native_inverse["edits"]):
        pos=edit["position"];old=edit["old"];new=edit["new"]
        assert reverse[pos:pos+len(new)]==new
        reverse=reverse[:pos]+old+reverse[pos+len(new):]
    assert reverse.encode()==parent_native_raw
    write(OUT/"private-native-whole-inverse.json",native_inverse_raw,native_inverse_mode)
    parent_tree=ast.parse(parent_native_raw)
    original_maps={}
    for key in ("COMPONENTS","CORPUS_MODULES"):
        matches=[node.value for node in parent_tree.body if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id==key for t in node.targets)]
        assert len(matches)==1;original_maps[key]=ast.literal_eval(matches[0])
    assert components[C]==S["component_stem"] and len(components)==22 and len(original_maps["COMPONENTS"])==21
    assert {k:v for k,v in components.items() if k!=C}==original_maps["COMPONENTS"]
    assert corpus[C]==("linux_kstrtoll_native_cases","linux_kstrtoll_native_cases")
    assert {k:v for k,v in corpus.items() if k!=C}==original_maps["CORPUS_MODULES"]
    stem=components[C];subject_source="src/"+stem+".hepta"
    abi="compatibility/native-"+stem.replace("_","-")+"-abi.json";lock_name=abi.replace("-abi.json","-linux-source-lock.json")
    contract=json.loads(source(abi));hia=source(subject_source)
    assert git(hia)==SPEC["hia_git"] and git(source(abi))==SPEC["abi_git"]
    assert contract["source"]==subject_source and contract["source_identity"]=={key:identity(hia,0o644)[key] for key in ("bytes","sha256","git_blob")}
    assert contract["profile"]=="hepta.hia.program.disjoint.v1" and contract["imports"]==[] and contract["import_count"]==0
    assert contract["export_count"]==len(contract["exports"])==SPEC["exports"]
    assert subset({"bytes":len(hia),"sha256":sha(hia),"git_blob":git(hia),"mode":0o644})==controlled["files"][subject_source]
    assert contract["schema"]=="heptakernel.native-linux-kstrtoll-v1-abi.v1"
    assert contract["output"]=={"byte_order":"little","bytes":8,"failure_errno":{"invalid":-22,"range":-34},"failure_return_u64":{"invalid":"18446744073709551594","range":"18446744073709551582"},"layout":[{"bytes":8,"name":"signed_long_long_twos_complement_bits","offset":0}],"signed_range":{"maximum":"9223372036854775807","minimum":"-9223372036854775808"},"success_status":0}
    assert contract["admission_order"]==["output length exactly 8","captured length 1..4096","normalized base 0..16","first NUL present inside captured view","one optional leading plus or minus, without accepting a second sign, and Linux radix fixup","checked unsigned multiply/add, saturating private accumulator and sticky overflow","unsigned ERANGE before zero-digit and trailing-character checks","optional one newline immediately before NUL","signed magnitude range only after complete unsigned grammar","negative magnitude converted to raw u64 two's-complement bits","eight output byte stores"]
    assert contract["input_is_readonly"] is True and contract["failure_preserves_entire_output_root"] is True
    assert contract["source_counts"]=={key:SPEC[key] for key in ("functions","blocks","instructions")}
    assert 32+320*SPEC["exports"]==SPEC["metadata"]==352
    expected_exports=S["export_names"]
    assert [x["name"] for x in contract["exports"]]==expected_exports==["native_linux_kstrtoll_v1"]
    for x in contract["exports"]:
        assert x["parameter_codes"]==[6,1,7] and x["scalar_register_words"]==5 and x["metadata_contract"]==1
        assert x["parameters"]==["captured:readbuf","raw_base:u64","output:mutbuf"]
        assert x["effect_mask"]==14 and x["result"]=="u64" and type(x["result_code"]) is int and x["result_code"]==1
    lock=json.loads(source(lock_name));assert lock["commit"]==lock["linux"]["commit"]==contract["linux_reference"]["commit"] and contract["linux_reference"]["lock"]==contract["linux_source_lock"]==lock_name
    entries=list(lock["files"].items()) if type(lock["files"]) is dict else [(r["local_path"],r) for r in lock["files"]]
    assert len(entries)==len({n for n,_ in entries})
    locked={lock_name}
    for name,row in entries:
        raw=source(name);assert len(raw)==row["bytes"] and sha(raw)==row["sha256"]
        if "git_blob" in row:assert git(raw)==row["git_blob"]
        locked.add(name)
    adapter="tests/"+corpus[C][0]+".py"
    assert git(source(adapter))==SPEC["adapter_git"]
    def json_literal(name,key):
        nodes=[n.value for n in tree(name).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==key for t in n.targets)]
        assert len(nodes)==1,(name,key)
        node=nodes[0]
        if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="tuple":
            assert len(node.args)==1 and not node.keywords
            node=node.args[0]
        assert isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute)
        assert isinstance(node.func.value,ast.Name) and node.func.value.id=="json" and node.func.attr=="loads"
        assert len(node.args)==1 and not node.keywords
        return json.loads(ast.literal_eval(node.args[0]))
    author_data=json_literal(adapter,"AUTHOR_DATA_PINS")
    assert type(author_data) is list and len(author_data)==len({row["path"] for row in author_data})==SPEC["author_pins"]
    for row in author_data:assert identity(source(row["path"]),loaded[row["path"]][1])==subset(row)
    seeds={native,subject_source,abi,adapter,"tests/"+corpus[C][1]+".py","src/linux_dirent64_batch.hepta","tools/author_"+stem+".py"}
    seeds.update({"tools/bootstrap_hia_link_disjoint.py","compatibility/hia-link-disjoint-toolchain-lock.json","tools/hia_link_disjoint_overlay.py","tools/hia_link_scalar_overlay.py","tools/hia_link_views_overlay.py","tools/hia_link_subviews_overlay.py","tools/bootstrap_hia_link_subviews.py","tools/bootstrap_hia_link_views.py","tools/bootstrap_hia_kernel.py","tools/author_hia_view_prelink.py","tools/author_hia_scalar_prelink.py","src/hia_view_prelink.hepta"})
    all_locks={n for n in pool if n.startswith("compatibility/") and n.count("/")==1 and n.endswith("toolchain-lock.json")}
    parent_locks={n for n in M["sources"] if n.startswith("compatibility/") and n.count("/")==1 and n.endswith("toolchain-lock.json")}
    assert all_locks==parent_locks and len(all_locks)==17
    published_locks={row["path"]:row for row in S["published_toolchain_locks"]}
    assert all_locks==set(published_locks)
    for name,row in published_locks.items():
        assert pool[name]["git_blob"]==row["sha"] and pool[name]["bytes"]==row["size"],name
    seeds.update(all_locks)
    seeds.update({"src/hia_view_prelink24.hepta","compatibility/hia-view-prelink24-lock.json","src/hia_view_prelink32.hepta","compatibility/hia-view-prelink32-lock.json"})
    for n in ("compatibility/hia-view-prelink24-lock.json","compatibility/hia-view-prelink32-lock.json"):seeds.update(json.loads(source(n))["preserved_inputs"])
    seeds.update({"tools/check_stack_unsigned_core_arithmetic.py","compatibility/disk-init-boot-stack-abi.json","tests/test_disk_init_boot_stack.py","tests/test_stack_unsigned_core_arithmetic.py","tests/virtio_blk_legacy_support.py"})
    time64={n for n in pool if n.startswith("tests/linux_reference/time64_locked/") and n.endswith((".c",".h"))}
    assert len(time64)==4
    seeds.update(time64);seeds.update(locked);seeds.update(x["path"] for x in author_data)
    seed_receipts={}
    for name,fn in (
      ("tools/bootstrap_hia_link_disjoint.py","input_paths"),
      ("tools/build_hia_linux_vfs_dispatch.py","prelink_input_paths"),
      ("tools/check_stack_unsigned_core_arithmetic.py","source_paths")):
        old_raw,old_mode=original(Path(S["parent_base"])/"HeptaKernel"/name)
        assert identity(old_raw,old_mode)==subset(M["sources"][name])
        raw=source(name);assert raw==old_raw
        value=body(raw,fn);assert value==body(old_raw,fn)
        seed_receipts[name+":"+fn]={"bytes":len(value),"sha256":sha(value),"complete_source_git":git(raw),"whole_source_unchanged":True}
    parent_helper_raw,parent_helper_mode=original(Path(S["parent_base"])/"HeptaKernel"/helper)
    assert identity(parent_helper_raw,parent_helper_mode)==subset(M["sources"][helper])
    assert source(helper)==parent_helper_raw
    unchanged_native_functions=[]
    source_paths_additions=(b'    if subject["name"] == "kstrtoll":\n        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n',)
    alignment_addition=b'    if subject.get("name") == "kstrtoll":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n'
    for node in parent_tree.body:
        if isinstance(node,ast.FunctionDef):
            current_body=body(source(native),node.name)
            original_body=body(parent_native_raw,node.name)
            if node.name=="source_paths":
                assert current_body.count(source_paths_additions[0])==1
                assert current_body.replace(source_paths_additions[0],b"",1)==original_body
            elif node.name=="campaign_alignments":
                assert current_body.count(alignment_addition)==1
                assert current_body.replace(alignment_addition,b"",1)==original_body
            else:
                assert current_body==original_body,node.name
                unchanged_native_functions.append(node.name)
    assert (b'    if subject["name"] == "'+C.encode()+b'":\n        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n') in body(source(native),"source_paths")
    assert body(source(helper),"provenance_paths")==body(parent_helper_raw,"provenance_paths")
    PARENT=literal(helper,"PARENT")
    def closure(initial):
        pending=list(initial);visited=set();parsed=set();edges=[]
        while pending:
            name=safe(pending.pop())
            if name in visited:continue
            visited.add(name);raw=source(name);assert name!=PARENT
            if not name.endswith(".py"):continue
            parsed.add(name)
            for node in ast.walk(ast.parse(raw,filename=name)):
                modules=[a.name for a in node.names] if isinstance(node,ast.Import) else []
                if isinstance(node,ast.ImportFrom) and node.module:modules.append(node.module)
                for module in modules:
                    relative="/".join(module.split("."))+".py"
                    for prefix in ("tests/","tools/",""):
                        target=prefix+relative
                        if target in pool:
                            assert target!=PARENT;pending.append(target);edges.append({"source":name,"module":module,"target":target})
        return {"paths":sorted(visited),"parsed_python_sources":sorted(parsed),"edges":edges}
    graph=closure(seeds);declared=set(graph["paths"])|{PARENT}
    assert literal(helper,"PARENT_GIT")=="bd56ecc9972c443d7f9ef1bb3a0598a456580b24"
    assert git(source(PARENT))==literal(helper,"PARENT_GIT")
    assert "tests/linux_ktime_order_static_contract.py" in declared
    assert git(source("tests/linux_ktime_order_static_contract.py"))=="9f008c446adc2bb7ecc1ac370bc46052c15e32a4"
    author="tools/author_"+stem+".py"
    pin_rows=json_literal(author,"PINS");assert type(pin_rows) is list and len(pin_rows)==SPEC["author_pins"]
    pins={row["path"]:row for row in pin_rows};assert len(pins)==SPEC["author_pins"]
    assert pin_rows==author_data
    assert type(lock["files"]) is list and len(lock["files"])==SPEC["linux_inputs"]
    linux_rows={row["local_path"]:row for row in lock["files"]}
    assert len(linux_rows)==SPEC["linux_inputs"]
    assert set(linux_rows)==locked-{lock_name}=={name for name in pins if name.startswith("tests/linux_reference/")}
    assert len(set(pins)-set(linux_rows))==3
    for name,row in linux_rows.items():
        assert row["local_path"]==name
        assert identity(source(name),loaded[name][1])==subset(row)==subset(pins[name])
    for n,pin in pins.items():
        assert n in declared
        actual=identity(source(n),loaded[n][1])
        assert all(actual[k]==pin[k] for k in ("bytes","sha256","git_blob")),n
        assert actual["mode"]==0o644
    # Every directly loaded seed/path helper is itself reached through the same AST closure.
    assert set(loaded)==declared,sorted(set(loaded)-declared)
    R.mkdir(mode=0o700);source_rows={}
    for n in sorted(declared):
        raw=source(n);mode=loaded[n][1]
        assert mode==0o644
        write(R/n,raw,mode)
        source_rows[n]={**identity(raw,mode),"original_path":pool[n]["path"],"origin":pool[n]["origin"]}
    assert set(inventory(R))==declared
    # Repeat source_paths' actual root-based AST traversal over the copied files.
    staged_seen=set();staged_pending=list(seeds);staged_edges=[]
    while staged_pending:
        n=staged_pending.pop()
        if n in staged_seen:continue
        staged_seen.add(n);raw,mode=read(R/n)
        if not n.endswith(".py"):continue
        for node in ast.walk(ast.parse(raw,filename=n)):
            modules=[a.name for a in node.names] if isinstance(node,ast.Import) else []
            if isinstance(node,ast.ImportFrom) and node.module:modules.append(node.module)
            for module in modules:
                relative=Path(*module.split(".")).with_suffix(".py")
                for d in (R/"tests",R/"tools",R):
                    p=d/relative
                    if p.is_file():
                        assert not p.is_symlink()
                        target=p.relative_to(R).as_posix();staged_pending.append(target);staged_edges.append({"source":n,"module":module,"target":target})
    assert staged_seen|{PARENT}==declared
    assert sorted(staged_edges,key=lambda v:tuple(v.values()))==sorted(graph["edges"],key=lambda v:tuple(v.values()))
    Q.mkdir(mode=0o700);tools={}
    for n,row in sorted(S["qualification_tools"].items()):
        safe(n);raw,mode=original(row["path"])
        assert identity(raw,mode)==subset(row)==subset(M["tools"][n])
        write(Q/n,raw,mode);tools[n]={**identity(raw,mode),"original_path":row["path"],"staged_path":str(Q/n)}
    assert len(tools)==9 and set(inventory(Q))==set(tools)
    qualifier=json.loads(read(Q/"disjoint/report.json")[0])
    assert qualifier["schema"]=="heptakernel.hia-link-disjoint-bootstrap.v1" and qualifier["status"]=="PASS"
    assert qualifier["native_successor_rebuilds"]==3 and qualifier["all_four_native_executables_byte_identical"]
    qualifier_sources={}
    for n,wanted in qualifier["source_inputs"].items():
        assert n in declared and sha(source(n))==wanted,n
        qualifier_sources[n]=subset(source_rows[n])
    dlock=json.loads(source("compatibility/hia-link-disjoint-toolchain-lock.json"))
    assert qualifier["upstream"]["authoring_python_manifest_sha256"]==dlock["authoring_python_manifest_sha256"]
    for n in ("compiler-seed","compiler","compiler-rebuilt-1","compiler-rebuilt-2"):
        assert tools["disjoint/"+n]["sha256"]==dlock["compiler_sha256"] and tools["disjoint/"+n]["bytes"]==dlock["compiler_bytes"]
    for n,key in (("disjoint/candidate/candidate-seed.hepta","seed_source_sha256"),("disjoint/candidate/candidate-self.hepta","compiler_source_sha256")):assert tools[n]["sha256"]==dlock[key]
    core_lock=json.loads(source("compatibility/hia-toolchain-lock.json"));assert tools["core/native-compiler-rebuilt-2"]["sha256"]==core_lock["compiler_sha256"]
    host_tool_identities={}
    for label in ("ld","nm","objdump","python"):
        invoked=sys.executable if label=="python" else shutil.which(label,path="/usr/bin:/bin")
        assert invoked is not None,label
        physical=Path(invoked).resolve();raw,mode=original(physical)
        assert mode&0o111,label
        write(OUT/"host-tool-bytes"/label,raw,mode)
        host_tool_identities[label]={**identity(raw,mode),"invoked_path":invoked,"canonical_path":str(physical),"snapshot":str(OUT/"host-tool-bytes"/label),"executed_by_preparation":False}
    tmp=B/"tmp";tmp.mkdir(mode=0o700);requests={}
    common={"host":"desktop","executable":"/usr/bin/python3","cwd":str(R),"stdin":"","cpu_quota_percent":100,"memory_max_bytes":1073741824,"nice":5,"timeout_seconds":1200}
    phases={
      "build":["build","--component",C,"--core-compiler",str(Q/"core/native-compiler-rebuilt-2"),"--disjoint-compiler-dir",str(Q/"disjoint"),"--output",str(B/"build-r1")],
      "run":["run","--build-report",str(B/"build-r1"/"report.json"),"--output",str(B/"host-r1")],
      "saved":["verify","--report",str(B/"host-r1"/"report.json"),"--output",str(B/"replay-r1")]}
    for phase,extra in phases.items():
        t=tmp/("verify" if phase=="saved" else phase);t.mkdir(mode=0o700)
        output=B/{"build":"build-r1","run":"host-r1","saved":"replay-r1"}[phase]
        assert output.resolve()==output and not output.exists() and not output.is_relative_to(R) and not output.is_relative_to(Q) and not R.is_relative_to(output) and not Q.is_relative_to(output)
        assert t.resolve()==t and not t.is_relative_to(R) and not t.is_relative_to(Q)
        key_phase="verify-saved8g" if phase=="saved" else phase
        requests[phase]={**common,"args":["-I","-S","-B",str(R/native)]+extra,"env":{"PATH":"/usr/bin:/bin","TMPDIR":str(t)},"idempotency_key":"hepta-"+C.replace("_","-")+"-ordinary-native-"+key_phase+"-r1-20261223"}
        if phase=="saved":requests[phase]["memory_max_bytes"]=8589934592
    assert requests==S["expected_future_requests"]
    for path,value in originals.items():assert read(path)==value,path
    for name,pin in source_rows.items():assert identity(*read(R/name))==subset(pin)
    for name,pin in tools.items():assert identity(*read(Q/name))==subset(pin)
    assert set(inventory(R))==declared and set(inventory(Q))==set(tools)
    assert closure(seeds)==graph
    project_roots={R,Path(S["parent_base"])/"HeptaKernel"}
    project_roots.update(Path(row["path"]).parents[1] for row in pool.values() if row["path"].endswith(".py"))
    project_imports=[]
    for name,module in tuple(sys.modules.items()):
        filename=getattr(module,"__file__",None)
        if isinstance(filename,str):
            p=Path(filename).resolve()
            if any(p.is_relative_to(root) for root in project_roots):project_imports.append({"module":name,"path":str(p)})
    assert project_imports==[] and events==[]
    result.update(status="PREPARED_ONLY_NO_PROJECT_EXECUTION",
      source_commit=S["source_commit"],source_root=str(R),tool_root=str(Q),native_component=C,
      physical_source_files=len(source_rows),native_source_count=len(declared),parsed_python_count=len(graph["parsed_python_sources"]),
      complete_declared_paths=sorted(declared),source_inputs=source_rows,complete_seed_paths=sorted(seeds),
      parsed_python_sources=graph["parsed_python_sources"],import_edges=graph["edges"],copied_root_ast_equal=True,
      unchanged_seed_function_receipts=seed_receipts,unchanged_complete_native_functions=unchanged_native_functions,
      native_source_paths_change="Private exact four-edit binding against published shared21; only this kstrtoll branch adds all 21 author data paths. All compile/link/stack/load/call/replay functions unchanged.",
      native_alignment_change="Private kstrtoll branch selects 0..7. All 21 published component policies remain byte-identical.",
      source_paths_additions=[value.decode() for value in source_paths_additions],
      published_pool_rows=S["published_pool_rows"],published_toolchain_locks=S["published_toolchain_locks"],
      host_tool_identities=host_tool_identities,
      component_map_parsed_from_ast=components,corpus_map_parsed_from_ast=corpus,
      source_preparation_lineage={"job":S["source_preparation_job"],"declared_adapter_tests":SPEC["tests"],"source_inputs":SPEC["physical"],"status":"PREPARED","report_git":S["source_preparation_report_git"],"not_rerun":True},
      complete_source_method_bindings=source_method_bindings,
      source_controls_qualification={"source19":{"job":S["source19_job"],"status":"PASS","report_git":S["source19_report_git"],"tests":19,"not_rerun":True},"adapter19":{"job":S["source_control_job"],"status":"PASS","report_git":S["source_control_report_git"],"tests":19,"exact_request_git":S["source_control_exact_git"],"not_rerun":True}},
      private_native_whole_inverse_git=S["private_native_inverse_git"],published_native_parent_git=S["parent_native_git"],shared_integration_performed=False,adapter19_publication_commit=S["adapter19_publication_commit"],adapter19_root_review_git=S["adapter19_root_review_git"],
      revised_source_inputs=S["revised_sources"],current_component_author_data=pins,current_component_linux_source_paths=sorted(locked),
      raw_provenance_parent={"path":PARENT,"git_blob":git(source(PARENT)),"imported":False},
      qualification_tool_files=tools,qualification_tool_file_count=len(tools),qualification_reexecuted=False,
      original_qualifier_source_inputs=qualifier_sources,
      available_parent_manifest_source_count=len(M["sources"]),available_pool_source_count=len(pool),unused_pool_paths_not_read=sorted(set(pool)-set(loaded)),
      actual_original_file_reads={p:identity(*v) for p,v in sorted(originals.items())},
      original_and_staged_bytes_modes_unchanged=True,project_modules_imported=[],
      actual_forbidden_events=events,future_exact_requests=requests,future_requests_started=False,
      planned_build={"subject_compiles":2,"Core_gate_compiles":1,"ordinary_gate_calls":1,"decoder_processes":1,"subject_loads":0,"subject_calls":0,"objects":1,"records":SPEC["exports"],"imports":0,"relocations":0,"exports":SPEC["exports"],"metadata_bytes":SPEC["metadata"],"result_codes":[1]*SPEC["exports"],"stack_limit":65536},
      planned_host={"case_rows":SPEC["case_rows"],"alignment_passes":[0,1,2,3,4,5,6,7],"native_calls_if_all_return":SPEC["case_rows"]*8,"journal_events_if_all_return":SPEC["case_rows"]*16,"subject_loads":1,"buffer_roots_per_case":2,"complete_root_span_bytes_if_all_return":None,"scope":"One complete read-only captured byte root, the original full raw-u64 base carrier, and one independently guarded mutable output root; both roots and all guards are compared, rejected output roots unchanged. Counts are plans, not execution evidence."},
      planned_replay={"new_compilers":0,"new_decoders":0,"new_gate_calls":0,"new_loads":0,"new_subject_calls":0},
      scope="Pure byte/mode/JSON/AST preparation for the ordinary signed kstrtoll component. No project input_paths/qualifier/source tests/models/compiler/decoder/gate/load/subject executed. The three future build/run/verify requests are generated and compared with the frozen plan; none is executed. Native closure count is newly measured; prior component counts are not inherited. No shared main/Make/workflow/control integration.")
    save(OUT/"source-tool-inputs.json",{"sources":source_rows,"tools":tools})
    save(OUT/"future-exact-requests.json",requests)
    exit_code=0
except BaseException as error:
    result["error"]=repr(error);traceback.print_exc()
finally:
    result["actual_forbidden_events"]=events
    save(OUT/"report.json",result)
    print(json.dumps({k:result[k] for k in ("status","project_imports","tests","HIA_compilers","decoders","gate_calls","subject_loads","native_calls","guests","privileged_actions")}|{"native_source_count":result.get("native_source_count",0),"parsed_python_count":result.get("parsed_python_count",0),"qualified_tool_files":result.get("qualification_tool_file_count",0)},sort_keys=True))
raise SystemExit(exit_code)
