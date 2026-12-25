import ast,hashlib,json,os,shutil,stat,sys,traceback
from pathlib import Path
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
raw_input=sys.stdin.buffer.read();S=json.loads(raw_input)
B=Path(S["target_base"]);R=B/"HeptaKernel";Q=B/"qualified-tools";OUT=B/"preparation-r1"
C=S["component"]
SPECS={
 "bitmap_arr32":dict(tests=16,source_tests=20,physical=66,source_physical=55,author_pins=37,linux_inputs=26,case_rows=2784,exports=4,metadata=1312,functions=4,blocks=48,instructions=278,adapter_git="90f96ea504dfd8173c36bdeade0334ea35a0f704",hia_git="bed52b1611b08c985900c6ff634682eea5b43703",abi_git="897c84f7529f609dcd1766ad2835686221e4b7e9")}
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
# Actual SOURCE16 qualification is bound to the complete main200 publication.
# All ordinary stages remain unexecuted and require root review of each exact request.
SOURCE16_QUALIFICATION = {"state":"ACTUAL_SOURCE16_PASS_FROZEN","preparation_report_git":"6f25f165392c9a1036d93057ed6f8ddab1ecb992","inputs_git":"d21fbfa447d3bc2d1f05936e57b3e6e99943ba31","source_report_git":"cf97b2e8ef5e30d1a20347c4ce233e5a4ee61e51","source_job":"1a2ab62ea92-d253-22f00","publication_commit":"d7bcc2d1ab97a8ee32de8f8559f0e5c589400293","publication_tree":"a672c2e96f13fea99ff6b18b44de828f9271db03","root_review_git":"ee25f92dca6470d6c5a3cd0ccb516c1b13542270","publication_packet_git":"552bc58b5e447a02871bc01e32518b5e2baa650f","original_records_index_computed_git":"14c619ef1041284f0187f246817e907f3f9583af"}
assert SOURCE16_QUALIFICATION["state"]=="ACTUAL_SOURCE16_PASS_FROZEN", "bitmap-arr32 ordinary PREP: actual SOURCE16 qualification required"
assert S["adapter16_qualification"]==SOURCE16_QUALIFICATION
assert B.is_absolute() and B.resolve()==B and not B.exists()
assert S["available_sources"]["tests/linux_time64_native.py"]["path"]==str(OUT/"input-private-native.py.txt")
for p in [Path(S["parent_base"]),*(Path(row["path"]).parents[1] for name,row in S["available_sources"].items() if name!="tests/linux_time64_native.py")]:
    assert B!=p and not B.is_relative_to(p) and not p.is_relative_to(B)
B.mkdir(mode=0o700);OUT.mkdir(mode=0o700)
result={"schema":"heptakernel.bitmap-arr32-ordinary-source-preparation.v1","status":"FAIL","project_imports":0,"tests":0,"HIA_compilers":0,"decoders":0,"gate_calls":0,"subject_loads":0,"native_calls":0,"guests":0,"privileged_actions":0}
exit_code=1
try:
    write(OUT/"selection-and-driver-input.json",raw_input)
    write(OUT/"preparation-driver.py",S["driver_text"].encode())
    inline_expected={
      "input-private-native.py.txt":"ec0318bb239e3ff93bda2f3e280ac9465db0d88e",
      "input-native-parent.py.txt":"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
      "input-ancestor-preparer.py.txt":"1e39d5348432d3697eba395c65a89f6625f4f634",
      "input-native-inverse.json":"00891e9c1d2b4e58aded3d0092239a7dccad92a1"}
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
      ("source20-qualification","source20_report_path","source20_report_git"),
      ("adapter16-qualification","source_control_report_path","source_control_report_git")):
        raw,mode=original(S[pathfield]);assert git(raw)==S[gitfield],label
        metadata[label]=json.loads(raw);write(OUT/("original-"+label+".json"),raw,mode)
    M=metadata["qualification-manifest"]
    prepared=metadata["adapter-preparation"];controlled=metadata["adapter-inputs"]
    source20=metadata["source20-qualification"];adapter16=metadata["adapter16-qualification"]
    assert S["parent_manifest_git"]=="b35f21774bce36bbef459cde0736cf673f83370c"
    assert len(M["sources"])==116 and len(M["tools"])==9
    assert S["source_preparation_report_git"]==SOURCE16_QUALIFICATION["preparation_report_git"]
    assert S["source_control_inputs_git"]==SOURCE16_QUALIFICATION["inputs_git"]
    assert prepared["schema"]=="heptakernel.bitmap-arr32-native-adapter-preparation.v1"
    assert prepared["status"]=="PREPARED" and prepared["physical_source_count"]==len(controlled["files"])==SPEC["physical"]
    assert prepared["source_inputs_before"]==prepared["source_inputs_after"]==controlled["files"]
    assert prepared["root"]==controlled["root"]==S["revised_source_root"]
    assert prepared["python_ast_count"]==7 and prepared["functional_ast_count"]==len(prepared["functional_ast_modules"])==4
    assert prepared["functional_source_count"]==len(prepared["functional_source_paths"])==SPEC["physical"]
    assert all(value==0 for value in prepared["execution"].values())
    assert prepared["test_methods"]==S["expected_source_test_methods"] and len(prepared["test_methods"])==SPEC["tests"]
    assert prepared["fixed_private_native_parent"]=="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
    assert prepared["complete_GuardedRoot_unchanged"] is True
    assert prepared["complete_Audit_class_unchanged"] is True
    assert prepared["source20_qualification_is_public_record"] is True
    assert prepared["source20_public_qualification"]["git_blob"]=="4390e7fda520c69776dae314e5ba300ab5cc871f"
    assert prepared["source20_root_final_review"]["git_blob"]=="024216f86de79fea9269755e1caf5e94db09a29e"
    assert prepared["fixed_literal_admission"]=={"path":"tests/fixtures/linux_bitmap_arr32_v1/literal-goldens.py.txt",**controlled["files"]["tests/fixtures/linux_bitmap_arr32_v1/literal-goldens.py.txt"],"declaration":"LITERALS","rows":128,"fields_per_row":9,"entry_counts":dict.fromkeys(S["export_names"],32),"helper_lookup_ast_equal":True,"project_calls":0}
    assert S["source20_report_git"]=="ff1c88e8485c9c1b35c54eceb54faf11a169c9c8"
    assert source20["schema"]=="heptakernel.linux-bitmap-arr32-v1-source-audit.v1"
    assert source20["status"]=="PASS" and source20["tests"]==SPEC["source_tests"]
    assert source20["failures"]==source20["errors"]==0 and source20["forbidden_attempts"]==[] and source20["fatal"] is None
    assert source20["root"]==S["source20_root"]==prepared["original_root"]
    assert source20["source_input_count"]==len(source20["source_inputs_before"])==SPEC["source_physical"]
    assert source20["source_inputs_before"]==source20["source_inputs_after"]==prepared["original_before"]==prepared["original_after"]
    assert set(source20["source_inputs_before"])<=set(controlled["files"])
    assert all(controlled["files"][name]==pin for name,pin in source20["source_inputs_before"].items())
    assert source20["observed_original_methods"]==S["expected_source20_test_methods"]
    assert {key:row["rows"] for key,row in source20["raw_observations"].items()}=={"CORPUS_OBSERVATIONS":2784,"GOLDEN_OBSERVATIONS":1024,"PROPERTY_OBSERVATIONS":9068,"MUTANT_OBSERVATIONS":96,"PARSER_OBSERVATIONS":48,"REFUSAL_OBSERVATIONS":244}
    assert source20["source_bytes_modes_unchanged"] is True
    assert source20["vm_counters"]=={"blocks":418662,"calls":12992,"instructions":2205814,"internal_calls":0,"loads":292270,"parses":153,"returns":12980,"stores":320584}
    assert source20["vm_calls_minus_returns"]==12
    assert prepared["source20_reruns"]==0 and prepared["source20_original_tree_unchanged"] is True
    assert prepared["private_runner_installed_or_imported"] is False
    assert S["source_control_report_git"]==SOURCE16_QUALIFICATION["source_report_git"]
    assert S["source_control_job"]==SOURCE16_QUALIFICATION["source_job"]
    assert S["adapter16_publication_commit"]==S["source_commit"]==SOURCE16_QUALIFICATION["publication_commit"]
    assert S["source_tree"]==SOURCE16_QUALIFICATION["publication_tree"]
    assert S["adapter16_root_review_git"]==SOURCE16_QUALIFICATION["root_review_git"]
    assert S["adapter16_actual_publication_packet_git"]==SOURCE16_QUALIFICATION["publication_packet_git"]
    assert S["adapter16_actual_original_records_index_computed_git"]==SOURCE16_QUALIFICATION["original_records_index_computed_git"]
    assert adapter16["schema"]=="heptakernel.bitmap-arr32-native-adapter-controls.v1"
    assert adapter16["status"]=="PASS" and adapter16["tests"]==SPEC["tests"]
    assert adapter16["failures"]==adapter16["errors"]==adapter16["forbidden_attempts"]==[] and adapter16["fatal"] is None
    assert adapter16["source_inputs_before"]==adapter16["source_inputs_after"]==controlled["files"]
    assert adapter16["source_input_count"]==SPEC["physical"] and adapter16["source_bytes_modes_unchanged"] is True
    assert adapter16["root"]==prepared["root"] and adapter16["functional_read_paths"]==prepared["functional_source_paths"]
    assert adapter16["loaded_project_module_count"]==4
    assert set(adapter16["loaded_project_modules"])==set(prepared["functional_ast_modules"])
    assert adapter16["adapter_facts"]=={"actual_native_calls":0,"adapter_corpus_rows":2784,"all_complete_roots_retained_in_observations":True,"buffer_argument_indices":[0,1],"original_corpus_rows":2784,"output_bytes":"supplied independent destination view length","output_dynamic_bytes":True,"output_in_place":False,"output_independent_of_readonly_source":True,"output_index":1,"planned_native_calls":22272,"planned_offsets":[0,1,2,3,4,5,6,7],"raw_scalar_argument_indices":[2],"text_interpreter_executions":0}
    assert adapter16["original_source20_reruns"]==0
    assert adapter16["all16_outcomes_OK"] is True and len(adapter16["test_outcomes"])==16
    observed_names=[row["test"] for row in adapter16["test_outcomes"]]
    expected_names=["test_linux_bitmap_arr32_native_cases.AdapterControls."+name for name in S["expected_source_test_methods"]]
    assert len(set(observed_names))==16 and sorted(observed_names)==sorted(expected_names)
    assert all(row["outcome"]=="OK" for row in adapter16["test_outcomes"])
    assert {key:row["rows"] for key,row in adapter16["raw_observations"].items()}=={"OBSERVATIONS":22272,"GOLDEN_OBSERVATIONS":1024,"REFUSAL_OBSERVATIONS":65,"DOMAIN_OBSERVATIONS":624}
    assert adapter16["raw_list_counts_match_plan"] is True
    assert adapter16["control_evidence"]["whole_lists"]==["OBSERVATIONS","GOLDEN_OBSERVATIONS","REFUSAL_OBSERVATIONS","DOMAIN_OBSERVATIONS"]
    assert adapter16["control_evidence"]["source20_and_typed_vm_reruns"]==0
    assert adapter16["control_evidence"]["native_and_static_whole_modules_imported"] is False
    assert adapter16["control_evidence"]["pure_native_functions"]==["guard","encoded_arguments","validate_observation","validate_cases","campaign_alignments","expected_records"]
    assert adapter16["control_evidence"]["pure_static_functions"]==["expected_records","composition"]
    for observed in (source20,adapter16):
        assert all(observed["execution"][key]==0 for key in ("compiler","decoder","gate","subject_loads","subject_calls","guest"))
    source_method_bindings={}
    for label,source_root,pins,test_name,wanted,names in (
      ("source20",Path(S["source20_root"]),source20["source_inputs_before"],"tests/test_linux_bitmap_arr32_v1.py",20,S["expected_source20_test_methods"]),
      ("adapter16",Path(S["revised_source_root"]),controlled["files"],"tests/test_linux_bitmap_arr32_native_cases.py",16,S["expected_source_test_methods"])):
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
    assert git(ancestor)=="1e39d5348432d3697eba395c65a89f6625f4f634" and ancestor_mode==0o644
    write(OUT/"ancestor-preparation-driver.py.txt",ancestor,ancestor_mode)
    assert S["source_commit"]==SOURCE16_QUALIFICATION["publication_commit"]
    assert S["published_native_git"]=="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
    assert S["parent_native_git"]=="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
    assert S["shared_native_git"]=="ec0318bb239e3ff93bda2f3e280ac9465db0d88e"
    assert S["private_native_inverse_git"]=="00891e9c1d2b4e58aded3d0092239a7dccad92a1"
    assert len(S["published_pool_rows"])==len(S["available_sources"])==S["source_pool_count"]
    changed=S["revised_sources"];assert "tests/linux_time64_native.py" in changed
    for name,pin in S["available_sources"].items():
        row=S["published_pool_rows"][name]
        if name in changed:
            change=changed[name]
            assert subset(pin)==subset(change["after"])
            if name=="tests/linux_time64_native.py":
                assert change["before"]["git_blob"]==S["published_native_git"]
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
    assert native_inverse["parent_identity"]=={"bytes":len(parent_native_raw),"sha256":sha(parent_native_raw),"git_blob_sha":S["parent_native_git"]}
    assert native_inverse["candidate_identity"]=={"bytes":len(source(native)),"sha256":sha(source(native)),"git_blob_sha":S["shared_native_git"]}
    assert set(native_inverse)==set(["candidate_identity","edits","guarded_root_complete_unchanged","main_modified","new_processes","parent_identity","planned_alignments","planned_case_rows","planned_component","planned_layout","planned_native_calls","planned_source_pins","schema","shared_files_modified","source_qualification","strict_observer_complete_unchanged","unchanged_functions","unchanged_static_git","whole_forward","whole_reverse"])
    assert native_inverse["schema"]=="heptakernel.bitmap-arr32-private-runner-proposal.v1"
    assert native_inverse["planned_component"]==C and native_inverse["planned_case_rows"]==2784
    assert native_inverse["planned_native_calls"]==22272 and native_inverse["planned_source_pins"]==37
    assert native_inverse["planned_alignments"]==list(range(8))
    assert native_inverse["planned_layout"]=={"mutable_roots":1,"output_index":1,"parameter_codes":[6,7,1],"readonly_roots":1,"scalar_register_words":5}
    assert native_inverse["strict_observer_complete_unchanged"] is True
    assert native_inverse["guarded_root_complete_unchanged"] is True
    assert native_inverse["whole_forward"] is native_inverse["whole_reverse"] is True
    assert native_inverse["main_modified"] is native_inverse["shared_files_modified"] is False
    assert native_inverse["new_processes"]==0 and native_inverse["unchanged_static_git"]=="8ee2dcae191015a71a8301a4559e853da09a16a6"
    assert len(native_inverse["unchanged_functions"])==36 and "validate_observation" in native_inverse["unchanged_functions"]
    assert len(native_inverse["edits"])==4
    assert [edit["label"] for edit in native_inverse["edits"]]==["private-component-registration","private-dual-corpus-route","complete-author-data-source-path-extension","explicit-eight-offset-campaign"]
    forward=parent_native_raw.decode()
    for edit in native_inverse["edits"]:
        pos=edit["position"];old=edit["old"];new=edit["new"]
        assert type(pos) is int and 0<=pos<=len(forward) and type(old) is str and old and type(new) is str
        assert forward.count(old)==1 and forward[pos:pos+len(old)]==old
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
    assert components[C]==S["component_stem"] and len(components)==28 and len(original_maps["COMPONENTS"])==27
    assert {k:v for k,v in components.items() if k!=C}==original_maps["COMPONENTS"]
    assert corpus[C]==("linux_bitmap_arr32_native_cases","linux_bitmap_arr32_native_cases")
    assert {k:v for k,v in corpus.items() if k!=C}==original_maps["CORPUS_MODULES"]
    stem=components[C];subject_source="src/"+stem+".hepta"
    abi="compatibility/native-"+stem.replace("_","-")+"-abi.json";lock_name=abi.replace("-abi.json","-linux-source-lock.json")
    contract=json.loads(source(abi));hia=source(subject_source)
    assert git(hia)==SPEC["hia_git"] and git(source(abi))==SPEC["abi_git"]
    assert contract["source"]==subject_source and contract["source_identity"]=={key:identity(hia,0o644)[key] for key in ("bytes","sha256","git_blob")}
    assert contract["profile"]=="hepta.hia.program.disjoint.v1" and contract["imports"]==[] and contract["import_count"]==0
    assert contract["export_count"]==len(contract["exports"])==SPEC["exports"]
    assert subset({"bytes":len(hia),"sha256":sha(hia),"git_blob":git(hia),"mode":0o644})==controlled["files"][subject_source]
    assert contract["schema"]=="heptakernel.native-linux-bitmap-arr32-v1-abi.v1"
    assert contract["metadata_contract"]==1
    assert contract["source_counts"]=={key:SPEC[key] for key in ("functions","blocks","instructions")}
    assert 32+320*SPEC["exports"]==SPEC["metadata"]==contract["expected_metadata_bytes"]==1312
    expected_exports=S["export_names"]
    assert [x["name"] for x in contract["exports"]]==expected_exports==["native_linux_bitmap_from_arr32_32_v1","native_linux_bitmap_to_arr32_32_v1","native_linux_bitmap_from_arr32_64_v1","native_linux_bitmap_to_arr32_64_v1"]
    for index,x in enumerate(contract["exports"]):
        width=32 if index<2 else 64
        operation="from_arr32" if index%2==0 else "to_arr32"
        assert x["parameter_codes"]==[6,7,1] and x["scalar_register_words"]==5 and x["metadata_contract"]==1
        assert x["parameters"]==["captured:readbuf","destination:mutbuf","raw_nbits:u64"]
        assert x["unsigned_long_bits"]==width and x["unsigned_int_bits"]==32 and x["operation"]==operation
        assert x["output_argument_index"]==1 and x["normalization"]=="raw_nbits modulo 2^32"
        assert x["input_extent"]==("ceil(nbits/32)*4" if operation=="from_arr32" else "ceil(nbits/W)*(W/8)")
        assert x["output_extent"]==("ceil(nbits/W)*(W/8)" if operation=="from_arr32" else "ceil(nbits/32)*4")
        assert x["effect_mask"]==14 and x["effects"]==["read","write","trap"]
        assert x["result"]=="u64" and type(x["result_code"]) is int and x["result_code"]==1
    assert contract["input_domain"]=="Each source/output view <=4096 bytes, nonzero logical nbits<=32768; normalized zero permits empty views. Stable disjoint roots and explicit little-endian numeric serialization."
    assert contract["admission_order"]==["Validate resident byte views and exact u64 carrier; source/output roots are separate.","Require destination length <=4096, then captured source length <=4096.","Normalize low32 nbits; zero succeeds without data access.","Require nonzero nbits<=32768 before subtracting one or rounding.","Require the complete direction-specific destination extent, then complete source extent.","Preserve the logical bits and zero all destination padding through its complete word boundary; keep all suffix and guard bytes unchanged."]
    assert contract["output"]=={"dynamic_bytes":True,"failure_errno":{"invalid":-22},"failure_return_u64":{"invalid":"18446744073709551594"},"logical_tail":"All bits >=low32(nbits) within the destination word extent are zero on successful nonempty conversion.","output_argument_index":1,"outside_extent":"All bytes after the complete destination extent and both guards remain unchanged.","success_status":0}
    assert contract["source_interpreter_bounds"]=={"active_frames":1,"block_fuel":8192,"blocks_per_function":32,"instruction_fuel":65536,"instructions_per_block":16,"max_source_bytes":65536,"max_source_lines":1024}
    assert contract["exact_cost"]=={"D":"complete destination byte extent","V":"ceil(nbits/8) for admitted nonzero count","empty":"15 instructions; 4 blocks; zero memory events","max_blocks":4104,"max_instructions32":20531,"max_instructions64":20536,"refusal_instructions":{"count_bound":18,"destination_cap":6,"short_destination32":29,"short_destination64":34,"short_source32":33,"short_source64":38,"source_cap":10},"word32":"51+V+4*D instructions; D+8 blocks; V loads, D stores","word64":"56+V+4*D instructions; D+8 blocks; V loads, D stores"}
    assert contract["failure_preserves_entire_output_root"] is True
    assert contract["preconditions"]==["Output is an exclusive synchronous mutable borrow.","Source/output roots are disjoint; overlap semantics are not modeled.","No concurrent mutation, device memory, faulting pointers, kernel state, allocation or synchronization."]
    assert prepared["static_compiler_parameter_shape"]["max_logical"]==7
    assert prepared["static_compiler_parameter_shape"]["max_flattened_words"]==9
    assert prepared["static_compiler_parameter_shape"]["limit"]==16
    assert prepared["static_compiler_parameter_shape"]["compiler_execution"]==0
    lock=json.loads(source(lock_name))
    assert set(lock)=={"commit","definitions","exact_source_notes","files","repository","schema","scope","selected_functions"}
    assert lock["schema"]=="heptakernel.native-linux-bitmap-arr32-source-lock.v1"
    assert lock["repository"]=="https://github.com/gregkh/linux"
    assert lock["commit"]==contract["linux_reference"]["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    assert contract["linux_reference"]["lock"]==lock_name
    entries=list(lock["files"].items()) if type(lock["files"]) is dict else [(r["local_path"],r) for r in lock["files"]]
    assert len(entries)==len({n for n,_ in entries})
    locked={lock_name}
    for name,row in entries:
        assert set(row)=={"bytes","git_blob","local_path","mode","sha256","upstream_path"}
        assert name==row["local_path"]=="tests/linux_reference/bitmap_arr32_locked/"+safe(row["upstream_path"])
        raw=source(name);assert identity(raw,loaded[name][1])==subset(row)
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
    source_paths_additions=(b'    if subject["name"] == "bitmap_arr32":\n        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n',)
    alignment_addition=b'    if subject.get("name") == "bitmap_arr32":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n'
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
    assert len(unchanged_native_functions)==36
    assert "validate_observation" in unchanged_native_functions
    assert "run_host" in unchanged_native_functions and "verify_host" in unchanged_native_functions
    current_guard=[n for n in tree(native).body if isinstance(n,ast.ClassDef) and n.name=="GuardedRoot"]
    parent_guard=[n for n in parent_tree.body if isinstance(n,ast.ClassDef) and n.name=="GuardedRoot"]
    assert len(current_guard)==len(parent_guard)==1
    assert ast.get_source_segment(source(native).decode(),current_guard[0])==ast.get_source_segment(parent_native_raw.decode(),parent_guard[0])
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
    assert len(set(pins)-set(linux_rows))==11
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
        source_origin=changed[n]["origin"] if n in changed else M["sources"][n]["origin"]
        assert type(source_origin) is str and source_origin,("source origin",n)
        write(R/n,raw,mode)
        source_rows[n]={**identity(raw,mode),"original_path":pool[n]["path"],"origin":source_origin}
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
       native_source_paths_change="Private exact four-insert binding against the published shared27 parent435acc. Bitmap arr32 adds all37 original author data paths, its registry/dual corpus route, and an explicit eight-offset branch. All36 other top-level functions, the complete strict JSON observer and GuardedRoot are byte-for-byte identical to that frozen parent. No live shared file is overwritten.",
       native_alignment_change="Only the new bitmap_arr32 branch is inserted into campaign_alignments. Removing this exact branch restores the complete shared27 parent function. Each of2784 original cases is planned at offsets0..7 with two separate complete guarded allocations for the readonly source and independent mutable destination. No ordinary calls have run.",

      source_paths_additions=[value.decode() for value in source_paths_additions],
      published_pool_rows=S["published_pool_rows"],published_toolchain_locks=S["published_toolchain_locks"],
      host_tool_identities=host_tool_identities,
      component_map_parsed_from_ast=components,corpus_map_parsed_from_ast=corpus,
      source_preparation_lineage={"job":S["source_preparation_job"],"declared_adapter_tests":SPEC["tests"],"source_inputs":SPEC["physical"],"status":"PREPARED","report_git":S["source_preparation_report_git"],"not_rerun":True},
      complete_source_method_bindings=source_method_bindings,
      source_controls_qualification={"source20":{"job":S["source20_job"],"status":"PASS","report_git":S["source20_report_git"],"tests":20,"not_rerun":True,"original_counters":source20["vm_counters"],"calls_minus_returns":source20["vm_calls_minus_returns"]},"adapter16":{"job":S["source_control_job"],"status":"PASS","report_git":S["source_control_report_git"],"tests":16,"exact_request_git":S["source_control_exact_git"],"not_rerun":True}},
      private_native_whole_inverse_git=S["private_native_inverse_git"],published_native_parent_git=S["parent_native_git"],current_published_native_git=S["published_native_git"],shared_integration_performed=False,adapter16_publication_commit=S["adapter16_publication_commit"],adapter16_root_review_git=S["adapter16_root_review_git"],
      original_operational_identity_storage=S["operational_identity_storage"],
      adapter16_actual_original_records_index_computed_git=S["adapter16_actual_original_records_index_computed_git"],
      revised_source_inputs=S["revised_sources"],current_component_author_data=pins,current_component_linux_source_paths=sorted(locked),
      raw_provenance_parent={"path":PARENT,"git_blob":git(source(PARENT)),"imported":False},
      qualification_tool_files=tools,qualification_tool_file_count=len(tools),qualification_reexecuted=False,
      original_qualifier_source_inputs=qualifier_sources,
      available_parent_manifest_source_count=len(M["sources"]),available_pool_source_count=len(pool),
      unused_pool_paths_not_staged=sorted(set(pool)-set(source_rows)),
      qualification_only_pool_reads=sorted(name for name,row in pool.items() if name not in source_rows and row["path"] in originals),
      unread_pool_paths=sorted(name for name,row in pool.items() if row["path"] not in originals),
      actual_original_file_reads={p:identity(*v) for p,v in sorted(originals.items())},
      original_and_staged_bytes_modes_unchanged=True,project_modules_imported=[],
      actual_forbidden_events=events,future_exact_requests=requests,future_requests_started=False,
      planned_build={"subject_compiles":2,"Core_gate_compiles":1,"ordinary_gate_calls":1,"decoder_processes":1,"subject_loads":0,"subject_calls":0,"objects":1,"records":SPEC["exports"],"imports":0,"relocations":0,"exports":SPEC["exports"],"metadata_bytes":SPEC["metadata"],"result_codes":[1]*SPEC["exports"],"stack_limit":65536},
       planned_host={"case_rows":SPEC["case_rows"],"alignment_passes":list(range(8)),"native_calls_if_all_return":SPEC["case_rows"]*8,"journal_events_if_all_return":SPEC["case_rows"]*16,"calls_by_export_if_all_return":dict.fromkeys(expected_exports,5568),"subject_loads":1,"buffer_roots_per_case":2,"buffer_argument_indices":[0,1],"raw_u64_argument_indices":[2],"output_argument_index":1,"output_bytes":"supplied independent destination view length","output_dynamic_bytes":True,"output_in_place":False,"output_independent_of_readonly_source":True,"complete_root_span_bytes_if_all_return":15928352,"complete_root_span_scope":"Each complete allocation extent is counted once per comparison by the unchanged validate_observation. Both complete hex images are retained; their combined logical bytes are31856704.","root_span_static_census_git":"be7f33b4a69000fa56dde11184099d71106de5e1","success_calls_if_all_match":9056,"refusal_calls_if_all_match":13216,"scope":"Four original FROM/TO arr32 exports at32/64 value profiles retain every complete source and destination, full raw u64 count carrier, label and duplicate row. Both entire allocations including guards are checked for every offset0..7. Only count normalizes to unsigned-int low32. FROM uses A=ceil(n/32)*4 input and B=ceil(n/W)*(W/8) output; TO uses B input and A output. Both captures are bounded4096 before zero, and admitted nonzero count is at most32768. All logical bits are copied; destination word padding clears, while complete readonly source, destination suffix and both guards remain unchanged. Every refusal preserves both complete allocations. Counts and byte spans are plans, not execution evidence."},
      planned_replay={"new_compilers":0,"new_decoders":0,"new_gate_calls":0,"new_loads":0,"new_subject_calls":0},
       scope="Pure byte/mode/JSON/AST preparation for the ordinary four-export bitmap-arr32 component using one readonly source, one independent mutable destination and a full raw u64 count. The captured profile bounds both views to4096 and nonzero normalized count to32768. FROM and TO retain distinct complete array/bitmap extents,32-bit low-count normalization and full destination word-tail clearing. This is not an executed32-bit C pointer ABI or an overlapping-root profile. Original SOURCE20 and new adapter SOURCE16 are separate exact qualifications and neither is rerun by ordinary preparation. The current SOURCE16_QUALIFICATION is explicitly bound to the actual main200 SOURCE16 report, process and publication; that source qualification does not execute or qualify any ordinary native phase. This PREP and all three generated machine phases remain unexecuted until their separate root releases. No project input_paths/qualifier/source tests/models/compiler/decoder/gate/load/subject is executed by preparation. Future build/run/verify requests are generated and compared with the frozen plan; none is executed. Native closure count is newly measured; prior component counts are not inherited. No shared main/Make/workflow/control integration.")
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
