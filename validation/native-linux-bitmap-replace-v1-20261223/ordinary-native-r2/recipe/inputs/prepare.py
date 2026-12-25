import ast,hashlib,json,os,shutil,stat,sys,traceback
from pathlib import Path
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
raw_input=sys.stdin.buffer.read();S=json.loads(raw_input)
B=Path(S["target_base"]);R=B/"HeptaKernel";Q=B/"qualified-tools";OUT=B/"preparation-r1"
C=S["component"]
SPECS={
 "bitmap_replace":dict(tests=16,source_tests=20,physical=64,source_physical=53,author_pins=42,linux_inputs=23,case_rows=3328,exports=2,metadata=672,functions=2,blocks=47,instructions=279,adapter_git="3cd10123a984a1253bb30f14216a776978eb1d56",hia_git="e3fa80f234e1491eb87803385f0aa121d4a7d5a9",abi_git="4be926513ce02d93d26c6af709579346b62bac72")}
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
# This isolated candidate binds the complete actual SOURCE53 and adapter64 SOURCE16 records.
# The adapter R2 root review and main212 publication are fixed below before output creation.
# Ordinary PREP, BUILD, HOST and SAVED still require separate root releases; none is inherited.
SOURCE16_QUALIFICATION = {"inputs_git":"62183e99a00d9895c60815319597a262ebb62181","original_records_index_actual_git":"d3aee0fe18c69bc72b6f47e60506cd5c211d9748","preparation_report_git":"1d50541e09966b2656fd7a2f029b08070ef3f6bc","publication_commit":"5f6346f2f44a30274773ad4392ce60481272c04c","publication_packet_git":"4c766b37015247ad670c5d4058b1affb5499acd9","publication_tree":"965dfa0b38eab013b25a64c13f99469c967dbbf3","root_review_git":"826959bdad5f48176d2db581f2925308d682aaaa","source_job":"1a2acfa0e45-d253-260f4","source_report_git":"1028f292f69ee686e21de1d188dd8d928a1cc36a","state":"ACTUAL_SOURCE16_PASS_FROZEN"}
assert SOURCE16_QUALIFICATION["state"]=="ACTUAL_SOURCE16_PASS_FROZEN", "bitmap-replace SOURCE16 actual qualification not frozen"
assert S["adapter16_qualification"]==SOURCE16_QUALIFICATION
assert B.is_absolute() and B.resolve()==B and not B.exists()
assert S["available_sources"]["tests/linux_time64_native.py"]["path"]==str(OUT/"input-private-native.py.txt")
for p in [Path(S["parent_base"]),*(Path(row["path"]).parents[1] for name,row in S["available_sources"].items() if name!="tests/linux_time64_native.py")]:
    assert B!=p and not B.is_relative_to(p) and not p.is_relative_to(B)
B.mkdir(mode=0o700);OUT.mkdir(mode=0o700)
result={"schema":"heptakernel.bitmap-replace-ordinary-source-preparation.v1","status":"FAIL","project_imports":0,"tests":0,"HIA_compilers":0,"decoders":0,"gate_calls":0,"subject_loads":0,"native_calls":0,"guests":0,"privileged_actions":0}
exit_code=1
try:
    write(OUT/"selection-and-driver-input.json",raw_input)
    write(OUT/"preparation-driver.py",S["driver_text"].encode())
    inline_expected={
      "input-private-native.py.txt":"e133b46a981f991e7be644e0f950374f3d6d2eb8",
      "input-native-parent.py.txt":"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
      "input-ancestor-preparer.py.txt":"1fba74ac6b21896a3c912b53f2a371b0177fdee8",
      "input-native-inverse.json":"18d8203bb9cb158df8aac7e8f936fc796adfc884"}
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
    assert prepared["schema"]=="heptakernel.bitmap-replace-native-adapter-preparation.v1"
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
    assert prepared["source20_public_qualification"]["git_blob"]=="4c65642f14a8d546c73250930a0d9128df36057e"
    assert prepared["source20_root_final_review"]["git_blob"]=="1c1a4e347d4005a9b6b82a9ea302e043664c227b"
    assert prepared["fixed_literal_admission"]=={"path":"tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt","bytes":347163,"sha256":"878d1ae21d48e913f3445c4a66a6f5fba83f07e6b929d48620b93b696b94d1b3","git_blob":"4f86f51be854f1a8157e6304ece6efc342187b95","mode":420,"declaration":"GOLDENS","rows":128,"fields_per_row":9,"entry_counts":{"native_linux_bitmap_replace32_v1":64,"native_linux_bitmap_replace64_v1":64},"refusals":20,"refusals_per_export":{"native_linux_bitmap_replace32_v1":10,"native_linux_bitmap_replace64_v1":10},"refusal_kinds":{"arena-cap":2,"nbits-cap":2,"destination-offset":2,"destination-prefix":2,"old-offset":2,"old-prefix":2,"new-offset":2,"new-prefix":2,"mask-offset":2,"mask-prefix":2},"helper_lookup_ast_equal":True,"project_calls":0}
    assert prepared["static_compiler_parameter_shape"]=={"blocks":47,"compiler_execution":0,"edges":67,"limit":16,"max_flattened_words":16,"max_jump_flattened_words":16,"max_logical":15}
    assert S["source20_report_git"]=="59faf23119910088923b3525e5c37f5f0d2f9488"
    assert source20["schema"]=="heptakernel.linux-bitmap-replace-v1-source-audit.v1"
    assert source20["status"]=="PASS" and source20["tests"]==SPEC["source_tests"]
    assert source20["failures"]==source20["errors"]==0 and source20["forbidden_attempts"]==[] and source20["fatal"] is None
    assert source20["root"]==S["source20_root"]==prepared["original_root"]
    assert source20["source_input_count"]==len(source20["source_inputs_before"])==SPEC["source_physical"]
    assert source20["source_inputs_before"]==source20["source_inputs_after"]==prepared["original_before"]==prepared["original_after"]
    assert set(source20["source_inputs_before"])<=set(controlled["files"])
    assert all(controlled["files"][name]==pin for name,pin in source20["source_inputs_before"].items())
    assert source20["observed_original_methods"]==S["expected_source20_test_methods"]
    assert {key:row["rows"] for key,row in source20["raw_observations"].items()}=={"CORPUS_OBSERVATIONS":3328,"GOLDEN_OBSERVATIONS":1024,"MUTANT_OBSERVATIONS":50,"PARSER_OBSERVATIONS":32,"PROPERTY_OBSERVATIONS":1698,"REFUSAL_OBSERVATIONS":312}
    assert source20["source_bytes_modes_unchanged"] is True
    assert source20["vm_counters"]=={"blocks":404028,"calls":6104,"instructions":3765303,"internal_calls":0,"loads":770136,"parses":83,"returns":6098,"stores":256712}
    assert source20["vm_calls_minus_returns"]==6
    assert source20["component_block_limit"]=={"actual_per_function":[21,26],"candidate":40,"parent":40}
    assert source20["actual_maximum_ordinary_path"]=={"blocks":5135,"instructions":55353,"loads":12288,"stores":4096}
    assert prepared["source20_reruns"]==0 and prepared["source20_original_tree_unchanged"] is True
    assert prepared["private_runner_installed_or_imported"] is False
    assert S["source_control_report_git"]==SOURCE16_QUALIFICATION["source_report_git"]
    assert S["source_control_job"]==SOURCE16_QUALIFICATION["source_job"]
    assert S["adapter16_publication_commit"]==S["source_commit"]==SOURCE16_QUALIFICATION["publication_commit"]
    assert S["source_tree"]==SOURCE16_QUALIFICATION["publication_tree"]
    assert S["adapter16_root_review_git"]==SOURCE16_QUALIFICATION["root_review_git"]
    assert S["adapter16_actual_publication_packet_git"]==SOURCE16_QUALIFICATION["publication_packet_git"]
    assert S["adapter16_actual_original_records_index_git"]==SOURCE16_QUALIFICATION["original_records_index_actual_git"]
    assert adapter16["schema"]=="heptakernel.bitmap-replace-native-adapter-controls.v1"
    assert adapter16["status"]=="PASS" and adapter16["tests"]==SPEC["tests"]
    assert adapter16["failures"]==adapter16["errors"]==adapter16["forbidden_attempts"]==[] and adapter16["fatal"] is None
    assert adapter16["source_inputs_before"]==adapter16["source_inputs_after"]==controlled["files"]
    assert adapter16["source_input_count"]==SPEC["physical"] and adapter16["source_bytes_modes_unchanged"] is True
    assert adapter16["root"]==prepared["root"] and adapter16["functional_read_paths"]==prepared["functional_source_paths"]
    assert adapter16["loaded_project_module_count"]==4
    assert set(adapter16["loaded_project_modules"])==set(prepared["functional_ast_modules"])
    assert adapter16["adapter_facts"]=={"original_corpus_rows":3328,"adapter_corpus_rows":3328,"planned_offsets":[0,1,2,3,4,5,6,7],"planned_native_calls":26624,"buffer_argument_indices":[0],"raw_scalar_argument_indices":[1,2,3],"output_index":0,"output_bytes":"complete single mutable arena length","output_dynamic_bytes":True,"output_in_place":True,"genuine_partial_and_exact_overlap":True,"two_complete_packed_offset_words_retained":True,"complete_raw_u64_count_retained":True,"all_four_offset_halves_retained":True,"whole_word_rhs_before_first_word_store":True,"later_words_observe_prior_arena_writes":True,"complete_padded_last_word_without_logical_tail_mask":True,"original_rows_retained_with_reversible_ordinal_ids":True,"all_complete_roots_retained_in_observations":True,"actual_native_calls":0,"text_interpreter_executions":0}
    assert adapter16["original_source20_reruns"]==0
    assert adapter16["all16_outcomes_OK"] is True and len(adapter16["test_outcomes"])==16
    observed_names=[row["test"] for row in adapter16["test_outcomes"]]
    expected_names=["test_linux_bitmap_replace_native_cases.AdapterControls."+name for name in S["expected_source_test_methods"]]
    assert len(set(observed_names))==16 and sorted(observed_names)==sorted(expected_names)
    assert all(row["outcome"]=="OK" for row in adapter16["test_outcomes"])
    assert {key:row["rows"] for key,row in adapter16["raw_observations"].items()}=={"DOMAIN_OBSERVATIONS":312,"GOLDEN_OBSERVATIONS":1024,"OBSERVATIONS":26624,"REFUSAL_OBSERVATIONS":75}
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
      ("source20",Path(S["source20_root"]),source20["source_inputs_before"],"tests/test_linux_bitmap_replace_v1.py",20,S["expected_source20_test_methods"]),
      ("adapter16",Path(S["revised_source_root"]),controlled["files"],"tests/test_linux_bitmap_replace_native_cases.py",16,S["expected_source_test_methods"])):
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
    assert git(ancestor)=="1fba74ac6b21896a3c912b53f2a371b0177fdee8" and ancestor_mode==0o644
    write(OUT/"ancestor-preparation-driver.py.txt",ancestor,ancestor_mode)
    assert S["source_commit"]==SOURCE16_QUALIFICATION["publication_commit"]
    assert S["published_native_git"]=="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
    assert S["parent_native_git"]=="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
    assert S["shared_native_git"]=="e133b46a981f991e7be644e0f950374f3d6d2eb8"
    assert S["private_native_inverse_git"]=="18d8203bb9cb158df8aac7e8f936fc796adfc884"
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
    assert native_inverse["parent_git"]==S["parent_native_git"]
    assert native_inverse["schema"]=="heptakernel.bitmap-replace-private-native-registration.v1"
    assert len(native_inverse["edits"])==4
    assert all(type(edit) is dict and set(edit)=={"label","position","old","new"} for edit in native_inverse["edits"])
    assert [edit["label"] for edit in native_inverse["edits"]]==["component-registry","corpus-reference-route","complete-author-data-source-route","eight-offset-plan-only"]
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
    assert corpus[C]==("linux_bitmap_replace_native_cases","linux_bitmap_replace_native_cases")
    assert {k:v for k,v in corpus.items() if k!=C}==original_maps["CORPUS_MODULES"]
    stem=components[C];subject_source="src/"+stem+".hepta"
    abi="compatibility/native-"+stem.replace("_","-")+"-abi.json";lock_name=abi.replace("-abi.json","-linux-source-lock.json")
    contract=json.loads(source(abi));hia=source(subject_source)
    assert git(hia)==SPEC["hia_git"] and git(source(abi))==SPEC["abi_git"]
    assert contract["source"]==subject_source and contract["source_identity"]=={key:identity(hia,0o644)[key] for key in ("bytes","sha256","git_blob")}
    assert contract["profile"]=="hepta.hia.program.disjoint.v1" and contract["imports"]==[] and contract["import_count"]==0
    assert contract["export_count"]==len(contract["exports"])==SPEC["exports"]
    assert subset({"bytes":len(hia),"sha256":sha(hia),"git_blob":git(hia),"mode":0o644})==controlled["files"][subject_source]
    assert contract["schema"]=="heptakernel.native-linux-bitmap-replace-v1-abi.v1"
    assert contract["metadata_contract"]==1
    assert contract["source_counts"]=={key:SPEC[key] for key in ("functions","blocks","instructions")}
    assert 32+320*SPEC["exports"]==SPEC["metadata"]==contract["expected_metadata_bytes"]==672
    expected_exports=S["export_names"]
    assert [x["name"] for x in contract["exports"]]==expected_exports==["native_linux_bitmap_replace32_v1","native_linux_bitmap_replace64_v1"]
    assert contract["exports"]==[{"name":"native_linux_bitmap_replace32_v1","operation":"bitmap_replace","unsigned_long_bits":32,"unsigned_int_bits":32,"parameters":["arena:mutbuf","packed_dst_old:u64","packed_new_mask:u64","raw_nbits:u64"],"parameter_codes":[7,1,1,1],"result":"u64","result_code":1,"metadata_contract":1,"effects":["read","write","trap"],"effect_mask":14,"scalar_register_words":5,"output_argument_index":0,"normalization":"raw_nbits retains its raw-u64 word and uses low32. Both halves of each packed offset word are distinct actual u32 offsets; no offset half is discarded."},{"name":"native_linux_bitmap_replace64_v1","operation":"bitmap_replace","unsigned_long_bits":64,"unsigned_int_bits":32,"parameters":["arena:mutbuf","packed_dst_old:u64","packed_new_mask:u64","raw_nbits:u64"],"parameter_codes":[7,1,1,1],"result":"u64","result_code":1,"metadata_contract":1,"effects":["read","write","trap"],"effect_mask":14,"scalar_register_words":5,"output_argument_index":0,"normalization":"raw_nbits retains its raw-u64 word and uses low32. Both halves of each packed offset word are distinct actual u32 offsets; no offset half is discarded."}]
    for x in contract["exports"]:
        assert all(type(code) is int for code in x["parameter_codes"]) and x["parameter_codes"]==[7,1,1,1]
        assert type(x["result_code"]) is int and x["result_code"]==1 and x["scalar_register_words"]==5
        assert x["effect_mask"]==14 and x["effects"]==["read","write","trap"] and x["output_argument_index"]==0
    assert contract["input_domain"]=={"arena_bytes_max":16384,"logical_prefix_bytes_max":4096,"nbits_low32_max":32768,"roots":1,"full_capture":True}
    assert contract["output"]=={"success_status":0,"failure_errno":{"invalid":-22},"failure_return_u64":{"invalid":"18446744073709551594"},"dynamic_bytes":True,"in_place":True,"roots":1,"zero_nbits":"No accesses and unchanged arena after the arena cap; offset words ignored for access.","refusal":"Encoded EINVAL before all loads/stores; complete arena and guards unchanged."}
    assert contract["offset_contract"]=={"packed_dst_old":"destination_offset | (old_offset << 32)","packed_new_mask":"new_offset | (mask_offset << 32)","each_offset":"unsigned32 byte offset into the same arena","endianness":"little","alignment":"Explicit unaligned-safe numeric extension; not a 32-bit C ABI or arbitrary C pointer claim."}
    assert contract["source_interpreter_bounds"]=={"active_frames":1,"instruction_fuel":65536,"block_fuel":8192,"max_source_bytes":65536,"max_source_lines":1024,"blocks_per_function":40,"instructions_per_block":16,"typed_parameters_per_block":16,"physical_parameters_per_block":16,"actual_max_typed_parameters":15,"actual_max_physical_parameters":16}
    assert contract["admission_order"]==["Validate exact raw-u64 carriers and one contiguous mutable view at the source interface.","Require complete arena length<=16384 before even zero-count success.","Normalize raw_nbits low32. If zero return0 without decoding or checking offsets or accessing any byte.","For nonzero require nbits<=32768; decode all four offsets and compute N=ceil(nbits/W)*(W/8) in u64.","For destination, old, new and mask in that order require offset<=arena_length then N<=arena_length-offset. All four complete prefixes are checked before the first load.","Iterate ascending words. Read three complete current input words and compute every output byte before the first store of that word. Store the complete destination word; proceed to the next word using the resulting arena.","Preserve all bytes outside the complete destination prefix. Do not clear the last word's logical tail."]
    assert contract["exact_cost"]=={"nonzero_admitted_32":"57+54*ceil(nbits/32) instructions;15+5*ceil(nbits/32) blocks","nonzero_admitted_64":"57+107*ceil(nbits/64) instructions;15+10*ceil(nbits/64) blocks","zero":"11 instructions;3 blocks;0 loads;0 stores","refusal":"arena:6/2;nbits:14/4;offset of region j:31+5j instructions/7+2j blocks;prefix of region j:34+5j instructions/8+2j blocks, j=0..3","maximum_32":{"instructions":55353,"blocks":5135,"loads":12288,"stores":4096},"maximum_64":{"instructions":54841,"blocks":5135,"loads":12288,"stores":4096},"proof":"tests/fixtures/linux_bitmap_replace_v1/static-shape-cost.json"}
    assert contract["preconditions"]==["One exclusively borrowed resident mutable arena for the synchronous call; no other live view passed.","Input regions and destination may overlap partially or exactly within the same allocation; source bytes are not separately readonly roots.","No concurrent mutation, volatile/device memory, faults, allocation, kernel state, synchronization, guest or privileged action."]
    assert contract["failure_preserves_entire_output_root"] is True
    assert contract["default_runtime_integrated"] is False and contract["full_linux_acceptance"]=="HOLD"
    assert contract["exact_cost"]["maximum_32"]==source20["actual_maximum_ordinary_path"]
    for key in ("maximum_32","maximum_64"):
        cost=contract["exact_cost"][key]
        assert cost["instructions"]<=65536 and cost["blocks"]<=8192 and cost["loads"]==12288 and cost["stores"]==4096
    lock=json.loads(source(lock_name))
    assert set(lock)=={"schema","repository","commit","selected_functions","scope","files","definitions","exact_source_notes"}
    assert lock["repository"]==contract["linux_reference"]["repository"]=="gregkh/linux"
    assert lock["commit"]==contract["linux_reference"]["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    assert contract["linux_reference"]["lock"]==contract["linux_source_lock"]==lock_name
    assert lock["selected_functions"]==["lib/bitmap.c:__bitmap_replace","include/linux/bitmap.h:bitmap_replace"]
    assert type(lock["files"]) is list and len(lock["files"])==SPEC["linux_inputs"]==23
    entries=[(row["local_path"],row) for row in lock["files"]]
    assert len(entries)==len({name for name,_ in entries})
    locked={lock_name};upstream_rows={}
    for name,row in entries:
        assert set(row)=={"bytes","git_blob","local_path","mode","sha256","upstream_path"} and row["mode"]==0o644
        raw=source(name);assert identity(raw,loaded[name][1])==subset(row)
        assert row["upstream_path"] not in upstream_rows;upstream_rows[row["upstream_path"]]=name
        locked.add(name)
    assert type(lock["definitions"]) is list and len(lock["definitions"])==12
    for definition in lock["definitions"]:
        assert set(definition)=={"bytes","git_blob","mode","sha256","upstream_path","first_line","text"}
        assert type(definition["first_line"]) is int and definition["first_line"]>0 and type(definition["text"]) is str
        assert definition["mode"]==0o644 and identity(definition["text"].encode(),definition["mode"])==subset(definition)
        complete_lines=source(upstream_rows[definition["upstream_path"]]).decode().splitlines(keepends=True)
        first=definition["first_line"]-1;count=len(definition["text"].splitlines(keepends=True))
        assert "".join(complete_lines[first:first+count])==definition["text"]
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
    source_paths_additions=(b'    if subject["name"] == "bitmap_replace":\n        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n',)
    alignment_addition=b'    if subject.get("name") == "bitmap_replace":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n'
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
    assert len(set(pins)-set(linux_rows))==19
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
        requests[phase]={**common,"args":["-I","-S","-B",str(R/native)]+extra,"env":{"PATH":"/usr/bin:/bin","TMPDIR":str(t)},"idempotency_key":"hepta-"+C.replace("_","-")+"-ordinary-native-"+key_phase+"-r2-20261223"}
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
      native_source_paths_change="Private exact four-insert binding against shared27 parent435acc. Bitmap replace adds all42 original author data paths, its registry/dual corpus route, and an explicit eight-offset branch. All36 other top-level functions, the complete strict JSON observer and GuardedRoot remain byte-for-byte identical. No live shared file is overwritten.",
      native_alignment_change="Only the new bitmap_replace branch is inserted into campaign_alignments. Removing that branch restores the whole shared27 parent function. Each of3328 original cases is planned at offsets0..7 with one complete guarded mutable arena; no ordinary calls have run.",

      source_paths_additions=[value.decode() for value in source_paths_additions],
      published_pool_rows=S["published_pool_rows"],published_toolchain_locks=S["published_toolchain_locks"],
      host_tool_identities=host_tool_identities,
      component_map_parsed_from_ast=components,corpus_map_parsed_from_ast=corpus,
      source_preparation_lineage={"job":S["source_preparation_job"],"declared_adapter_tests":SPEC["tests"],"source_inputs":SPEC["physical"],"status":"PREPARED","report_git":S["source_preparation_report_git"],"not_rerun":True},
      complete_source_method_bindings=source_method_bindings,
      source_controls_qualification={"source20":{"job":S["source20_job"],"status":"PASS","report_git":S["source20_report_git"],"tests":20,"not_rerun":True,"original_counters":source20["vm_counters"],"calls_minus_returns":source20["vm_calls_minus_returns"]},"adapter16":{"job":S["source_control_job"],"status":"PASS","report_git":S["source_control_report_git"],"tests":16,"exact_request_git":S["source_control_exact_git"],"not_rerun":True}},
      private_native_whole_inverse_git=S["private_native_inverse_git"],published_native_parent_git=S["parent_native_git"],current_published_native_git=S["published_native_git"],shared_integration_performed=False,adapter16_publication_commit=S["adapter16_publication_commit"],adapter16_root_review_git=S["adapter16_root_review_git"],
      original_operational_identity_storage=S["operational_identity_storage"],
      adapter16_actual_original_records_index_git=S["adapter16_actual_original_records_index_git"],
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
      planned_host={"case_rows":3328,"alignment_passes":[0,1,2,3,4,5,6,7],"native_calls_if_all_return":26624,"journal_events_if_all_return":53248,"calls_by_export_if_all_return":{"native_linux_bitmap_replace32_v1":13312,"native_linux_bitmap_replace64_v1":13312},"subject_loads":1,"buffer_roots_per_case":1,"buffer_argument_indices":[0],"raw_u64_argument_indices":[1,2,3],"output_argument_index":0,"output_bytes":"complete single mutable arena length","output_dynamic_bytes":True,"output_in_place":True,"complete_root_span_bytes_if_all_return":4582880,"complete_root_span_scope":"Each complete guarded mutable arena is counted once per comparison, including every full refused arena. Both before and after hex images are retained; their combined logical bytes are9165760. Destination, old, new and mask are four potentially overlapping regions within the same allocation.","root_span_static_census_git":"4976e6b8dc9fee4d33fde65cbea88a08ae117431","success_calls_if_all_match":23432,"refusal_calls_if_all_match":3192,"scope":"Two frozen bitmap_replace32/64 exports preserve all3328 source rows through reversible ordinal IDs. Both packed-u64 offset words and the complete raw-u64 count remain intact. Every complete word reads all three current RHS input words before its first destination store; subsequent words observe preceding writes. The entire padded last word is replaced without a logical-nbits tail mask. All counts remain plans until actual ordinary HOST and SAVED qualification."},
      planned_replay={"new_compilers":0,"new_decoders":0,"new_gate_calls":0,"new_loads":0,"new_subject_calls":0},
      scope="Pure byte/mode/JSON/AST preparation for the ordinary two-export bitmap-replace component using one mutable arena, two packed-u64 offset words and one complete raw-u64 count. The four logical prefixes may overlap within that captured root. Original SOURCE53 and adapter64 R2 SOURCE16 are actual fixed qualifications, with complete original records, root reviews and the main212 publication bound explicitly; neither is rerun. This ordinary PREP and all three generated machine phases require separate root releases and have no inherited native result. No project helper/model/test/compiler/decoder/gate/load/subject is executed by preparation. Closure count is newly measured, never inherited. No shared main/Make/workflow/control integration.")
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
