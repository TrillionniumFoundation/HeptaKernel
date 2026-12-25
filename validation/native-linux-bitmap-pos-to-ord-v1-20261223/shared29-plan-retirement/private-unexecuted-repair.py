import ast,hashlib,json,os,shutil,stat,sys,traceback
from pathlib import Path
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
raw_input=sys.stdin.buffer.read();S=json.loads(raw_input)
B=Path(S["target_base"]);R=B/"HeptaKernel";Q=B/"qualified-tools";OUT=B/"preparation-r1"
C=S["component"]
SPECS={
 "bitmap_pos_to_ord":dict(tests=16,source_tests=20,physical=72,source_physical=61,author_pins=52,original_author_pins=50,linux_inputs=31,case_rows=5316,exports=2,metadata=672,functions=2,blocks=38,instructions=250,adapter_git="03dd32bcac16491c6a597ca25faafa41da0dc11f",hia_git="22ec6f769fb7fde52af48134a8a2e99a0c2f2cd3",abi_git="cf2d08e46285258b069f076312b386dae8c83610")
}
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
# This immutable revision binds actual Pos72 PREP/SOURCE16 and main213.
# Complete original mixed captures and published source bytes are checked by
# the pure-JS promotion before root may release this byte/mode/JSON/AST preparation.
# The actual Predicates R2 parent passed four native stages; its R1 BUILD failure
# remains distinct preserved history and grants no execution to this new tuple.
SOURCE16_QUALIFICATION = json.loads("{\"inputs_git\":\"4733c2097c68edbf57df5fa23f9b1402d60f3c5d\",\"original_records_index_git\":\"32d6f0af02656ba80f8ee3c913b8998cd9039cac\",\"preparation_report_git\":\"622397f7ab4a04990544faa546f84e7d912a6193\",\"publication_commit\":\"832fb7d4a27029f30f4ddcec1d2b8f6f3462ca27\",\"publication_packet_git\":\"b6089bb9f11e33e3c4e03794d069b49c6409a212\",\"publication_tree\":\"f7b2125d04b6c3e66f35cae3821e58dc55c8d717\",\"root_review_git\":\"85000c1d0c5800475dd36e085f980b4786b11d58\",\"source_job\":\"1a2ad31ebe1-d253-265e0\",\"source_report_git\":\"7ab37d38ccfa7093e27668bcdbc3d3c4458d7114\",\"state\":\"ACTUAL_SOURCE16_PASS_FROZEN\"}")
assert SOURCE16_QUALIFICATION["state"]=="ACTUAL_SOURCE16_PASS_FROZEN", "bitmap-pos-to-ord SOURCE16 qualification must match the exact published tuple"
assert S["adapter16_qualification"]==SOURCE16_QUALIFICATION
assert S["source_preparation_report_path"]==str(Path(S["revised_source_root"]).parent/"preparation-r1"/"report.json")
assert S["source_control_inputs_path"]==str(Path(S["revised_source_root"]).parent/"preparation-r1"/"inputs.json")
assert B.is_absolute() and B.resolve()==B and not B.exists()
assert S["available_sources"]["tests/linux_time64_native.py"]["path"]==str(OUT/"input-private-native.py.txt")
for p in [Path(S["parent_base"]),*(Path(row["path"]).parents[1] for name,row in S["available_sources"].items() if name!="tests/linux_time64_native.py")]:
    assert B!=p and not B.is_relative_to(p) and not p.is_relative_to(B)
B.mkdir(mode=0o700);OUT.mkdir(mode=0o700)
result={"schema":"heptakernel.bitmap-pos-to-ord-ordinary-source-preparation.v1","status":"FAIL","project_imports":0,"tests":0,"HIA_compilers":0,"decoders":0,"gate_calls":0,"subject_loads":0,"native_calls":0,"guests":0,"privileged_actions":0}
exit_code=1
try:
    write(OUT/"selection-and-driver-input.json",raw_input)
    write(OUT/"preparation-driver.py",S["driver_text"].encode())
    inline_expected={
      "input-private-native.py.txt":"d85cb36b714c136c6017231480d8cf731207b8ea",
      "input-native-parent.py.txt":"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
      "input-ancestor-preparer.py.txt":"7f133ea593768e49a81a5981c486bde008f17696",
      "input-native-inverse.json":"1f8967a849cb63f728e5c356bda5a2b4eeae4935"}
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
    assert prepared["schema"]=="heptakernel.bitmap-pos-to-ord-native-adapter-preparation.v1"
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
    assert prepared["source20_original_report_is_complete"] is True
    assert prepared["source20_original_qualification"]==json.loads("{\"bytes\":73193,\"git_blob\":\"45e9b35a8f652747b245686fdb9aa662d0766683\",\"mode\":420,\"sha256\":\"f3548909a9ba274c88dce06be484883de00594b3f05b61e362b0131831e5f842\"}")
    assert S["source20_root_final_git"]=="feca9153056af27e07c662a97d5dd4968c9ac27b"
    assert prepared["source20_publication"]==json.loads("{\"commit\":\"cbed49a2176eca88a87257f3f378644accf32334\",\"receipt\":\"572b760254086c853e17f0e7ee0457a1219b33fe\",\"root_final\":\"31b92954952c6aebca261d75d1368ff920e387e4\",\"root_result\":\"8d67b76ee7c8b4f6d676991d9ede6f9067b57853\",\"rowmap\":\"8d908f49f2db869c8e10a0a1cf9d8081cb1f1839\",\"tree\":\"944e543b8adf6c4ce15e2f74ef186f7c6b94c42d\"}")
    assert prepared["source20_original_inputs_identity"]==json.loads("{\"bytes\":16659,\"git_blob\":\"74f0f98bad715387eb10ac320c8f231c52380837\",\"mode\":420,\"sha256\":\"073efd8cdbce72a2baa40df90e2a719691fdf1ca70f89858366b6115e5ceeaae\"}")
    assert prepared["source20_actual_process_binding"]==json.loads("{\"exit_code\":0,\"job_id\":\"1a2aca876b5-d253-257ac\",\"nonce\":\"5c2345a65ba16241ce0cf9f6c6fc3fde\",\"request_digest\":\"fdbab041f855b0d2c2ab6faf6b92f55b3735b38199d93a7aa14d78590fa74240\",\"state\":\"succeeded\"}")
    assert prepared["fixed_literal_admission"]==json.loads("{\"bytes\":182149,\"declaration\":\"GOLDENS\",\"entry_counts\":{\"native_linux_bitmap_pos_to_ord32_v1\":64,\"native_linux_bitmap_pos_to_ord64_v1\":64},\"fields_per_row\":6,\"git_blob\":\"fcf471b45288e99848261c15cce2afbd4dba054f\",\"helper_lookup_ast_equal\":true,\"mode\":420,\"path\":\"tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-goldens.py.txt\",\"project_calls\":0,\"rows\":128,\"sha256\":\"7f982b99731864b4649127e68d3864757e7489b3a6420923c1b1cc1064d21430\"}")
    assert S["source20_report_git"]=="45e9b35a8f652747b245686fdb9aa662d0766683"
    assert source20["schema"]=="heptakernel.linux-bitmap-pos-to-ord-v1-source-audit.v1"
    assert {key:source20[key] for key in ["status","tests","failures","errors","fatal","source_input_count","loaded_project_module_count","literal_facts","vm_counters","vm_calls_minus_returns","actual_refusal_counts","numeric_and_checked_shift_mutant_labels","controlled_nonreturn_entries","component_block_limit"]}==json.loads("{\"status\":\"PASS\",\"tests\":20,\"failures\":0,\"errors\":0,\"fatal\":null,\"source_input_count\":61,\"loaded_project_module_count\":5,\"literal_facts\":128,\"vm_counters\":{\"blocks\":252790,\"calls\":6886,\"instructions\":2539357,\"internal_calls\":0,\"loads\":207634,\"parses\":67,\"returns\":6880,\"stores\":0},\"vm_calls_minus_returns\":6,\"actual_refusal_counts\":{\"actual-fuel-exception\":4,\"fuel-admission\":8,\"pin-refusal\":200,\"raw-carrier\":24,\"readonly-carrier\":10,\"strict-observer\":64},\"numeric_and_checked_shift_mutant_labels\":[\"native_linux_bitmap_pos_to_ord32_v1/raw-position-mask\",\"native_linux_bitmap_pos_to_ord32_v1/raw-count-mask\",\"native_linux_bitmap_pos_to_ord32_v1/capture-cap\",\"native_linux_bitmap_pos_to_ord32_v1/count-cap\",\"native_linux_bitmap_pos_to_ord32_v1/outside-inclusive\",\"native_linux_bitmap_pos_to_ord32_v1/complete-target-word\",\"native_linux_bitmap_pos_to_ord32_v1/word-byte-index\",\"native_linux_bitmap_pos_to_ord32_v1/target-bit-offset\",\"native_linux_bitmap_pos_to_ord32_v1/little-endian-target\",\"native_linux_bitmap_pos_to_ord32_v1/clear-bit-short-circuit\",\"native_linux_bitmap_pos_to_ord32_v1/strict-prefix-only\",\"native_linux_bitmap_pos_to_ord32_v1/nonzero-rank\",\"native_linux_bitmap_pos_to_ord32_v1/swar-pairs\",\"native_linux_bitmap_pos_to_ord32_v1/swar-nibbles\",\"native_linux_bitmap_pos_to_ord32_v1/exclude-upper-tail\",\"native_linux_bitmap_pos_to_ord32_v1/include-final-lane\",\"native_linux_bitmap_pos_to_ord32_v1/checked-shift-64\",\"native_linux_bitmap_pos_to_ord64_v1/raw-position-mask\",\"native_linux_bitmap_pos_to_ord64_v1/raw-count-mask\",\"native_linux_bitmap_pos_to_ord64_v1/capture-cap\",\"native_linux_bitmap_pos_to_ord64_v1/count-cap\",\"native_linux_bitmap_pos_to_ord64_v1/outside-inclusive\",\"native_linux_bitmap_pos_to_ord64_v1/complete-target-word\",\"native_linux_bitmap_pos_to_ord64_v1/word-byte-index\",\"native_linux_bitmap_pos_to_ord64_v1/target-bit-offset\",\"native_linux_bitmap_pos_to_ord64_v1/little-endian-target\",\"native_linux_bitmap_pos_to_ord64_v1/clear-bit-short-circuit\",\"native_linux_bitmap_pos_to_ord64_v1/strict-prefix-only\",\"native_linux_bitmap_pos_to_ord64_v1/nonzero-rank\",\"native_linux_bitmap_pos_to_ord64_v1/swar-pairs\",\"native_linux_bitmap_pos_to_ord64_v1/swar-nibbles\",\"native_linux_bitmap_pos_to_ord64_v1/exclude-upper-tail\",\"native_linux_bitmap_pos_to_ord64_v1/include-final-lane\",\"native_linux_bitmap_pos_to_ord64_v1/checked-shift-64\"],\"controlled_nonreturn_entries\":[{\"entry\":\"native_linux_bitmap_pos_to_ord32_v1\",\"kind\":\"checked-shift\",\"label\":\"native_linux_bitmap_pos_to_ord32_v1/checked-shift-64\"},{\"entry\":\"native_linux_bitmap_pos_to_ord64_v1\",\"kind\":\"checked-shift\",\"label\":\"native_linux_bitmap_pos_to_ord64_v1/checked-shift-64\"},{\"entry\":\"native_linux_bitmap_pos_to_ord32_v1\",\"kind\":\"instruction-fuel\"},{\"entry\":\"native_linux_bitmap_pos_to_ord32_v1\",\"kind\":\"block-fuel\"},{\"entry\":\"native_linux_bitmap_pos_to_ord64_v1\",\"kind\":\"instruction-fuel\"},{\"entry\":\"native_linux_bitmap_pos_to_ord64_v1\",\"kind\":\"block-fuel\"}],\"component_block_limit\":{\"actual_per_function\":[19,19],\"candidate\":40,\"parent\":40}}")
    assert source20["forbidden_attempts"]==[] and source20["status"]=="PASS" and source20["tests"]==SPEC["source_tests"]
    assert source20["root"]==S["source20_root"]==prepared["original_root"]
    assert source20["source_input_count"]==len(source20["source_inputs_before"])==SPEC["source_physical"]
    assert source20["source_inputs_before"]==source20["source_inputs_after"]==prepared["original_before"]==prepared["original_after"]
    assert set(source20["source_inputs_before"])<=set(controlled["files"])
    assert all(controlled["files"][name]==pin for name,pin in source20["source_inputs_before"].items())
    assert source20["observed_original_methods"]==S["expected_source20_test_methods"]
    assert {key:row["rows"] for key,row in source20["raw_observations"].items()}==json.loads("{\"CORPUS_OBSERVATIONS\":5316,\"GOLDEN_OBSERVATIONS\":1024,\"MUTANT_OBSERVATIONS\":34,\"PARSER_OBSERVATIONS\":32,\"PROPERTY_OBSERVATIONS\":508,\"REFUSAL_OBSERVATIONS\":310}")
    assert source20["source_bytes_modes_unchanged"] is True and len(source20["loaded_project_modules"])==5
    assert prepared["source20_reruns"]==0 and prepared["source20_original_tree_unchanged"] is True
    assert prepared["private_runner_installed_or_imported"] is False
    assert S["source_control_report_git"]==SOURCE16_QUALIFICATION["source_report_git"]
    assert S["source_control_job"]==SOURCE16_QUALIFICATION["source_job"]
    assert S["adapter16_publication_commit"]==S["source_commit"]==SOURCE16_QUALIFICATION["publication_commit"]
    assert S["source_tree"]==SOURCE16_QUALIFICATION["publication_tree"]
    assert S["adapter16_root_review_git"]==SOURCE16_QUALIFICATION["root_review_git"]
    assert S["adapter16_actual_publication_packet_git"]==SOURCE16_QUALIFICATION["publication_packet_git"]
    assert S["adapter16_actual_public_original_records_index_git"]==SOURCE16_QUALIFICATION["original_records_index_git"]
    assert adapter16["schema"]=="heptakernel.bitmap-pos-to-ord-native-adapter-controls.v1"
    assert adapter16["status"]=="PASS" and adapter16["tests"]==SPEC["tests"]
    assert adapter16["failures"]==adapter16["errors"]==adapter16["forbidden_attempts"]==[] and adapter16["fatal"] is None
    assert adapter16["source_inputs_before"]==adapter16["source_inputs_after"]==controlled["files"]
    assert adapter16["source_input_count"]==SPEC["physical"] and adapter16["source_bytes_modes_unchanged"] is True
    assert adapter16["root"]==prepared["root"] and adapter16["functional_read_paths"]==prepared["functional_source_paths"]
    assert adapter16["loaded_project_module_count"]==4
    assert set(adapter16["loaded_project_modules"])==set(prepared["functional_ast_modules"])
    assert adapter16["adapter_facts"]==json.loads("{\"actual_native_calls\":0,\"adapter_corpus_rows\":5316,\"all_complete_roots_retained_in_observations\":true,\"buffer_argument_indices\":[0],\"domain_refusal_u64\":\"18446744073709551594\",\"effect_mask\":10,\"export_count\":2,\"input_capture_caps\":{\"max_nbits\":32768,\"readonly_root\":4096},\"logical_parameter_codes\":[6,1,1],\"mutable_output_roots\":0,\"native_id_rule\":\"six-digit source ordinal, slash, original label\",\"original_corpus_rows\":5316,\"original_labels_and_duplicates_preserved\":true,\"output_index\":null,\"outside_or_clear_result_u64\":\"18446744073709551615\",\"physical_scalar_words\":4,\"planned_native_calls\":42528,\"planned_offsets\":[0,1,2,3,4,5,6,7],\"planned_single_comparison_root_bytes\":11598528,\"rank_rule\":\"Only set bits strictly before a set target contribute\",\"raw_scalar_argument_indices\":[1,2],\"readonly_roots_per_call\":1,\"scalar_normalization\":\"Both complete raw-u64 words retained; pos and nbits independently normalize low32\",\"text_interpreter_executions\":0}")
    assert adapter16["original_source20_reruns"]==0
    assert adapter16["all16_outcomes_OK"] is True and len(adapter16["test_outcomes"])==16
    observed_names=[row["test"] for row in adapter16["test_outcomes"]]
    expected_names=["test_linux_bitmap_pos_to_ord_native_cases.AdapterControls."+name for name in S["expected_source_test_methods"]]
    assert len(set(observed_names))==16 and sorted(observed_names)==sorted(expected_names)
    assert all(row["outcome"]=="OK" for row in adapter16["test_outcomes"])
    assert {key:row["rows"] for key,row in adapter16["raw_observations"].items()}==json.loads("{\"DOMAIN_OBSERVATIONS\":480,\"GOLDEN_OBSERVATIONS\":1024,\"OBSERVATIONS\":42528,\"REFUSAL_OBSERVATIONS\":104}")
    assert prepared["planned_source_list_rows"]==adapter16["expected_raw_list_counts"]=={key:row["rows"] for key,row in adapter16["raw_observations"].items()}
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
      ("source20",Path(S["source20_root"]),source20["source_inputs_before"],"tests/test_linux_bitmap_pos_to_ord_v1.py",20,S["expected_source20_test_methods"]),
      ("adapter16",Path(S["revised_source_root"]),controlled["files"],"tests/test_linux_bitmap_pos_to_ord_native_cases.py",16,S["expected_source_test_methods"])):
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
    assert git(ancestor)=="7f133ea593768e49a81a5981c486bde008f17696" and ancestor_mode==0o644
    write(OUT/"ancestor-preparation-driver.py.txt",ancestor,ancestor_mode)
    assert S["source_commit"]==SOURCE16_QUALIFICATION["publication_commit"]
    assert S["published_native_git"]=="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
    assert S["parent_native_git"]=="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c"
    assert S["shared_native_git"]=="d85cb36b714c136c6017231480d8cf731207b8ea"
    assert S["private_native_inverse_git"]=="1f8967a849cb63f728e5c356bda5a2b4eeae4935"
    assert len(S["published_pool_rows"])==len(S["available_sources"])==S["source_pool_count"]
    changed=S["revised_sources"];assert "tests/linux_time64_native.py" in changed
    for name,pin in S["available_sources"].items():
        row=S["published_pool_rows"][name]
        assert set(row)=={"bytes","git_blob"},name
        if name in changed:
            change=changed[name]
            assert subset(pin)==subset(change["after"])
            if name=="tests/linux_time64_native.py":
                assert change["before"]["git_blob"]==S["published_native_git"]
                assert change["after"]["git_blob"]==S["shared_native_git"]
            else:
                assert subset(pin)==controlled["files"][name] and pin["path"]==str(Path(S["revised_source_root"])/name)
            assert change["before"] is not None
            assert row["git_blob"]==change["before"]["git_blob"] and row["bytes"]==change["before"]["bytes"]
        else:
            assert row["git_blob"]==pin["git_blob"] and row["bytes"]==pin["bytes"],name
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
    assert native_inverse["schema"]=="heptakernel.bitmap-pos-to-ord-private-runner-proposal.v1"
    assert set(native_inverse["parent_identity"])==set(native_inverse["candidate_identity"])=={"bytes","sha256","git_blob_sha"}
    assert native_inverse["parent_identity"]=={"bytes":len(parent_native_raw),"sha256":sha(parent_native_raw),"git_blob_sha":git(parent_native_raw)}
    assert native_inverse["candidate_identity"]=={"bytes":len(source(native)),"sha256":sha(source(native)),"git_blob_sha":git(source(native))}
    assert native_inverse["parent_actual_git"]==S["parent_native_git"] and parent_native_mode==loaded[native][1]==0o644
    assert native_inverse["original_components"]==27 and native_inverse["proposed_components"]==28
    assert native_inverse["new_component"]=="bitmap_pos_to_ord"
    assert native_inverse["all_existing_components_preserved"] is True
    assert native_inverse["guarded_root_complete_unchanged"] is True
    assert native_inverse["strict_observer_complete_unchanged"] is True
    assert native_inverse["unchanged_static_git"]=="8ee2dcae191015a71a8301a4559e853da09a16a6"
    assert native_inverse["main_modified"] is False and native_inverse["shared_files_modified"] is False and native_inverse["new_processes"]==0
    assert native_inverse["whole_forward_equal"] is True and native_inverse["whole_reverse_equal"] is True
    assert len(native_inverse["edits"])==4
    assert [edit["label"] for edit in native_inverse["edits"]]==["component-registry","corpus-route","author-data-source-closure","only-new-component-eight-offsets"]
    forward=parent_native_raw.decode()
    for edit in native_inverse["edits"]:
        assert set(edit)=={"label","old","new","position","count","state_before"} and edit["count"]==1
        assert edit["state_before"]==identity(forward.encode(),0o644)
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
        assert edit["state_before"]==identity(reverse.encode(),0o644)
    assert reverse.encode()==parent_native_raw
    write(OUT/"private-native-whole-inverse.json",native_inverse_raw,native_inverse_mode)
    parent_tree=ast.parse(parent_native_raw)
    original_maps={}
    for key in ("COMPONENTS","CORPUS_MODULES"):
        matches=[node.value for node in parent_tree.body if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id==key for t in node.targets)]
        assert len(matches)==1;original_maps[key]=ast.literal_eval(matches[0])
    assert components[C]==S["component_stem"] and len(components)==28 and len(original_maps["COMPONENTS"])==27
    assert {k:v for k,v in components.items() if k!=C}==original_maps["COMPONENTS"]
    assert corpus[C]==("linux_bitmap_pos_to_ord_native_cases","linux_bitmap_pos_to_ord_native_cases")
    assert {k:v for k,v in corpus.items() if k!=C}==original_maps["CORPUS_MODULES"]
    stem=components[C];subject_source="src/"+stem+".hepta"
    abi="compatibility/native-"+stem.replace("_","-")+"-abi.json";lock_name=abi.replace("-abi.json","-linux-source-lock.json")
    contract=json.loads(source(abi));hia=source(subject_source)
    assert git(hia)==SPEC["hia_git"] and git(source(abi))==SPEC["abi_git"]
    assert contract["source"]==subject_source and contract["source_identity"]=={key:identity(hia,0o644)[key] for key in ("bytes","sha256","git_blob")}
    assert contract["profile"]=="hepta.hia.program.disjoint.v1" and contract["imports"]==[] and contract["import_count"]==0
    assert contract["export_count"]==len(contract["exports"])==SPEC["exports"]
    assert subset({"bytes":len(hia),"sha256":sha(hia),"git_blob":git(hia),"mode":0o644})==controlled["files"][subject_source]
    assert contract["schema"]=="heptakernel.native-linux-bitmap-pos-to-ord-v1-abi.v1"
    assert contract["metadata_contract"]==1
    assert contract["source_counts"]=={key:SPEC[key] for key in ("functions","blocks","instructions")}
    assert 32+320*SPEC["exports"]==SPEC["metadata"]==contract["expected_metadata_bytes"]==672
    expected_exports=S["export_names"]
    assert [x["name"] for x in contract["exports"]]==expected_exports==json.loads("[\"native_linux_bitmap_pos_to_ord32_v1\",\"native_linux_bitmap_pos_to_ord64_v1\"]")
    for index,x in enumerate(contract["exports"]):
        assert x["parameter_codes"]==[6,1,1] and x["parameters"]==["data:readbuf","raw_pos:u64","raw_nbits:u64"]
        assert type(x["scalar_register_words"]) is int and x["scalar_register_words"]==4
        assert x["unsigned_long_bits"]==(32 if index==0 else 64) and x["unsigned_int_bits"]==32 and x["operation"]=="bitmap_pos_to_ord"
        assert x["metadata_contract"]==1 and x["effect_mask"]==10 and x["effects"]==["read","trap"]
        assert x["result"]=="u64" and type(x["result_code"]) is int and x["result_code"]==1 and x["output_argument_index"] is None
        assert 7 not in x["parameter_codes"]
    assert b"buffer.store(" not in hia and b"effects(read,trap)" in hia
    assert contract["admission_order"]==json.loads("[\"Require complete captured byte length<=4096 before access.\",\"Normalize both raw scalar words low32, then require nbits<=32768.\",\"If pos>=nbits, return sign-extended Linux int -1 without memory reads.\",\"For an in-range position, require (floor(pos/W)+1)*(W/8)<=capture_length before any memory read.\",\"Read exactly the complete target profile word. If the target bit is zero, return -1 without scanning the prefix.\",\"If the target bit is one and pos==0, return0.\",\"Otherwise count only bits0..pos-1 using the qualified32-bit SWAR arithmetic, masking the final lane. Preserve all original bytes and guards.\"]")
    assert contract["input_domain"]==json.loads("\"One complete resident readonly little-endian byte capture, length0..4096. Two complete raw-u64 carriers normalize independently to low32. The declared numeric domain requires nbits<=32768. If pos>=nbits no byte is required or read; otherwise the entire target32/64-bit word must fit. No requirement is invented to allocate or read the unaccessed suffix up to nbits.\"")
    assert contract["output"]==json.loads("{\"kind\":\"unsigned64 encoding of bounded Linux int\",\"rank_min\":0,\"rank_max\":32767,\"not_set_signed_int\":-1,\"not_set_return_u64\":\"18446744073709551615\",\"domain_refusal_signed_errno\":-22,\"domain_refusal_return_u64\":\"18446744073709551594\",\"not_set_is_not_a_refusal\":true,\"mutable_roots\":0,\"readonly_roots\":1,\"root_state\":\"Complete original input allocation and external guards remain byte-identical for every normal result and domain refusal.\"}")
    assert contract["byte_order"]=="little-endian" and contract["alignment"]==json.loads("\"All accesses are checked byte loads; offsets0..7 are observed as an unaligned-safe numeric extension. No claim of unaligned C pointer validity, atomicity or volatile synchronization.\"")
    assert contract["source_interpreter_bounds"]==json.loads("{\"active_frames\":1,\"instruction_fuel\":65536,\"block_fuel\":8192,\"max_source_bytes\":65536,\"max_source_lines\":1024,\"blocks_per_function\":40,\"instructions_per_block\":16,\"typed_parameters_per_block\":16,\"physical_parameters_per_block\":16,\"actual_max_typed_parameters\":15,\"actual_max_physical_parameters\":16}")
    assert contract["exact_cost"]==json.loads("[{\"entry\":\"native_linux_bitmap_pos_to_ord32_v1\",\"maximum\":{\"blocks\":4111,\"instructions\":46184,\"loads\":4100,\"stores\":0},\"maximum_witness\":{\"captured_bytes\":4096,\"nbits\":32768,\"pos\":32767,\"target_bit\":1},\"paths\":{\"capture_cap\":{\"blocks\":2,\"instructions\":6,\"loads\":0},\"nbits_cap\":{\"blocks\":3,\"instructions\":12,\"loads\":0},\"pos_outside\":{\"blocks\":4,\"instructions\":14,\"loads\":0,\"return\":\"18446744073709551615\"},\"pos_zero_set\":{\"blocks\":12,\"instructions\":78,\"loads\":4,\"return\":\"0\"},\"short_target_word\":{\"blocks\":5,\"instructions\":23,\"loads\":0},\"target_clear\":{\"blocks\":11,\"instructions\":75,\"loads\":4,\"return\":\"18446744073709551615\"}},\"positive_pos_iterations\":\"ceil(pos / 32)\",\"rank_nonzero\":{\"IR_base\":104,\"IR_per_iteration\":45,\"blocks_base\":15,\"blocks_per_iteration\":4,\"loads_base\":4,\"loads_per_iteration\":4},\"symbolic_invariants\":[\"The target loop visits exactly unit consecutive bytes of the one target profile word; shift=8*i is at most56 before every checked shift.\",\"Only a set target bit reaches rank_gate; pos=0 returns0 without the prefix loop.\",\"For positive pos, k=ceil(pos/32) is in1..1024. The prefix loop advances by4 bytes and visits0..4*(k-1); mask_last is reached exactly once.\",\"The last mask has1..32 low bits; it excludes the target bit and every higher bit. The donor SWAR arithmetic has no data-dependent control flow.\",\"Each admitted rank access lies before or within the already checked complete target profile word. Neither target nor prefix execution stores or invokes another function.\"],\"word_bytes\":4},{\"entry\":\"native_linux_bitmap_pos_to_ord64_v1\",\"maximum\":{\"blocks\":4115,\"instructions\":46224,\"loads\":4104,\"stores\":0},\"maximum_witness\":{\"captured_bytes\":4096,\"nbits\":32768,\"pos\":32767,\"target_bit\":1},\"paths\":{\"capture_cap\":{\"blocks\":2,\"instructions\":6,\"loads\":0},\"nbits_cap\":{\"blocks\":3,\"instructions\":12,\"loads\":0},\"pos_outside\":{\"blocks\":4,\"instructions\":14,\"loads\":0,\"return\":\"18446744073709551615\"},\"pos_zero_set\":{\"blocks\":16,\"instructions\":118,\"loads\":8,\"return\":\"0\"},\"short_target_word\":{\"blocks\":5,\"instructions\":23,\"loads\":0},\"target_clear\":{\"blocks\":15,\"instructions\":115,\"loads\":8,\"return\":\"18446744073709551615\"}},\"positive_pos_iterations\":\"ceil(pos / 32)\",\"rank_nonzero\":{\"IR_base\":144,\"IR_per_iteration\":45,\"blocks_base\":19,\"blocks_per_iteration\":4,\"loads_base\":8,\"loads_per_iteration\":4},\"symbolic_invariants\":[\"The target loop visits exactly unit consecutive bytes of the one target profile word; shift=8*i is at most56 before every checked shift.\",\"Only a set target bit reaches rank_gate; pos=0 returns0 without the prefix loop.\",\"For positive pos, k=ceil(pos/32) is in1..1024. The prefix loop advances by4 bytes and visits0..4*(k-1); mask_last is reached exactly once.\",\"The last mask has1..32 low bits; it excludes the target bit and every higher bit. The donor SWAR arithmetic has no data-dependent control flow.\",\"Each admitted rank access lies before or within the already checked complete target profile word. Neither target nor prefix execution stores or invokes another function.\"],\"word_bytes\":8}]")
    assert contract["qualification"]==json.loads("{\"state\":\"UNEXECUTED\",\"source_tests\":0,\"compiler_invocations\":0,\"native_calls\":0,\"guest_executions\":0}")
    lock=json.loads(source(lock_name))
    assert type(lock) is dict and set(lock)==set(json.loads("[\"schema\",\"repository\",\"commit\",\"selected_functions\",\"scope\",\"files\",\"definitions\",\"exact_source_notes\"]"))
    assert lock["schema"]=="heptakernel.native-linux-bitmap-pos-to-ord-v1-linux-source-lock.v1" and lock["repository"]=="gregkh/linux"
    assert lock["commit"]==contract["linux_reference"]["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    assert contract["linux_reference"]["lock"]==lock_name and contract["linux_reference"]["function"]=="lib/bitmap.c:bitmap_pos_to_ord"
    assert lock["selected_functions"]==["bitmap_pos_to_ord"]
    assert type(lock["definitions"]) is list and [item["name"] for item in lock["definitions"]]==json.loads("[\"bitmap_pos_to_ord\",\"bitmap_weight\",\"__bitmap_weight\",\"BITMAP_WEIGHT\",\"BITMAP_LAST_WORD_MASK\",\"small_const_nbits\",\"hweight_long\",\"__sw_hweight32\",\"__sw_hweight64\",\"__const_hweight8\",\"__const_hweight16\",\"__const_hweight32\",\"__const_hweight64\",\"hweight32\",\"hweight64\",\"BITS_PER_LONG_profiles\",\"u32_and_u64_integer_typedefs\",\"bitop\",\"test_bit\",\"generic_test_bit\",\"const_test_bit\",\"_test_bit\",\"constant_test_bit\",\"variable_test_bit\",\"arch_test_bit\",\"__arch_hweight32\",\"__arch_hweight64\",\"parent-include-linux-bits.h-12\",\"parent-include-uapi-asm-generic-errno-base.h-26\"]")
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
    source_paths_additions=(b'    if subject["name"] == "bitmap_pos_to_ord":\n        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n',)
    alignment_addition=b'    if subject.get("name") == "bitmap_pos_to_ord":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n'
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
    assert set(unchanged_native_functions)==set(native_inverse["unchanged_functions"]) and len(native_inverse["unchanged_functions"])==36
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
    pin_rows=json_literal(author,"PINS");assert type(pin_rows) is list and len(pin_rows)==SPEC["original_author_pins"]
    assert len({row["path"] for row in pin_rows})==SPEC["original_author_pins"]
    extra_paths={"tests/fixtures/linux_bitmap_pos_to_ord_v1/author-whole-inverse.json","tests/fixtures/linux_bitmap_pos_to_ord_v1/controls-whole-inverse.json"}
    assert [row for row in author_data if row["path"] not in extra_paths]==pin_rows
    assert {row["path"] for row in author_data if row["path"] not in {p["path"] for p in pin_rows}}==extra_paths
    pins={row["path"]:row for row in author_data};assert len(pins)==SPEC["author_pins"]
    assert literal(author,"LINUX_LOCK_BYTES").encode("ascii")==source(lock_name)
    assert literal(author,"ABI_BYTES").encode("ascii")==source(abi)
    assert literal(author,"PUBLIC_SOURCE").encode("ascii")==hia
    assert literal(author,"EXPORTS")==tuple(expected_exports)
    assert type(lock["files"]) is list and len(lock["files"])==SPEC["linux_inputs"]
    linux_rows={row["local_path"]:row for row in lock["files"]}
    assert len(linux_rows)==SPEC["linux_inputs"]
    assert set(linux_rows)==locked-{lock_name}=={name for name in pins if name.startswith("tests/linux_reference/")}
    assert len(set(pins)-set(linux_rows))==21
    for name,row in linux_rows.items():
        assert type(row) is dict and set(row)=={"bytes","sha256","git_blob","mode","local_path","upstream_path","repository","commit"}
        upstream=row["upstream_path"]
        assert type(upstream) is str and upstream and not Path(upstream).is_absolute() and ".." not in Path(upstream).parts
        assert row["local_path"]==name=="tests/linux_reference/bitmap_pos_to_ord_locked/"+upstream
        assert row["repository"]==lock["repository"] and row["commit"]==lock["commit"]
        assert row["mode"]==0o644 and identity(source(name),loaded[name][1])==subset(row)==subset(pins[name])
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
    assert dlock["profile"]==contract["profile"] and dlock["alloc_allowed_in_link_profile"] is False
    assert all(contract["source_counts"][name]<=dlock["link_payload_limits"][name] for name in ("functions","blocks","instructions"))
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
      native_source_paths_change="Private exact four-edit binding against published shared27 parent435acc. PosToOrd adds all52 author data paths, registry and corpus route, and one eight-offset branch. All36 other top-level functions, complete strict JSON observer and GuardedRoot remain byte-identical. The private runner is installed only in this new isolated tree.",
      native_alignment_change="Only bitmap_pos_to_ord is added to campaign_alignments. Removing that exact branch restores the complete parent function. All5316 original rows, including six duplicate-label excess rows, retain order and raw arguments; ordinal IDs distinguish them. Each row is planned at offsets0..7 with one entire readonly input root, output_index None and no mutable root. Ordinary calls remain unexecuted.",

      source_paths_additions=[value.decode() for value in source_paths_additions],
      published_pool_rows=S["published_pool_rows"],published_toolchain_locks=S["published_toolchain_locks"],
      host_tool_identities=host_tool_identities,
      component_map_parsed_from_ast=components,corpus_map_parsed_from_ast=corpus,
      source_preparation_lineage={"job":S["source_preparation_job"],"declared_adapter_tests":SPEC["tests"],"source_inputs":SPEC["physical"],"status":"PREPARED","report_git":S["source_preparation_report_git"],"not_rerun":True},
      complete_source_method_bindings=source_method_bindings,
      source_controls_qualification={"source20":{"job":S["source20_job"],"status":"PASS","report_git":S["source20_report_git"],"tests":20,"not_rerun":True,"original_counters":source20["vm_counters"],"calls_minus_returns":source20["vm_calls_minus_returns"]},"adapter16":{"job":S["source_control_job"],"status":"PASS","report_git":S["source_control_report_git"],"tests":16,"exact_request_git":S["source_control_exact_git"],"not_rerun":True}},
      private_native_whole_inverse_git=S["private_native_inverse_git"],published_native_parent_git=S["parent_native_git"],current_published_native_git=S["published_native_git"],shared_integration_performed=False,adapter16_publication_commit=S["adapter16_publication_commit"],adapter16_root_review_git=S["adapter16_root_review_git"],
      original_operational_identity_storage=S["operational_identity_storage"],
      adapter16_actual_public_original_records_index_git=S["adapter16_actual_public_original_records_index_git"],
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
      planned_host=json.loads("{\"case_rows\":5316,\"alignment_passes\":[0,1,2,3,4,5,6,7],\"native_calls_if_all_return\":42528,\"journal_events_if_all_return\":85056,\"calls_by_export_if_all_return\":{\"native_linux_bitmap_pos_to_ord32_v1\":21264,\"native_linux_bitmap_pos_to_ord64_v1\":21264},\"subject_loads\":1,\"buffer_roots_per_call\":1,\"buffer_argument_indices\":[0],\"raw_u64_argument_indices\":[1,2],\"flattened_words\":4,\"parameter_codes\":[6,1,1],\"output_argument_index\":null,\"output_kind\":\"scalar_only\",\"mutable_roots\":0,\"mutable_output_rootspan_bytes\":0,\"complete_input_root_count_if_all_return\":42528,\"complete_root_span_bytes_if_all_return\":11598528,\"complete_root_span_scope\":\"One entire readonly allocation and both guards per original row/offset. Before and after images total23197056 logical bytes. These values are static plans, not execution.\",\"rank_calls_if_all_match\":8944,\"not_set_calls_if_all_match\":21728,\"refusal_calls_if_all_match\":11856,\"source_id_rule\":\"six-digit source ordinal, slash, original label\",\"original_rows\":5316,\"original_unique_labels\":5310,\"duplicate_label_excess\":6,\"scope\":\"Two numeric profiles retain all5316 original rows in order and all raw-u64 bytes. Complete captured root<=4096 and normalized nbits<=32768; pos outside or target clear returns sign-extended -1, distinct from domain refusal-22. Strict-before rank; complete target word only, no invented suffix extent. Source qualification is not ordinary native execution.\"}"),
      planned_replay={"new_compilers":0,"new_decoders":0,"new_gate_calls":0,"new_loads":0,"new_subject_calls":0},
      scope="Pure byte/mode/JSON/AST preparation for two ordinary readonly bitmap_pos_to_ord numeric profiles. Each [6,1,1] record flattens to4 physical words with effect10, one entire input root and no mutable output. The complete original SOURCE61 and adapter SOURCE16 qualifications remain separate and neither is rerun. Actual main213 and exact root qualifications are frozen before any creation. Each ordinary phase needs a separate root release. This preparation executes no project import, input_paths, source suite, model, compiler, decoder, gate, load, subject or guest. Actual native closure is measured from187 candidate inputs, never copied from the Predicates R2 parent. Its R1 failure remains preserved history. No shared main/Make/workflow integration.")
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
