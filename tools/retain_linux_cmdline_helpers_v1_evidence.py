#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain exact ordinary parse_option_str/next_arg qualification evidence.
This tool reads saved data only. It never reruns an original verifier, oracle,
interpreter, compiler, decoder, C/HIA/getter, library, child, mapping or guest.
The archive uses fixed at-most-5-MiB parts and a complete-stream descriptor.
"""
from __future__ import annotations
import argparse, collections, gzip, hashlib, io, json, os, re, stat, struct, sys, tarfile
from pathlib import Path
if not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
WRITE_ROOT=None
SCHEMA="heptakernel.linux-cmdline-helpers-retained-evidence.v1"
PLAN_SCHEMA="heptakernel.linux-cmdline-helpers-retention-plan.v1"
PART_SCHEMA="heptakernel.linux-cmdline-helpers-archive-parts.v1"
PART_BYTES=5*1024*1024
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
FRAMEWORK_COMMIT="728a6c966a2c349ad90fccba72168985b71df5ca"
SOURCE_COMMIT="66461c4f5ff9af19bb0da7b19ce9cb6be23348e6"
SOURCE_TREE="c1a4fb287e2d5074062ee2323e60e34531062733"
REFERENCE_SOURCE_COMMIT="8c3e7abe3da2df7f9b5cb19f0593fb18108edd56"
REFERENCE_SOURCE_TREE="b0a13fe007ed108cb075e0bf76840b219c6bc706"
HARNESS_SOURCE_COMMIT="9592a5819efe469c7e988b810f06fbf366c29cd6"
HARNESS_SOURCE_TREE="47a0db692f65f72315d25588c041fed2129f2d1c"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
RETAINER_PATH="tools/retain_linux_cmdline_helpers_v1_evidence.py"
DOCUMENTATION="docs/native-linux-cmdline-helpers-v1.md"
FINAL_DOC_PIN=(23672,"5ad1934066b9be7677aec21f027b713abdc5823b50d19d54fdd29942c66e5526")
NATIVE_REPORT="native-r1/report.json"
REPLAY_REPORTS=("producer-replay-r1/report.json","root-replay-r1/report.json")
CATALOG_PINS=json.loads("{\"retainer-preparation-r1/input-inventory-r2.json\":[2959557,\"4f1e59a4e3637e82455524696b604758de310209774ded1eeefefef97a3893c8\"],\"retainer-preparation-r1/identity-catalog-r2.json\":[9208622,\"18fc6ac5bf4459263636c9f3c75269f4db4660e68fc63731c0392af70bb134de\"],\"retainer-preparation-r1/process-discovery-r2.json\":[417964,\"b0d85b320924dc05b2123b88cb9e9939563af3a18092fccb9365a19ad9ae711b\"]}")
PRIMARY_PINS=json.loads("{\"workspace-r1.json\":[9524,\"4060e5069c751e08079b331ef6f8dfbf45a771555381290606d42821803a6f6d\"],\"source-freeze-r1.json\":[9205,\"dfda1e7fc4c9f9eb884a4666fd0450ff6bb9241f3ce0e923a787ade4c53092bf\"],\"source-publication-r1/candidate-readback-r1.json\":[6411,\"3f3a2793aac12a6cb8ab3cee9cfb45e6c7c61a51f0a5ecf3da6980c01210ad4b\"],\"source-publication-r1/actual-blob-index-r1.json\":[11556,\"2a615e6f72bae516d72555e7b65326d9063032df289b8a12462b2df3ce05e348\"],\"C-source-publication-r1/candidate-readback-r1.json\":[27179,\"89add0fff9dc561320f6b8b9391f4d077b101889dd3d1f0193cbabf280a7ef52\"],\"C-source-publication-r1/actual-blob-index-r1.json\":[22449,\"13ecb185f745ad3dd97e72777536ad191485834b3aa6527c34cbf8ad79a3e651\"],\"source-eval-r1/report.json\":[21630,\"31aa4fe73826bd29823e9398ec20281c0a5e21fe5ea1417a57a90e00f1662485\"],\"build-r1/report.json\":[8131,\"dc5a809b1d1274ca0cbbc5b573602cb734acf915a285fbd5fb81bd3f9a204f4e\"],\"controller-recovery-r1/report.json\":[33324,\"2b1e0a5d973108504c460e827fc0d61429a5595c75475403f7e480636c756385\"],\"controller-recovery-r1/known-job-file-inventory.json\":[6060,\"c016819758018f1a73caa3f70186cc010e870943bf0dc2d155bd738b4603c562\"],\"repo/compatibility/native-linux-cmdline-helpers-v1-linux-source-lock.json\":[7273,\"83cbd0fab3edd162b9f3fb40c8774fb935833b75f28fc7dc37be15324feb6b83\"],\"native-r1/report.json\":[403056,\"09b0e36f5c779b61fc6448da84b79a004bdc95c79b137eb59d4aed7467958472\"],\"producer-replay-r1/report.json\":[268639,\"18e29e4869523824456cfc4111ad8ec1ec20162088142341bdd28d8e1ee2092f\"],\"root-replay-r1/report.json\":[268635,\"a838acc0e97f3790c81d4e71a8804e60605a25e33d5519a8680edfd620805e58\"],\"terminal-provenance/root-build-native-public-replay-r1.json\":[760236,\"96f9ce878f7f67e47a6824d6965e16b8b0e4b30053f60221012174cf85b316ee\"]}")
EXPECTED_JOBS=json.loads("{\"1a2c32fd355-49c7-1928a\":0,\"1a2c331e4fb-49c7-192b9\":0,\"1a2c3443b70-49c7-194ce\":0,\"1a2c3491656-49c7-1958e\":0,\"1a2c3519940-49c7-196ec\":0,\"1a2c3533207-49c7-19721\":1,\"1a2c355656b-49c7-19774\":0,\"1a2c35d522d-49c7-198ac\":0,\"1a2c35e2f37-49c7-198d1\":0,\"1a2c36520ab-49c7-199be\":0,\"1a2c36c7b8a-49c7-19a71\":0,\"1a2c36e7222-49c7-19abc\":0,\"1a2c3714177-49c7-19b45\":0,\"1a2c37913fd-49c7-19c64\":0,\"1a2c3838a50-49c7-19d87\":0,\"1a2c38619ad-49c7-19dce\":0,\"1a2c387abdc-49c7-19df9\":0,\"1a2c388b463-49c7-19e0e\":0,\"1a2c389dbb7-49c7-19e30\":0,\"1a2c389ecf9-49c7-19e32\":0,\"1a2c389f190-49c7-19e33\":0,\"1a2c38ed866-49c7-19ec5\":0,\"1a2c3907852-49c7-19ef9\":0,\"1a2c393aa0a-49c7-19f59\":0,\"1a2c39f4250-49c7-1a06d\":0,\"1a2c3ac502f-49c7-1a22d\":0,\"1a2c3adf79a-49c7-1a264\":0,\"1a2c3afe4e4-49c7-1a2a5\":0,\"1a2c3b00e2f-49c7-1a2ab\":0}")
EXPECTED_PROCESS_DOCUMENTS=json.loads("[\"C-source-publication-r1/root-publication-acquisition-r1.json\",\"C-source-publication-r1/terminal-provenance/api-receipt-writer-0-r1.json\",\"C-source-publication-r1/terminal-provenance/api-receipt-writer-1-r1.json\",\"C-source-publication-r1/terminal-provenance/api-receipt-writer-2-r1.json\",\"C-source-publication-r1/terminal-provenance/candidate-readback-r1.json\",\"controller-recovery-r1/known-job-read-acquisition-r1.json\",\"controller-recovery-r1/terminal-acquisition-r1.json\",\"independent-evaluator-review-r1/launch-acquisition-r1.json\",\"independent-evaluator-review-r1/terminal-acquisition-r1.json\",\"independent-native-harness-review-r1/read-acquisition-r1.json\",\"independent-native-harness-review-r1/terminal-acquisition-r1.json\",\"independent-source-review-r1/output-readback-acquisition-r1.json\",\"independent-source-review-r1/read-preservation-acquisition-r1.json\",\"independent-source-review-r1/terminal-acquisition-r1.json\",\"native-harness-preparation-r1/source-terminal-acquisition-r1.json\",\"native-harness-preparation-r1/synthetic-terminal-acquisition-r1.json\",\"preparation-r1/frozen-audit/original-writer-acquisition.json\",\"preparation-r1/source-acquisition.json\",\"producer-replay-r1/terminal-acquisition.json\",\"source-publication-r1/root-publication-acquisition-r1.json\",\"terminal-provenance/author-source-r2.json\",\"terminal-provenance/case-model-preflight-r1.json\",\"terminal-provenance/docs-source-freeze-r1.json\",\"terminal-provenance/host-reference-preparation-r1.json\",\"terminal-provenance/memory-harness-source-r1.json\",\"terminal-provenance/reader-harness-source-r1.json\",\"terminal-provenance/root-C-source-review-writer-r1.json\",\"terminal-provenance/root-build-native-public-replay-r1.json\",\"terminal-provenance/source-eval-r1.json\"]")
EXPECTED_NEGATIVE_DOCUMENTS=json.loads("[\"harness-synthetic-preflight-r1/synthetic-malformed-controls.json\",\"producer-replay-r1/malformed-record-controls.json\",\"root-replay-r1/malformed-record-controls.json\"]")
EXPECTED_OPAQUE_DOCUMENTS=json.loads("[\"host-reference-preparation-r1/parent-host-lock.json\",\"host-reference-preparation-r1/parent-source-lock.json\",\"retainer-preparation-r1/retained-original-donors/uuid-build-report.json\"]")
PRIMARY_JOBS=("1a2c39f4250-49c7-1a06d","1a2c3adf79a-49c7-1a264","1a2c3afe4e4-49c7-1a2a5","1a2c3b00e2f-49c7-1a2ab")
RECOVERED_JOBS=("1a2c33ba5f5-49c7-193e7","1a2c3443b70-49c7-194ce","1a2c3491656-49c7-1958e","1a2c3508ab0-49c7-196b4","1a2c3519940-49c7-196ec")
PARSE="native_linux_parse_option_str_v1"
NEXT="native_linux_next_arg_v1"
EXPORTS={PARSE:{"effects":10,"parameters":[6,6]},NEXT:{"effects":14,"parameters":[7,7]}}
ORACLE_MAP={PARSE:"reference_linux_parse_option_str_v1",NEXT:"reference_linux_next_arg_v1"}
GETTER="reference_linux_cmdline_helpers_observations_v1"
BAD_SHAPE=(1<<64)-256
MASK64=(1<<64)-1
CASE_FIELDS=("id","family","export","first_hex","second_hex","first_offset","second_offset","first_length","second_length")
VARIANT_SOURCES={"correct":"9ac0bcb2e484164bc3229511c7eaf9cf06e0a1d97ddd2546edb61c1dd2f8c328",
"prefix-boundary-dropped":"8110a69f9b11983560a33848a9790b950ebb734bf35b85b1949c83fcb3c86fa2",
"nbsp-not-space":"df19da17f0729314b10e93f674224233802b8305da958f99f1998f7aa6db433f",
"closing-quote-retained":"59fed5ece9396710a689ade886a231ae53b008fcd4614f1ebe9d424734a6db38"}
EXPECTED_NATIVE_COUNTS=json.loads("{\"ordinary_calls\":5264,\"geometry_calls\":128,\"reuse_calls\":13,\"original_sequence_calls\":7,\"extra_reuse_calls\":6,\"protected_calls\":43,\"subject_calls\":5448,\"incorrect_variant_calls\":3,\"total_hia_calls\":5451,\"linux_wrapper_calls\":5451,\"linux_getter_calls\":5451,\"linux_original_algorithm_entries\":5312,\"fixed_zero_upper_word_sum\":0,\"actual_native_entry_calls\":16353,\"actual_call_events\":32706,\"between_call_update_events\":4,\"independent_guarded_allocations\":21772}")
EXPECTED_PHASES=json.loads("{\"geometry-HIA\":128,\"geometry-getter\":128,\"geometry-wrapper\":128,\"incorrect-HIA\":3,\"incorrect-getter\":3,\"incorrect-wrapper\":3,\"ordinary-HIA\":5264,\"ordinary-getter\":5264,\"ordinary-wrapper\":5264,\"protected-HIA\":43,\"protected-getter\":43,\"protected-wrapper\":43,\"reuse-HIA\":13,\"reuse-getter\":13,\"reuse-wrapper\":13}")
EXPECTED_NATIVE_SCOPE=json.loads("{\"absent_value_is_U64MAX\":true,\"accepted_owned_view_lengths_fully_resident\":true,\"actual_C_dependency_files\":30,\"allocation_extra_alignment_bytes\":7,\"caller_input_update_events\":4,\"compiled_original_regions\":[\"simple_strntoull\",\"simple_strtoull\",\"simple_strtoul\",\"simple_strtol\",\"strncmp\",\"strlen\",\"skip_spaces\"],\"compiled_whole_original_units\":[\"lib/cmdline.c\",\"lib/kstrtox.c\",\"lib/ctype.c\"],\"complete_enclosing_roots_observed\":true,\"complete_raw_u64_view_lengths_retained\":true,\"complete_region_parent_originals_retained\":true,\"counter_thread_safety_claimed\":false,\"default_runtime_adopted\":false,\"extra_same_allocation_calls\":6,\"extra_same_allocation_sequences\":2,\"full_linux_acceptance\":\"HOLD\",\"generic_strlen_strncmp_selected\":true,\"guard_minimum_bytes_per_side\":32,\"guarded_live_disjoint_roots\":true,\"guest_calls\":0,\"ignored_input_suffix_preserved\":true,\"independent_model_ordered_stores_are_not_native_store_trace\":true,\"intermediate_machine_memory_writes_observed\":false,\"kernel_warning_output_integrated\":false,\"logical_parameters\":{\"native_linux_next_arg_v1\":[7,7],\"native_linux_parse_option_str_v1\":[6,6]},\"main_prose_is_runtime_input\":false,\"metadata_suffix_preserved\":true,\"next_argument_length_minimum\":1,\"next_both_roots_exclusive_mutable\":true,\"next_result_length_minimum\":16,\"ordinary_allocations_per_triplet\":{\"native_linux_next_arg_v1\":4,\"native_linux_parse_option_str_v1\":4},\"ordinary_catalog_preserved_without_deduplication\":true,\"original_C_userspace_only\":true,\"original_KUnit_groups\":3,\"original_KUnit_sequences_are_data\":true,\"original_KUnit_sequential_calls\":7,\"original_consumer_executed\":false,\"original_entry_admission\":\"Full shape then bounded first NUL in first view, and also second view for parse.\",\"original_kernel_tests_executed\":false,\"original_next_arg_mutates_actual_caller_root\":true,\"original_pointer_offsets_computed_after_call\":true,\"original_random_generator_calls\":0,\"parse_both_roots_readonly\":true,\"parse_view_length_minimum\":1,\"physical_argument_words\":{\"native_linux_next_arg_v1\":4,\"native_linux_parse_option_str_v1\":4},\"physical_memory_operations\":false,\"present_empty_value_has_actual_offset\":true,\"protected_boundary_campaign\":\"ordinary host mappings in isolated fork children\",\"protected_inaccessible_cases\":\"Explicit raw-ABI access-order probes; inaccessible guard bytes are not claimed observed.\",\"requested_actual_ABI_alignments\":[0,1,2,3,4,5,6,7],\"serial_wrapper_getter_pairing\":true,\"strict_two_NUL_admission_for_parse\":true,\"upper_word_is_fixed_zero\":true,\"view_length_maximum\":4096,\"view_offsets_distinct_from_root_geometry\":true,\"warning_request_counter_present\":false,\"whole_string_helpers_translation_unit_compiled\":false,\"whole_string_translation_unit_compiled\":false,\"whole_vsprintf_translation_unit_compiled\":false,\"wrapper_entry_counter_observed\":true}")
CURRENT_READER_PIN=(37662,"a70a9f942c9373aae7c339bed1fd104089bd5d6910f65581dae7b4fe3bf01852")
NATIVE_SOURCE_FILES=("tests/test_linux_cmdline_helpers_v1_native.py",
"tests/linux_cmdline_helpers_v1_memory.py","tests/replay_linux_cmdline_helpers_v1.py","tools/linux_cmdline_helpers_v1.mk")
TEXT_ARTIFACTS={"manifest.json","archive-parts.json","native-report.json","saved-replay-report.json",
"process-observations.json","terminal-statuses.json","summary.json","README.md"}


def execution_guard(event, arguments):
    if event == "subprocess.Popen" or event.startswith("os.exec") or event.startswith("os.spawn") or event in (
        "os.posix_spawn", "os.system", "os.fork", "os.forkpty", "ctypes.dlopen",
        "ctypes.dlsym", "ctypes.call_function", "ctypes.call_method", "socket.connect"):
        raise PermissionError("This retainer only reads and writes data: " + event)

sys.addaudithook(execution_guard)


def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def dumps(value):return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
def strict(raw):
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise ValueError("Duplicate key")
            value[key]=item
        return value
    def invalid(value):raise ValueError("Nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def raw_regular(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError("Expected ordinary independently owned file: "+str(path))
    raw=path.read_bytes()
    after=path.lstat()
    if (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
        raise ValueError("File changed while reading: "+str(path))
    return raw
def identity(path):
    raw=raw_regular(path)
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git(raw))
def save(path,raw):
    require(WRITE_ROOT is not None,"Data-write root has not been established")
    path=canonical(str(path))
    allowed_path(path,(WRITE_ROOT,))
    path.parent.mkdir(parents=True,exist_ok=True)
    allowed_path(path,(WRITE_ROOT,))
    with path.open("xb") as stream:stream.write(raw)

def canonical(name):
    if type(name) is not str or not name.startswith("/") or name=="/" or "\0" in name:
        raise ValueError("Expected canonical absolute path")
    if any(part in ("",".","..") for part in name[1:].split("/")) or str(Path(name))!=name:
        raise ValueError("Noncanonical path component")
    return Path(name)
def require(value,message):
    if not value:raise ValueError(message)
def allowed_path(path,roots):
    canonical(str(path))
    require(path==path.resolve(),"Symlink in retained path")
    require(any(path.is_relative_to(root) for root in roots),"Path outside explicit evidence roots: "+str(path))
def verify_tar_bytes(raw,original):
    objects=None;manifest=None;seen=set();total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as archive:
        for index,member in enumerate(archive):
            require(member.type==tarfile.REGTYPE and member.isfile() and not member.pax_headers,
                    "Nonordinary archive member")
            require(member.name not in seen and member.uid==0 and member.gid==0 and
                    member.mtime==0 and member.mode==0o644,"Archive metadata differs")
            seen.add(member.name)
            if index==0:
                require(member.name=="manifest.json" and 0<member.size<=64*1024*1024,"Invalid first manifest")
                manifest=strict(archive.extractfile(member).read())
                require(manifest["schema"]==SCHEMA,"Wrong archive schema")
                roots=[canonical(name) for name in manifest["owned_roots"]]
                canonical(manifest["original_work_root"]);canonical(manifest["original_repository_root"])
                require(roots and len(set(roots))==len(roots),"Invalid owned roots")
                objects={}
                for name,row in manifest["files"].items():
                    p=canonical(name)
                    require(any(p.is_relative_to(root) for root in roots),"Logical file escapes roots")
                    require(set(row)=={"bytes","sha256","git_blob","object"} and
                            type(row["bytes"]) is int and row["bytes"]>=0,"Invalid file record")
                    require(re.fullmatch("[0-9a-f]{64}",row["sha256"]) and
                            re.fullmatch("[0-9a-f]{40}",row["git_blob"]),"Invalid file identities")
                    require(row["object"]=="objects/"+row["sha256"],"Wrong object name")
                    if row["object"] in objects:require(objects[row["object"]]==row,"Inconsistent shared payload")
                    objects[row["object"]]=row
                for name,row in manifest["system_prerequisites"].items():
                    require(canonical(name).is_relative_to(Path("/usr")) and row["path"]==name and
                            type(row["bytes"]) is int and row["bytes"]>=0 and
                            re.fullmatch("[0-9a-f]{64}",row["sha256"]),"Invalid system prerequisite")
                continue
            require(member.name in objects,"Unexpected archive object")
            row=objects[member.name];require(member.size==row["bytes"],"Wrong member size")
            stream=archive.extractfile(member);h=hashlib.sha256()
            g=hashlib.sha1(b"blob "+str(member.size).encode()+b"\0");size=0
            while True:
                chunk=stream.read(1024*1024)
                if not chunk:break
                h.update(chunk);g.update(chunk);size+=len(chunk)
            require(size==member.size and h.hexdigest()==row["sha256"] and
                    g.hexdigest()==row["git_blob"],"Payload identity differs")
            total+=size
    require(manifest is not None and seen=={"manifest.json",*objects},"Incomplete member set")
    return dict(schema=SCHEMA,status="PASS",archive=original,
                logical_files=len(manifest["files"]),unique_objects=len(objects),
                logical_bytes=sum(row["bytes"] for row in manifest["files"].values()),
                unique_bytes=total,all_members_read=True,extracted_files=0,
                new_target_calls=0,new_compiler_calls=0,qualification=manifest["qualification"])


def archive_identity(raw):
    return {"logical_name":"evidence.tar.xz","bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw)}

def verify_archive(path,expected_sha256=None):
    path=canonical(str(Path(path).absolute()))
    raw=raw_regular(path);source=identity(path)
    if path.name=="archive-parts.json":
        descriptor=strict(raw)
        require(set(descriptor)=={"schema","archive","part_bytes","parts","part_count","reassembly"},
                "Unexpected archive descriptor fields")
        require(descriptor["schema"]==PART_SCHEMA and descriptor["part_bytes"]==PART_BYTES and
                descriptor["reassembly"]=="Concatenate parts in index order without modifying any byte.",
                "Wrong archive part format")
        original=descriptor["archive"]
        require(set(original)=={"logical_name","bytes","sha256","git_blob"} and
                original["logical_name"]=="evidence.tar.xz" and type(original["bytes"]) is int and
                0<original["bytes"]<=512*1024*1024 and re.fullmatch("[0-9a-f]{64}",original["sha256"]) and
                re.fullmatch("[0-9a-f]{40}",original["git_blob"]),"Invalid complete archive identity")
        parts=descriptor["parts"]
        require(type(parts) is list and type(descriptor["part_count"]) is int and descriptor["part_count"]==len(parts)==
                (original["bytes"]+PART_BYTES-1)//PART_BYTES,"Wrong archive part count")
        chunks=[];offset=0;part_identities=[]
        for index,row in enumerate(parts):
            require(set(row)=={"index","name","offset","bytes","sha256","git_blob"} and
                    type(row["index"]) is int and row["index"]==index and row["name"]=="evidence.tar.xz.part-%04d"%index and
                    type(row["offset"]) is int and row["offset"]==offset and type(row["bytes"]) is int and
                    row["bytes"]==min(PART_BYTES,original["bytes"]-offset),
                    "Noncanonical archive part order, path or extent")
            target=path.parent/row["name"];allowed_path(target,(path.parent,))
            chunk=raw_regular(target);match_identity(chunk,row,str(target))
            chunks.append(chunk);part_identities.append(identity(target));offset+=len(chunk)
        assembled=b"".join(chunks)
        equal(archive_identity(assembled),original,"Complete reassembled archive differs")
        require(raw_regular(path)==raw,"Archive descriptor changed during reading")
        for row in part_identities:match_identity(raw_regular(Path(row["path"])),row,row["path"])
    else:
        original=archive_identity(raw);assembled=raw;part_identities=[]
        require(len(raw)<=512*1024*1024,"Archive exceeds this bounded reader's format limit")
    if expected_sha256 is not None:require(original["sha256"]==expected_sha256,"Archive SHA differs")
    result=verify_tar_bytes(assembled,original)
    require(identity(path)==source,"Archive source changed during complete member reading")
    result.update(archive_source=source,archive_parts=part_identities,all_parts_read=True)
    return result


def equal(actual,expected,message):
    require(dumps(actual)==dumps(expected),message)

def pinned(work,name,pins):
    raw=raw_regular(work/name);size,digest=pins[name]
    require(len(raw)==size and sha(raw)==digest,"Pinned observation differs: "+name)
    return strict(raw)

def nested_objects(value):
    result=[];seen=set();texts=set()
    def visit(item,depth):
        if depth>40:raise ValueError("Excessively nested process receipt")
        if isinstance(item,str):
            if item in texts or not item.lstrip().startswith(("{","[")):return
            texts.add(item)
            try:decoded=strict(item)
            except (ValueError,TypeError):return
            visit(decoded,depth+1)
        elif isinstance(item,dict):
            if id(item) in seen:return
            seen.add(id(item));result.append(item)
            for child in item.values():visit(child,depth+1)
        elif isinstance(item,list):
            for child in item:visit(child,depth+1)
    visit(value,0);return result

def assemble_process_channel(reads,channel,size):
    require(type(size) is int and size>=0,"Invalid complete original log size")
    chunks=[]
    for read in reads:
        row=read[channel]
        require(type(row.get("offset")) is int and type(row.get("size")) is int and
                type(row.get("next_offset")) is int and type(row.get("eof")) is bool,
                "Invalid original stream coordinates")
        raw=bytes.fromhex(row["bytes_hex"])
        require(0<=row["offset"]<=row["next_offset"]<=size and
                row["size"]==size and len(raw)==row["next_offset"]-row["offset"] and
                raw.decode("utf-8")==row["text"],
                "Original stream bytes or coordinates differ")
        require(not row["eof"] or row["next_offset"]==size,
                "Original EOF conflicts with complete terminal size")
        chunks.append((row["offset"],raw,row["eof"]))
    require(chunks,"Missing original process stream")
    merged=bytearray()
    for offset,raw,eof in sorted(chunks,key=lambda row:(row[0],-len(row[1]))):
        require(offset<=len(merged),"Gap in original process stream")
        overlap=min(len(raw),len(merged)-offset)
        require(bytes(merged[offset:offset+overlap])==raw[:overlap],
                "Conflicting overlap in original process stream")
        merged.extend(raw[overlap:])
    raw=bytes(merged)
    require(len(raw)==size and any(eof for _,_,eof in chunks),
            "Incomplete original process stream")
    return {"bytes":size,"sha256":sha(raw),"bytes_hex":raw.hex(),"text":raw.decode("utf-8"),
            "assembly":"Contiguous identical-overlap union of original bounded tool reads.",
            "original_read_count":len(chunks)}

def process_bindings(documents,expected_jobs):
    observed=[]
    for document in documents.values():observed.extend(nested_objects(document))
    starts={};statuses={};streams={}
    for row in observed:
        if isinstance(row.get("job"),dict) and isinstance(row["job"].get("id"),str):
            starts.setdefault(row["job"]["id"],[]).append(row)
        job=row.get("job_id")
        if not isinstance(job,str):continue
        if {"exit_code","output_complete","log_bytes"}<=set(row):
            statuses.setdefault(job,[]).append(row)
        if {"stdout","stderr"}<=set(row) and all(isinstance(row[k],dict) for k in ("stdout","stderr")):
            streams.setdefault(job,[]).append(row)
    verified={}
    for job,exit_code in expected_jobs.items():
        launch=[row for row in starts.get(job,[]) if row["job"].get("launch_state")=="launched"]
        final=[row for row in statuses.get(job,[])
               if row.get("output_complete") is True and row.get("exit_code")==exit_code
               and row.get("timed_out") is False
               and all(row["log_bytes"][channel]["seen"]==row["log_bytes"][channel]["stored"]
                       and row["log_synced"][channel] is True
                       and row["log_truncated"][channel] is False
                       and row["log_errors"][channel] is None
                       for channel in ("stdout","stderr"))]
        require(launch and final,"Missing complete required process: "+job)
        status=final[-1];reads=streams.get(job,[])
        require(reads,"Missing original stdout/stderr reads: "+job)
        assembled={channel:assemble_process_channel(reads,channel,status["log_bytes"][channel]["stored"])
                   for channel in ("stdout","stderr")}
        verified[job]={"start":launch[-1],"status":status,"original_output_reads":reads,
                       "verified_stream_assembly":assembled,"expected_exit_code":exit_code}
    all_final={}
    for job,rows in statuses.items():
        complete=[row for row in rows if row.get("output_complete") is True and type(row.get("exit_code")) is int]
        if complete:all_final[job]=complete[-1]
    return {"schema":"heptakernel.cmdline-helpers-original-preparation-observations.v1",
            "verified_required_processes":verified,"observed_complete_terminal_statuses":all_final,
            "preserved_prior_nonzero_processes":{k:v for k,v in all_final.items() if v["exit_code"]!=0},
            "launches_without_complete_terminal_in_selected_documents":sorted(set(starts)-set(all_final)),
            "new_target_calls":0,"new_compiler_calls":0,
            "scope":"Original immutable process observations; prior failures are retained and are not relabeled as successes."}



def pointer_part(value):
    return value.replace("~","~0").replace("/","~1")
def pointer_value(document,pointer):
    require(pointer.startswith("/"),"A fixed nonempty JSON pointer is required")
    current=document
    for part in pointer[1:].split("/"):
        part=part.replace("~1","/").replace("~0","~")
        if isinstance(current,list):
            require(re.fullmatch("0|[1-9][0-9]*",part),"Invalid fixed list index")
            current=current[int(part)]
        else:
            require(isinstance(current,dict) and part in current,"Missing fixed schema field")
            current=current[part]
    return current
def relative_name(value):
    require(type(value) is str and value and not value.startswith("/") and
            all(p not in ("",".","..") for p in value.split("/")) and
            str(Path(value))==value,"Noncanonical relative inventory name")
    return value


def exact_u64(value, label):
    require(type(value) is int and 0 <= value < 1 << 64, "Invalid exact u64: " + label)
    return value

def bytes_hex(value):
    require(type(value) is str and len(value) % 2 == 0 and
            re.fullmatch("[0-9a-f]*", value) is not None, "Noncanonical byte string")
    return bytes.fromhex(value)

def match_identity(raw, expected, label):
    require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"],
            "Frozen bytes differ: " + label)
    for key in ("git_blob", "computed_git_blob"):
        if key in expected:
            require(git(raw) == expected[key], "Frozen Git identity differs: " + label)

def fixed_json(work, name, inventory):
    relative_name(name)
    require(name in inventory, "Unlisted original report: " + name)
    raw = raw_regular(work / name)
    match_identity(raw, inventory[name], name)
    return strict(raw)

def file_identity_fields(value):
    return (isinstance(value, dict) and {"bytes", "sha256"} <= set(value)
            and ("path" in value or "local_path" in value))

def identities_in_document(value, pointer=""):
    if isinstance(value, dict):
        if file_identity_fields(value):
            yield pointer, value
        for name, child in value.items():
            yield from identities_in_document(child, pointer + "/" + pointer_part(name))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from identities_in_document(child, pointer + "/" + str(index))

class Collector:
    def __init__(self,work):
        self.work=canonical(str(work));self.repo=work/"repo"
        self.roots=(work,work.parent/"toolchains-v2/profiles/core",
                    work.parent/"toolchains-v2/profiles/disjoint")
        self.files={};self.system={};self.objects={};self.relative={};self.historical={}
        self.reference_count=0
    def add(self,path,expected=None):
        path=canonical(str(path))
        if path.is_relative_to(Path("/usr")):
            raw=path.read_bytes()
            row={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
            if expected is not None:match_identity(raw,expected,str(path))
            if str(path) in self.system:equal(self.system[str(path)],row,"System prerequisite drift")
            self.system[str(path)]=row
            return raw
        allowed_path(path,self.roots);raw=raw_regular(path)
        if expected is not None:match_identity(raw,expected,str(path))
        row={"bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw),"object":"objects/"+sha(raw)}
        if str(path) in self.files:equal(self.files[str(path)],row,"Owned bytes changed during retention")
        self.files[str(path)]=row
        if row["sha256"] in self.objects:
            require(raw_regular(self.objects[row["sha256"]])==raw,"Payload identity collision")
        else:self.objects[row["sha256"]]=path
        return raw
    def walk_absolute(self,document,value):
        for pointer,row in identities_in_document(value):
            require(type(row.get("path")) is str and row["path"].startswith("/"),
                    "Unbound nested identity "+document+":"+pointer)
            self.add(row["path"],row)
    def bind_catalog(self,reports,catalog):
        require(catalog["unresolved"]==[] and len(catalog["identity_references"])==10052,
                "Frozen exact-reference catalog is incomplete")
        expected={(r["document"],r["pointer"]):r for r in catalog["identity_references"]}
        require(len(expected)==10052,"Duplicate catalog document/pointer")
        observed={(document,pointer):row for document,value in reports.items()
                  for pointer,row in identities_in_document(value)}
        require(set(observed)==set(expected),"Original identity field locations changed")
        counts=collections.Counter()
        for key,original in observed.items():
            row=expected[key];equal(row["record"],original,"Original identity field changed")
            require(row["original_path_preserved"] is True,"Original path was rewritten")
            target=canonical(row["target"]["path"])
            raw=self.add(target,row["target"]);match_identity(raw,original,key[0]+":"+key[1])
            kind=row["resolution"]
            require(kind in ("exact-declared-or-document-relative","exact-retained-historical-payload"),
                    "Unreviewed identity resolution")
            counts[kind]+=1
            binding={"source_document":identity(self.work/key[0]),"json_pointer":key[1],
                     "original_record":original,"retained_target":row["target"],
                     "resolution":"Exact SHA-pinned catalog document/pointer/target; no live fallback.",
                     "original_path_field_rewritten":False}
            if kind=="exact-retained-historical-payload":
                self.historical[key[0]+":"+key[1]]=binding
            elif original.get("path")!=str(target):
                self.relative[key[0]+":"+key[1]]=binding
            self.reference_count+=1
        equal(dict(counts),{"exact-declared-or-document-relative":9931,
                           "exact-retained-historical-payload":121},"Reference kind counts differ")
        require(len(self.historical)==121 and self.reference_count==10052,
                "Not every fixed identity field was bound")

def elf_text(raw):
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and len(raw) >= 64,
            "Expected ordinary little-endian ELF64 artifact")
    machine = struct.unpack_from("<H", raw, 18)[0]
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    entsize, count, strings = struct.unpack_from("<HHH", raw, 58)
    require(machine == 62 and entsize == 64 and 0 < count < 65535
            and 0 <= strings < count and shoff + count * entsize <= len(raw),
            "Invalid retained ELF section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * entsize)
                for i in range(count)]
    string = sections[strings]
    require(string[4] + string[5] <= len(raw), "Invalid ELF string table")
    names = raw[string[4]:string[4] + string[5]]
    matches = []
    for section in sections:
        nameoff = section[0]
        require(nameoff < len(names), "Invalid section name offset")
        end = names.find(b"\0", nameoff)
        require(end >= nameoff, "Missing ELF section-name terminator")
        if names[nameoff:end] == b".text":
            require(section[4] + section[5] <= len(raw), "Truncated ELF text")
            matches.append((section[3], raw[section[4]:section[4] + section[5]]))
    require(len(matches) == 1, "Expected exactly one retained text section")
    return matches[0]

def verify_loaded(collection, row):
    library = collection.add(row["library"]["path"], row["library"])
    before = collection.add(row["before"]["path"], row["before"])
    after = collection.add(row["after"]["path"], row["after"])
    address, text = elf_text(library)
    require(before == after == text, "Saved loaded text differs from complete ELF bytes")
    exact_u64(row["load_address"], "recorded historical load address")
    return {"library": row["library"], "section_address": address,
            "text_bytes": len(text), "text_sha256": sha(text),
            "new_library_loads": 0}

def json_lines(collection, row):
    raw = collection.add(row["path"], row)
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as stream:
        for line in stream:
            require(line.endswith(b"\n") and line.strip(), "Incomplete or empty saved JSONL row")
            yield strict(line)

def counted_json_lines(collection, row):
    count = 0
    for _ in json_lines(collection, row):
        count += 1
    return count





def case_roots(case):
    require(case["export"] in EXPORTS,"Unknown saved export")
    roots={k:bytes_hex(case[k+"_hex"]) for k in ("first","second")}
    for k,data in roots.items():
        exact_u64(case[k+"_length"],"full "+k+" view length")
        require(type(case[k+"_offset"]) is int and 0<=case[k+"_offset"]<=len(data),
                "View offset outside enclosing root")
    return roots

def admission(case):
    roots=case_roots(case)
    if not (1<=case["first_length"]<=4096 and
            (1 if case["export"]==PARSE else 16)<=case["second_length"]<=4096):
        return False,"refused-shape"
    for k,data in roots.items():
        require(case[k+"_offset"]+case[k+"_length"]<=len(data),
                "Shape-admitted view is not fully resident")
    first=roots["first"][case["first_offset"]:case["first_offset"]+case["first_length"]]
    if b"\0" not in first:return False,"refused-first-NUL"
    if case["export"]==PARSE:
        second=roots["second"][case["second_offset"]:case["second_offset"]+case["second_length"]]
        if b"\0" not in second:return False,"refused-second-NUL"
        return True,"admitted-parse"
    return True,"admitted-next"

def guard_pattern(role,side,size):
    require(role in ("hia-first","hia-second","linux-first","linux-second") and
            side in ("left","right") and 32<=size<=39,"Invalid saved guard shape")
    seed=hashlib.sha256(("cmdline_helpers-v1/"+role+"/"+side).encode("ascii")).digest()
    return (seed*2)[:size]

def physical_arguments(case,before):
    args=[before["first"]["root_address"]+case["first_offset"],case["first_length"],
          before["second"]["root_address"]+case["second_offset"],case["second_length"]]
    for value in args:exact_u64(value,"complete physical ABI argument")
    return args

def record_memory(target,case,side,protected=False,buffer_index=None):
    memory=target["buffers"];require(set(memory)=={"before","after"},"Incomplete complete-root observation")
    before,after=memory["before"],memory["after"]
    require(set(before)==set(after)=={"first","second"},"Saved enclosing roots differ")
    roots=case_roots(case);spans=[]
    for k,initial in roots.items():
        old,new=before[k],after[k];final=bytes_hex(target[k+"_after_hex"])
        require(len(initial)==len(final)==old["root_bytes"],"Enclosing root extent differs")
        equal({n:v for n,v in old.items() if n!="bytes_hex"},
              {n:v for n,v in new.items() if n!="bytes_hex"},"Root geometry changed during original call")
        a,b=bytes_hex(old["bytes_hex"]),bytes_hex(new["bytes_hex"])
        offset=old["root_offset"];require(type(offset) is int and 0<=offset<=len(a) and
            offset+len(initial)<=len(a)==len(b),"Root lies outside complete allocation observation")
        require(a[offset:offset+len(initial)]==initial and b[offset:offset+len(final)]==final and
            a[:offset]==b[:offset] and a[offset+len(initial):]==b[offset+len(final):],
            "Saved full root or surrounding bytes differ")
        require(old["role"]==side+"-"+k,"Wrong recorded allocation role")
        exact_u64(old["root_address"],"saved root address")
        if protected:
            require(old["page_bytes"]==old["observed_page_bytes"]==4096 and
                old["mapping_bytes"]==12288 and len(a)==4096 and
                old["observed_page_address"]==old["mapping_address"]+4096 and
                old["root_address"]==old["observed_page_address"]+offset and
                old["root_alignment"]==old["root_address"]%8 and
                offset==4096-len(initial) and old["inaccessible_guard_pages_observed"] is False,
                "Protected mapping geometry differs")
            seed=hashlib.sha256(("cmdline-helpers-v1/protected/"+old["role"]).encode("ascii")).digest()
            require(a[:offset]==(seed*128)[:offset],"Protected accessible prefix pattern differs")
            spans.append((old["mapping_address"],old["mapping_address"]+12288))
        else:
            exact_u64(old["address"],"allocation base")
            require(old["allocation_bytes"]==len(a)==len(initial)+71 and
                old["root_address"]==old["address"]+offset and
                old["alignment"]==old["root_address"]%8 and 32<=offset<=39,
                "Ordinary allocation geometry differs")
            require(a[:offset]==guard_pattern(old["role"],"left",offset) and
                a[offset+len(initial):]==guard_pattern(old["role"],"right",len(a)-offset-len(initial)),
                "Complete saved canaries differ")
            spans.append((old["address"],old["address"]+len(a)))
    args=physical_arguments(case,before)
    if protected:equal(target["arguments"],args,"Protected raw arguments differ")
    elif buffer_index is not None:
        equal([args[0]%8,args[2]%8],[buffer_index%8,(buffer_index//8)%8],
              "Actual ABI-pointer alignments differ from the frozen schedule")
    return spans

def event_pair(events,phase,index,entry,arguments,result,before=None,after=None):
    expected={"event":"attempt","phase":phase,"index":index,"entry":entry,
              "arguments":arguments,"buffers":before}
    equal(next(events,None),expected,"Missing or reordered original attempt")
    expected.update(event="return",buffers=after,result=result)
    equal(next(events,None),expected,"Missing or reordered original return")

def triplet_events(events,phase,index,record,protected=False):
    for side,suffix,entry in (("hia","HIA",record["export"]),
        ("linux","wrapper",ORACLE_MAP[record["export"]])):
        target=record[side]
        args=target["arguments"] if protected else physical_arguments(record,target["buffers"]["before"])
        event_pair(events,phase+"-"+suffix,index,entry,args,target["result"],
                   target["buffers"]["before"],target["buffers"]["after"])
    event_pair(events,phase+"-getter",index,GETTER,[],record["linux"]["observations"])

def observed_record(record,index,incorrect=None,protected=False,buffer_index=None):
    require(type(record["index"]) is int and record["index"]==index,"Saved call order differs")
    roots=case_roots(record);admitted,label=admission(record);model=record["model"]
    require(type(model["original_entries"]) is int and model["original_entries"]==int(admitted),
            "Original admission differs from full u64 lengths, enclosing views and NUL order")
    if not protected:require(record["classification"]==label,"Saved classification differs")
    exact_u64(model["return_code"],"saved independent return")
    for k,initial in roots.items():
        final=bytes_hex(model[k+"_after_hex"]);require(len(final)==len(initial),"Model root extent differs")
    if not admitted:
        require(model["return_code"]==BAD_SHAPE and
            all(model[k+"_after_hex"]==record[k+"_hex"] for k in roots),"Refused call changed root or return")
    elif record["export"]==PARSE:
        require(model["return_code"] in (0,1) and all(model[k+"_after_hex"]==record[k+"_hex"] for k in roots),
                "Readonly parse result or roots differ")
    else:
        first=roots["first"];start=record["first_offset"];nul=first.index(0,start,start+record["first_length"])
        final=bytes_hex(model["first_after_hex"]);out=record["second_offset"];meta=bytes_hex(model["second_after_hex"])
        require(model["return_code"]<=nul-start and final[:start]==first[:start] and final[nul+1:]==first[nul+1:],
                "next_arg cursor or input mutation footprint differs")
        require(meta[:out]==roots["second"][:out] and meta[out+16:]==roots["second"][out+16:],
                "Metadata prefix/suffix changed")
        parameter=int.from_bytes(meta[out:out+8],"little");value=int.from_bytes(meta[out+8:out+16],"little")
        require(parameter<=nul-start and (value==MASK64 or value<=nul-start),"Published pointer offsets differ")
    for side in ("hia","linux"):
        target=record[side];exact_u64(target["result"],"saved target return")
        expected={"return_code":model["return_code"],"first_after_hex":model["first_after_hex"],
                  "second_after_hex":model["second_after_hex"]}
        if incorrect and side=="hia":
            expected={k:incorrect["wrong_"+k] for k in expected}
        require(target["result"]==expected["return_code"] and
                all(target[k+"_after_hex"]==expected[k+"_after_hex"] for k in roots),
                "Saved actual roots/return differ from the pinned expectation")
    linux=record["linux"];exact_u64(linux["observations"],"getter result")
    require(linux["observations"]==linux["original_entries"]==int(admitted) and
            linux["observation_upper_word"]==0,"Serial getter differs from admitted original entry")
    if incorrect:
        require(record["discrepancy_detected"] is True and admitted and
            any(record["hia"][k]!=linux[k] for k in ("result","first_after_hex","second_after_hex")),
            "Incorrect native witness did not distinguish the original")
    spans=[]
    for side in ("hia","linux"):
        spans.extend(record_memory(record[side],record,side,protected,buffer_index))
    spans.sort();require(len(spans)==4 and all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),
                         "Four recorded allocations overlap")
    return len(spans),int(admitted)

def verify_reuse_update(record,previous,events):
    transition=record["transition"];require(set(transition)=={"hia","linux"},"Missing caller update")
    for side in ("hia","linux"):
        change=transition[side];require(set(change)=={"before","after"},"Unexpected caller update fields")
        equal(change["before"],previous[side]["buffers"]["after"],"Caller update lost previous actual roots")
        equal(change["after"],record[side]["buffers"]["before"],"Next call lost actual updated roots")
        before,after=change["before"],change["after"]
        equal(before["second"],after["second"],"Caller update reset metadata")
        a,b=before["first"],after["first"]
        equal({k:v for k,v in a.items() if k!="bytes_hex"},{k:v for k,v in b.items() if k!="bytes_hex"},
              "Caller update replaced allocation or geometry")
        old,new=bytes_hex(a["bytes_hex"]),bytes_hex(b["bytes_hex"]);off=a["root_offset"];size=a["root_bytes"]
        require(old[:off]==new[:off] and old[off+size:]==new[off+size:] and
                new[off:off+size]==bytes_hex(record["first_hex"]),"Caller update changed guards or next root")
    equal(next(events,None),{"phase":"reuse-input-update","index":record["index"],"event":"observed","buffers":transition},
          "Caller update event is missing or reordered")

def actual_literal(target,case):
    first=bytes_hex(target["first_after_hex"]);second=bytes_hex(target["second_after_hex"])
    start=case["first_offset"];out=case["second_offset"]
    parameter=int.from_bytes(second[out:out+8],"little");value=int.from_bytes(second[out+8:out+16],"little")
    def at(index):
        require(0<=index<len(first),"Literal pointer outside actual root")
        end=first.find(b"\0",index);require(end>=index,"Missing literal NUL")
        return first[index:end].decode("ascii")
    return {"param":at(start+parameter),"value":None if value==MASK64 else at(start+value),
            "next":at(start+target["result"])}

def verify_reuse_chain(record,previous,events):
    sequence,step=record["sequence"],record["step"]
    expected=tuple((s,t) for s,size in enumerate((2,2,3,3,3)) for t in range(size))
    require((sequence,step)==expected[record["index"]],"Same-allocation schedule differs")
    require(record["kind"]==("original-KUnit" if sequence<3 else "extra-input-update"),"Wrong reuse kind")
    if step==0:
        require(record["transition"] is None,"Unexpected initial caller update");previous=None
    elif sequence<3:
        require(previous is not None and record["transition"] is None,"Original sequence reset")
        for side in ("hia","linux"):
            equal(record[side]["buffers"]["before"],previous[side]["buffers"]["after"],"Original roots were replaced")
    else:
        require(previous is not None and record["transition"] is not None,"Missing extra caller update")
        verify_reuse_update(record,previous,events)
    if sequence<3:
        binding=record["cursor_binding"]
        before_hia=0 if previous is None else previous["cursor_binding"]["actual_hia_after"]
        before_linux=0 if previous is None else previous["cursor_binding"]["actual_linux_after"]
        require(before_hia==before_linux==record["first_offset"]==binding["model_before"],
                "Next view is not driven by the previous actual cursor")
        equal(binding,{"actual_hia_before":before_hia,"actual_linux_before":before_linux,
            "actual_hia_after":before_hia+record["hia"]["result"],
            "actual_linux_after":before_linux+record["linux"]["result"],
            "model_before":before_hia,"model_after":before_hia+record["model"]["return_code"]},
            "Actual versus model cursor chain differs")
        original=record["original_literal"]
        for side in ("hia","linux"):
            equal(actual_literal(record[side],record),original["expected"],"Original KUnit literal differs from actual roots")
            equal(original[side],original["expected"],"Saved literal evidence differs")
    else:
        require(record["cursor_binding"] is None and record["original_literal"] is None,"Extra reuse claimed original literal")


def support_events_from_saved_mapping(row):
    ordered=[row[s]["buffers"]["before"][k] for s in ("hia","linux") for k in ("first","second")]
    result=[]
    for value in ordered:
        address=value["mapping_address"];page=value["page_bytes"]
        result.extend([{"entry":"mmap","arguments":[0,3*page,3,34,-1,0],"result":address},
            {"entry":"mprotect","arguments":[address,page,0],"result":0},
            {"entry":"mprotect","arguments":[address+2*page,page,0],"result":0}])
    for side in ("hia","linux"):
        for k in ("first","second"):
            value=row[side]["buffers"]["before"][k]
            result.append({"entry":"mprotect","arguments":[value["observed_page_address"],
                value["page_bytes"],value["protection_during_target"]],"result":0})
        for k in ("first","second"):
            value=row[side]["buffers"]["before"][k]
            result.append({"entry":"mprotect","arguments":[value["observed_page_address"],value["page_bytes"],3],"result":0})
    for value in reversed(ordered):
        result.append({"entry":"munmap","arguments":[value["mapping_address"],value["mapping_bytes"]],"result":0})
    return result

def bind_protected_records(collection,native):
    records=native["protected"]["records"];require(len(records)==43,"Incomplete protected-child set")
    count=entries=mappings=0;pids=set();categories=collections.Counter()
    for index,item in enumerate(records):
        require(item["index"]==index,"Protected schedule order differs")
        directory=collection.work/"native-r1/protected"/("%02d"%index)
        require(Path(item["child"]["path"])==directory/"child.json" and
                Path(item["process"]["path"])==directory/"process.json","Wrong protected directory")
        child=strict(collection.add(item["child"]["path"],item["child"]))
        process=strict(collection.add(item["process"]["path"],item["process"]))
        require({p.name for p in directory.iterdir()}=={"child.json","process.json","child.stdout","child.stderr",
            "call-events.jsonl.gz","inherited-hia.before.text","inherited-hia.after.text",
            "inherited-linux.before.text","inherited-linux.after.text"},"Nine-file child inventory differs")
        require(process["exit_code"]==process["wait_status"]==0 and process["timed_out"] is False and
            process["timeout_seconds"]==20 and type(process["pid"]) is int and
            process["pid"]>0 and process["pid"] not in pids,"Original child did not exit normally")
        pids.add(process["pid"])
        for channel in ("stdout","stderr"):
            require(Path(process[channel]["path"])==directory/("child."+channel) and
                collection.add(process[channel]["path"],process[channel])==b"","Child stream differs")
        require(child["status"]=="PASS" and child["index"]==index,"Incomplete protected observation")
        equal(child["spec"],item["spec"],"Parent/child specification differs")
        spec=child["spec"];require(spec["first_offset"]==spec["second_offset"]==0,"Protected view offset differs")
        admitted,label=admission(spec)
        kind={"refused-shape":"shape-no-access","refused-first-NUL":"first-NUL-second-noaccess",
              "refused-second-NUL":"second-NUL","admitted-parse":"resident-parse","admitted-next":"resident-next"}[label]
        require(spec["access_kind"]==kind,"Protected access-order category differs")
        if label!="refused-shape":
            require(all(spec[k+"_length"]==len(bytes_hex(spec[k+"_hex"])) for k in ("first","second")),
                    "Admitted-shape protected extents differ from resident roots")
        row=dict(spec,index=index,hia=child["hia"],linux=child["linux"],model=child["model"])
        allocations,original_entries=observed_record(row,index,protected=True)
        for side in ("hia","linux"):
            for k,value in child[side]["buffers"]["before"].items():
                protection=(0 if kind=="shape-no-access" else
                    (1 if k=="first" else 0) if kind=="first-NUL-second-noaccess" else
                    3 if kind=="resident-next" else 1)
                require(value["protection_during_target"]==protection,"Saved protection differs")
        equal(child["support_events"],support_events_from_saved_mapping(child),"Original mapping-support order differs")
        equal(child["phase_counts"],{"protected-HIA":1,"protected-wrapper":1,"protected-getter":1},"Child call counts differ")
        equal(child["scope"],{"inherited_ordinary_libraries":True,"new_target_library_loads":0,
            "system_mapping_handle":"ctypes.CDLL(None)","access_kind":kind,
            "raw_abi_access_order_probe":kind in ("shape-no-access","first-NUL-second-noaccess"),
            "resident_owned_admission_case":kind in ("resident-parse","resident-next"),
            "resident_owned_rejection_case":kind=="second-NUL",
            "guard_pages":"both surrounding PROT_NONE; their inaccessible bytes are not claimed observed",
            "accessible_page_bytes_fully_observed":True,"guest_calls":0,"physical_memory_operations":False},
            "Protected child scope differs")
        for name in ("loaded_subject","loaded_linux"):
            verify_loaded(collection,child[name]);equal(child[name]["library"],native[name]["library"],"Child inherited another library")
        events=iter(json_lines(collection,child["events"]))
        triplet_events(events,"protected",index,row,protected=True)
        require(next(events,None) is None,"Trailing protected event")
        collection.walk_absolute(str(directory.relative_to(collection.work))+"/child.json",child)
        collection.walk_absolute(str(directory.relative_to(collection.work))+"/process.json",process)
        count+=1;mappings+=allocations;entries+=original_entries;categories[kind]+=1
    result={"calls":count,"child_processes":len(pids),"actual_allocations":mappings,
        "original_entries":entries,"admitted_resident_owned_calls":categories["resident-parse"]+categories["resident-next"],
        "raw_abi_shape_no_access_calls":categories["shape-no-access"],
        "raw_abi_first_NUL_second_no_access_calls":categories["first-NUL-second-noaccess"],
        "resident_owned_rejection_calls":categories["second-NUL"],"access_categories":dict(categories),
        "fixed_zero_upper_word_sum":0,"new_target_library_loads":0,
        "accessible_page_bytes_recorded_before":mappings*4096,"accessible_page_bytes_recorded_after":mappings*4096,
        "inaccessible_guard_bytes_claimed":0}
    equal(result,native["protected_summary"],"Protected report summary differs")
    equal(result,native["protected"]["summary"],"Protected nested summary differs")
    equal(dict(categories),{"resident-parse":8,"resident-next":8,"shape-no-access":21,
        "first-NUL-second-noaccess":4,"second-NUL":2},"Protected coverage differs")
    require((count,mappings,entries)==(43,172,16),"Protected observed counts differ")
    return result


def bind_source_records(collection,reports):
    source=reports["source-eval-r1/report.json"]
    require(source["status"]=="PASS_SOURCE_ONLY" and source["source_call_count"]==5280 and
        source["source_attempt_count"]==5280 and source["event_count"]==10564 and
        source["between_call_update_events"]==4 and source["unique_load_trace_files"]==5135 and
        source["compressed_load_trace_bytes"]==9553926 and source["active_attempt"] is None,
        "Saved typed-source campaign differs")
    for key in ("compiler_calls","native_calls","original_C_calls","subject_library_loads","guest_calls"):
        require(source["scope"][key]==0,"Source interpreter observations were relabeled native")
    for variant,row in source["interpreted_sources"].items():
        require(row["sha256"]==VARIANT_SOURCES[variant],"Interpreted source identity differs")
        collection.add(row["path"],row)
    require(set(source["interpreted_sources"])==set(VARIANT_SOURCES),"Incomplete interpreted variants")
    events=iter(json_lines(collection,source["call_events"]));event_index=0
    records={};trace_files={};trace_payloads={};group_previous={};updates=0
    families=collections.Counter();returns=collections.Counter();exports=collections.Counter()
    maxima={e:dict(maximum_instructions=0,maximum_loads=0,maximum_stores=0,maximum_call_depth=0) for e in EXPORTS}
    expected_order=[("ordinary_source",i) for i in range(5264)]+[("incorrect_source",i) for i in range(3)]+[
        ("original_sequential_source",i) for i in range(7)]+[("extra_reuse_source",i) for i in range(6)]
    def consume(wanted):
        nonlocal event_index
        row=next(events,None)
        require(isinstance(row,dict) and row.get("event_index")==event_index,"Source event order differs")
        equal({k:v for k,v in row.items() if k!="event_index"},wanted,"Saved source event content differs")
        event_index+=1
    for ordinal,row in enumerate(json_lines(collection,source["journal"])):
        require(ordinal<len(expected_order) and (row["kind"],row["index"])==expected_order[ordinal],
                "Saved source journal order differs")
        key=(row["kind"],row["index"]);require(key not in records,"Duplicate source association")
        case=row["case"];roots=case_roots(case);obs=row["observed"];model=row["model"];context=row["sequence_context"]
        variant=case["variant"] if row["kind"]=="incorrect_source" else "correct"
        before,after=obs["allocations"]["before"],obs["allocations"]["after"]
        require(set(before)==set(after)=={"first","second"},"Source enclosing roots differ")
        views=obs["views"];require(type(views) is list and len(views)==2,"Source view descriptors differ")
        for index,k in enumerate(("first","second")):
            require(before[k]["name"]==after[k]["name"]==k and
                before[k]["bytes"]==after[k]["bytes"]==len(roots[k]) and before[k]["bytes_hex"]==case[k+"_hex"] and
                after[k]["bytes_hex"]==obs[k+"_after_hex"] and
                type(before[k]["python_object_identity"]) is int and
                before[k]["python_object_identity"]==after[k]["python_object_identity"],
                "Source root byte/token binding differs")
            equal(views[index],{"root":k,"python_object_identity":before[k]["python_object_identity"],
                "view_offset":case[k+"_offset"],"declared_length":case[k+"_length"],
                "mutable":case["export"]==NEXT},"Source logical view differs")
        require(before["first"]["python_object_identity"]!=before["second"]["python_object_identity"],
                "Source roots alias")
        if context is not None:
            group=context["group"];previous=group_previous.get(group)
            require(context["step"]==0 if previous is None else context["step"]==previous["sequence_context"]["step"]+1,
                    "Source reuse step order differs")
            equal(context["python_object_identities"],[before[k]["python_object_identity"] for k in ("first","second")],
                  "Source reuse replaced allocation tokens")
            if previous is None:
                require(context["previous_actual_after"] is None,"Unexpected source previous roots")
            else:
                equal(context["previous_actual_after"],previous["observed"]["allocations"]["after"],
                      "Source previous root chain differs")
            transition=context.get("transition")
            if transition is not None:
                require(previous is not None,"First source call cannot update prior roots")
                equal(transition["before"],previous["observed"]["allocations"]["after"],"Source update lost previous roots")
                equal(transition["after"],before,"Source invocation lost updated roots")
                equal(transition["before"]["second"],transition["after"]["second"],"Source update reset metadata")
                equal({k:v for k,v in transition["before"]["first"].items() if k!="bytes_hex"},
                      {k:v for k,v in transition["after"]["first"].items() if k!="bytes_hex"},
                      "Source update replaced allocation")
                consume({"stage":"caller_input_update","group":group,"step":context["step"],"transition":transition})
                updates+=1
            elif previous is not None:
                equal(before,previous["observed"]["allocations"]["after"],"Source reuse reset actual bytes")
            if row["kind"]=="original_sequential_source":
                cursor=0 if previous is None else previous["case"]["first_offset"]+previous["observed"]["return_code"]
                require(context["allocation_cursor_before"]==case["first_offset"]==cursor,"Source actual cursor chain differs")
                target={"result":obs["return_code"],"first_after_hex":obs["first_after_hex"],"second_after_hex":obs["second_after_hex"]}
                equal(actual_literal(target,case),context["original_literal"],"Source original literal differs")
            group_previous[group]=row
        else:require(row["kind"] in ("ordinary_source","incorrect_source"),"Missing source sequence context")
        consume({"stage":"source_attempt","index":row["index"],"kind":row["kind"],
            "source":source["interpreted_sources"][variant],"case":case,"allocations":before,
            "views":views,"sequence_context":context})
        consume({"stage":"source_return","index":row["index"],"kind":row["kind"],"case_id":case["id"],
            "observed":obs,"sequence_context":context})
        trace=obs["trace"];load=obs["load_trace"];stores=trace["ordered_stores"]
        require(load["format"]=="root-u8,relative-index-le16,value-u8" and
            load["record_bytes"]==4 and load["full_load_bytes_retained"] is True and
            load["root_mapping"]=={"0":"first","1":"second"} and load["store_interleave_field"]=="loads_before",
            "Lossless source load format differs")
        row_id=load["file"];compressed=collection.add(row_id["path"],row_id)
        trace_files[row_id["path"]]=row_id
        if row_id["sha256"] not in trace_payloads:
            trace_payloads[row_id["sha256"]]=gzip.decompress(compressed)
        wire=trace_payloads[row_id["sha256"]]
        require(len(wire)==load["uncompressed_bytes"]==4*load["records"]==4*trace["loads"] and
            sha(wire)==load["uncompressed_sha256"],"Complete source load wire differs")
        live={k:bytearray(roots[k]) for k in roots};pending=0;loads_by_root=collections.Counter()
        last_instruction=-1;last_load=-1
        for store in stores:
            require(type(store["instruction"]) is int and last_instruction<store["instruction"]<=trace["instructions"] and
                type(store["loads_before"]) is int and last_load<=store["loads_before"]<=load["records"],
                "Source store instruction/load order differs")
            last_instruction=store["instruction"];last_load=store["loads_before"]
        for position in range(load["records"]+1):
            while pending<len(stores) and stores[pending]["loads_before"]==position:
                store=stores[pending];k=store["root"];require(k in live and case["export"]==NEXT,"Readonly source store")
                off=store["offset"];absolute=case[k+"_offset"]+off
                require(type(off) is int and 0<=off<case[k+"_length"] and
                    store["allocation_offset"]==absolute and 0<=absolute<len(live[k]) and
                    type(store["before"]) is int and type(store["after"]) is int and
                    0<=store["after"]<=255 and live[k][absolute]==store["before"],"Source store reconstruction differs")
                live[k][absolute]=store["after"];pending+=1
            if position==load["records"]:break
            tag=wire[4*position];off=int.from_bytes(wire[4*position+1:4*position+3],"little")
            require(tag in (0,1),"Unknown load root");k=("first","second")[tag];absolute=case[k+"_offset"]+off
            require(off<case[k+"_length"] and absolute<len(live[k]) and live[k][absolute]==wire[4*position+3],
                    "Source load byte/order differs from complete mutable root history")
            loads_by_root[k]+=1
        require(pending==len(stores),"Unapplied saved source store")
        for k in live:require(bytes(live[k]).hex()==obs[k+"_after_hex"],"Source wire did not reconstruct final root")
        equal({root:loads_by_root[root] for root in ("first","second")},trace["loads_by_root"],
              "Complete two-root source load counts differ, including zeros")
        fields=("return_code","first_after_hex","second_after_hex")
        expected={k:(case["wrong_"+k] if variant!="correct" else model[k]) for k in fields}
        equal({k:obs[k] for k in fields},expected,"Saved source result differs")
        if variant=="correct":
            equal([{k:v for k,v in s.items() if k not in ("instruction","loads_before")} for s in stores],
                  model["ordered_stores"],"Saved source ordered stores differ from original independent model")
        admitted,_=admission(case);require(model["original_entries"]==int(admitted),"Source model admission differs")
        budget=source["budgets"][case["export"]]
        require(trace["instructions"]<=budget["instructions"] and trace["loads"]<=budget["loads"] and
                len(stores)<=budget["stores"],"Saved source exceeded its fixed budget")
        m=maxima[case["export"]]
        for k,v in (("maximum_instructions",trace["instructions"]),("maximum_loads",trace["loads"]),
            ("maximum_stores",len(stores)),("maximum_call_depth",trace["maximum_depth"])):m[k]=max(m[k],v)
        families[case["family"]]+=1;returns[str(obs["return_code"])]+=1;exports[case["export"]]+=1
        records[key]=row
    require(len(records)==5280 and event_index==10564 and updates==4 and next(events,None) is None,
            "Incomplete source observations/events")
    require(len(trace_files)==5135 and sum(r["bytes"] for r in trace_files.values())==9553926,
            "Unique lossless load-trace set differs")
    inventory=strict(collection.add(source["load_trace_inventory"]["path"],source["load_trace_inventory"]))
    require(inventory["schema"]=="heptakernel.cmdline-helpers-source-load-trace-inventory.v1" and
        type(inventory["files"]) is list and len(inventory["files"])==5135 and
        len({r["path"] for r in inventory["files"]})==5135,"Source trace inventory schema/path count differs")
    equal(inventory["files"],[trace_files[path] for path in sorted(trace_files)],
          "Complete ordered source trace inventory differs")
    equal(maxima,source["bounds"],"Observed source maxima differ")
    equal(dict(families),source["families"],"Source family counts differ")
    equal(dict(returns),source["returns"],"Source exact u64 return counts differ")
    equal(dict(exports),source["exports"],"Source export counts differ")
    return records,{"saved_source_calls":5280,"saved_source_events":10564,"caller_updates":4,
        "unique_lossless_load_trace_files":5135,"compressed_load_trace_bytes":9553926,
        "all_loads_and_ordered_stores_reconstructed":True,"source_interpreter_reexecuted":False}

def bind_native_journals(collection,native,reports):
    source_records,source_summary=bind_source_records(collection,reports)
    associated=set()
    def source_association(record,key,wrong=False):
        source=source_records[key];case=source["case"]
        fields=CASE_FIELDS+(("variant",) if wrong else ())
        equal({k:record[k] for k in fields},{k:case[k] for k in fields},"Source/native complete inputs differ")
        equal(record["model"],source["model"],"Source/native independent expectation differs")
        for k,target in (("return_code","result"),("first_after_hex","first_after_hex"),("second_after_hex","second_after_hex")):
            require(source["observed"][k]==record["hia"][target],"Source/native actual outcome differs")
        require(key not in associated,"Repeated source/native association");associated.add(key);return case
    events=iter(json_lines(collection,native["call_events"]))
    counts=collections.Counter();families=collections.Counter();exports=collections.Counter();categories=collections.Counter()
    returns=collections.Counter();alignments=collections.Counter();tuples=set();ids=set();geometry=[];reuse=[]
    entries=allocations=ordinary_entries=changed_first=changed_second=0
    for phase,expected_count,reference in (("ordinary",5264,native["journal"]),
        ("geometry",128,native["owned_memory"]["geometry"]),("reuse",13,native["owned_memory"]["reuse"])):
        previous=None
        for index,row in enumerate(json_lines(collection,reference)):
            counts[phase]+=1
            if phase=="reuse":
                verify_reuse_chain(row,previous,events)
                base=5395+row["sequence"]
                buffer_index=(base//8)*8+(base%8+row["first_offset"])%8 if row["sequence"]<3 else base
                source_association(row,("original_sequential_source",index) if index<7 else ("extra_reuse_source",index-7))
                reuse.append(row)
            elif phase=="geometry":buffer_index=5267+index;geometry.append(row)
            else:
                buffer_index=index;source_association(row,("ordinary_source",index))
            allocation_count,entry_count=observed_record(row,index,buffer_index=buffer_index)
            triplet_events(events,phase,index,row);entries+=entry_count
            if phase!="reuse" or row["step"]==0:allocations+=allocation_count
            if phase=="ordinary":
                require(row["id"] not in ids,"Duplicate ordinary ID");ids.add(row["id"])
                tuples.add(tuple(row[k] for k in CASE_FIELDS if k not in ("id","family")))
                families[row["family"]]+=1;exports[row["export"]]+=1;categories[row["classification"]]+=1
                returns[row["export"]+"/"+str(row["hia"]["result"])]+=1
                args=physical_arguments(row,row["hia"]["buffers"]["before"])
                alignments[row["export"]+"/"+str(args[0]%8)+"/"+str(args[2]%8)]+=1
                ordinary_entries+=entry_count
                changed_first+=int(row["hia"]["first_after_hex"]!=row["first_hex"])
                changed_second+=int(row["hia"]["second_after_hex"]!=row["second_hex"])
            previous=row
        require(counts[phase]==expected_count,"Incomplete saved "+phase+" journal")
    require(len(native["controls"])==3,"Incomplete incorrect native cases")
    for index,control in enumerate(native["controls"]):
        row=strict(collection.add(control["observation"]["path"],control["observation"]))
        require(row["variant"]==control["variant"]==list(VARIANT_SOURCES)[index+1],"Wrong variant order")
        case=source_association(row,("incorrect_source",index),wrong=True)
        a,e=observed_record(row,index,incorrect=case,buffer_index=5264+index)
        triplet_events(events,"incorrect",index,row);entries+=e;allocations+=a;counts["incorrect"]+=1
    require(next(events,None) is None and associated==set(source_records),"Trailing event or unbound source observation")
    summary={"calls":5264,"admitted_calls":ordinary_entries,"refused_shape_or_NUL":5264-ordinary_entries,
        "returns":dict(returns),"families":dict(families),"by_export":dict(exports),"classifications":dict(categories),
        "original_entries":ordinary_entries,"fixed_zero_upper_word_sum":0,"changed_first_roots":changed_first,
        "changed_second_roots":changed_second,"observed_ABI_alignments":dict(alignments),
        "independent_guarded_allocations":21056,"unique_complete_argument_tuples":len(tuples),
        "repeated_complete_argument_tuple_calls":5264-len(tuples),"complete_catalog_order_and_multiplicity_preserved":True}
    equal(summary,native["ordinary_summary"],"Complete ordinary summary differs")
    require(len(tuples)==5240 and ordinary_entries==5194,"Ordinary multiplicity/admission differs")
    for export in EXPORTS:
        pairs=[k[len(export)+1:].split("/") for k in alignments if k.startswith(export+"/")]
        require({int(p[0]) for p in pairs}=={int(p[1]) for p in pairs}==set(range(8)),"Incomplete ABI alignments")
    for name,rows in (("geometry",geometry),("reuse",reuse)):
        equal({"calls":len(rows),"original_entries":sum(r["linux"]["original_entries"] for r in rows),
            "fixed_zero_upper_word_sum":0,"allocation_observations":4*len(rows),
            "by_export":dict(collections.Counter(r["export"] for r in rows))},
            native["owned_memory"][name+"_summary"],"Owned-memory summary differs")
    equal(native["owned_memory_summary"],{"calls":141,"geometry_calls":128,"reuse_calls":13,
        "original_sequence_calls":7,"extra_reuse_calls":6,"between_call_update_events":4,
        "original_entries":99,"fixed_zero_upper_word_sum":0,"actual_allocations":532},"Owned aggregate differs")
    protected=bind_protected_records(collection,native)
    entries+=protected["original_entries"];allocations+=protected["actual_allocations"];counts["protected"]=43
    equal(dict(counts),{"ordinary":5264,"geometry":128,"reuse":13,"incorrect":3,"protected":43},"Native phases differ")
    require(entries==5312 and allocations==21772,"Actual entry/allocation counts differ")
    return {"saved_journal_calls_checked":5451,"saved_actual_attempt_return_records":32706,
        "saved_main_event_lines":32452,"saved_protected_event_lines":258,
        "saved_between_call_input_updates":4,"same_allocation_sequences":5,"same_allocation_calls":13,
        "source_native_case_associations":5280,"source_record_reconstruction":source_summary,
        "protected":protected,"saved_original_entries":entries,"independent_allocation_occurrences":allocations,
        "original_replay_or_oracle_reexecuted":False}

def verify_artifact_inventory(collection, directory, rows):
    observed = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "Symlink in original artifact tree")
        if path.is_file() and path != directory / "report.json":
            name = str(path.relative_to(directory))
            observed[name] = {
                key: identity(path)[key] for key in ("path", "bytes", "sha256")}
    equal(observed, rows, "Complete original artifact inventory differs")
    for row in rows.values():
        collection.add(row["path"], row)

def bind_builds(collection, native):
    ordered = [("correct", native["build_report"])] + [
        (row["variant"], row["build"]) for row in native["controls"]]
    require([name for name, _ in ordered] == list(VARIANT_SOURCES),
            "Correct/incorrect build ordering differs")
    builds = []
    for variant, record in ordered:
        build = strict(collection.add(record["path"], record))
        require(build["schema"] == "heptakernel.hia-primitives-native.v1" and
                build["status"] == "COMPILED" and
                build["subject_compiler_invocations"] == 2 and
                build["gate_compiler_invocations"] == 1 and
                build["subject_calls"] == build["subject_library_loads"] ==
                build["guest_executions"] == 0 and build["full_linux_acceptance"] == "HOLD",
                "Saved static build status or scope differs")
        equal(build["exports"], EXPORTS, "Saved static physical ABI differs")
        require(build["source"]["sha256"] == VARIANT_SOURCES[variant],
                "Saved variant source differs")
        expected_stack={PARSE:{"body_bytes":3272,"required_stack_bytes":13936},NEXT:{"body_bytes":5144,"required_stack_bytes":19552}}
        equal(build["stack"], expected_stack, "Saved static stack record differs")
        for row in build["stack"].values():
            require(3 * (row["body_bytes"] + 8) + 4096 ==
                    row["required_stack_bytes"] <= 65536, "Original stack policy changed")
        require(build["prelink"]["code"] == 0 and build["prelink"]["seals"] == 15 and
                build["prelink"]["receipt"]["undefined_symbols"] == [] and
                build["prelink"]["receipt"]["loaded_complete_text_unchanged"] is True,
                "Saved original admission receipt differs")
        directory = Path(build["output"])
        require(directory == Path(record["path"]).parent,
                "Build output and pinned report disagree")
        verify_artifact_inventory(collection, directory, build["artifacts"])
        collection.walk_absolute(str(Path(record["path"]).relative_to(collection.work)), build)
        source = collection.add(build["source"]["path"], build["source"])
        require(raw_regular(directory / "objects/subject.hepta") == source,
                "Exact compiler source snapshot differs")
        obj = collection.add(build["object"]["path"], build["object"])
        require(obj == raw_regular(directory / "objects/subject.compile-0.stdout") ==
                raw_regular(directory / "objects/subject.compile-1.stdout"),
                "Two retained subject compiles differ")
        for name in ("objects/subject.compile-0.stderr", "objects/subject.compile-1.stderr",
                     "admission/gate.stderr", "link.stdout", "link.stderr"):
            require(raw_regular(directory / name) == b"", "Saved build stream is not empty")
        require(raw_regular(directory / "admission/gate.stdout") ==
                raw_regular(directory / "admission/gate.o"), "Saved gate compiler stream differs")
        require(elf_text(collection.add(build["library"]["path"], build["library"]))[1] ==
                elf_text(obj)[1], "Complete object/library text differs")
        require(len(elf_text(obj)[1]) == build["text_bytes"] and build["metadata_bytes"] == 672,
                "Saved text/metadata size differs")
        require(build["text_bytes"] == 17336 and len(obj) == 18808 and
                build["library"]["bytes"] == 30304, "Saved object/library size differs")
        builds.append({
            "variant": variant, "report": record, "source": build["source"],
            "object": build["object"], "library": build["library"],
            "stack": build["stack"], "exports": build["exports"],
            "subject_compiler_invocations": 2, "gate_compiler_invocations": 1})
    return builds

def elf_dynamic_symbols(raw):
    elf_text(raw)
    shoff=struct.unpack_from("<Q",raw,40)[0]
    entsize,count,strings=struct.unpack_from("<HHH",raw,58)
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+i*entsize) for i in range(count)]
    names_row=sections[strings];names=raw[names_row[4]:names_row[4]+names_row[5]]
    data={}
    for row in sections:
        end=names.find(b"\0",row[0]);require(end>=row[0],"Invalid ELF section name")
        name=names[row[0]:end].decode("ascii")
        if name in (".dynsym",".dynstr"):
            require(row[4]+row[5]<=len(raw) and name not in data,"Truncated/duplicate dynamic section")
            data[name]=raw[row[4]:row[4]+row[5]]
    require(set(data)=={".dynsym",".dynstr"} and len(data[".dynsym"])%24==0,
            "Missing complete ordinary dynamic table")
    exports=[];undefined=[];strings=data[".dynstr"]
    for at in range(0,len(data[".dynsym"]),24):
        name,info,visibility,section,value,size=struct.unpack_from("<IBBHQQ",data[".dynsym"],at)
        require(name<len(strings),"Dynamic symbol name outside string table")
        end=strings.find(b"\0",name);require(end>=name,"Missing symbol terminator")
        text=strings[name:end].decode("ascii")
        if info>>4 in (1,2):
            if section and visibility in (0,3):exports.append(text)
            if not section and text:undefined.append(text)
    return {"exports":sorted(exports),"undefined":undefined}

def bind_C_reference(collection,native):
    reference=native["linux_reference"]
    require(reference["status"]=="PASS" and reference["exit_code"]==0 and
            reference["upstream_commit"]==LINUX_COMMIT and
            reference["loaded_text_bound_to_elf"] is True,"Original C build receipt differs")
    lock_path=collection.repo/"compatibility/native-linux-cmdline-helpers-v1-host-reference-lock.json"
    host=strict(collection.add(lock_path))
    require(host["stage"]=="SOURCE_PREPARATION_ONLY" and len(host["required_actual_C_dependency_files"])==30 and
            host["whole_vsprintf_translation_unit_compiled"] is False and
            host["whole_string_translation_unit_compiled"] is False and
            host["whole_string_helpers_translation_unit_compiled"] is False,"Reference stage/scope differs")
    equal(sorted(host["required_actual_C_dependency_files"]),sorted(host["compile_input_layout"]),
          "Frozen C dependency paths differ")
    files=reference["files"];manifest=reference["dependency_manifest"]
    require(len(files)==len(manifest["inputs"])==manifest["resolved_count"]==30,
            "Actual C compile input count differs")
    equal(manifest["inputs"],files,"Actual depfile/captured C layout differs")
    require(set(files)==set(host["compile_input_layout"]),"Frozen and actual C input paths differ")
    require(len(manifest["raw_tokens"])==30 and sorted(manifest["relative_inputs"])==sorted(files),
            "Actual depfile token count differs")
    directory=collection.work/"native-r1/linux-reference"
    require(Path(reference["output"])==directory,"Wrong actual C output directory")
    for name,row in files.items():
        require(row["path"]==str(directory/relative_name(name)),"Wrong copied C path")
        local=host["compile_input_layout"][name]
        original=collection.add(collection.repo/relative_name(local["local_path"]),local)
        require(collection.add(row["path"],row)==original,"Original C copied bytes differ")
    dep=collection.add(reference["dependency_file"]["path"],reference["dependency_file"])
    tokens=dep.decode("utf-8").replace("\\\n"," ").split()
    require(tokens and tokens[0]=="heptakernel-cmdline-helpers-reference:","Wrong actual -MD target")
    equal(tokens[1:],manifest["raw_tokens"],"Raw original -MD tokens differ")
    resolved=sorted(str(Path(token).resolve()) for token in tokens[1:])
    equal(resolved,manifest["resolved_paths"],"Actual C resolved dependency set differs")
    require(all(Path(path).is_relative_to(directory) for path in resolved),"C depfile escaped output")
    expected_argv=[reference["compiler"]["path"]]+host["required_compile_flags"]+[
        part.format(output=str(directory)) for part in host["compile_recipe_suffix"]]
    equal(reference["argv"],expected_argv,"Original complete C argv differs")
    equal(reference["environment"],{"LC_ALL":"C","PATH":"/usr/bin:/bin"},"C environment differs")
    require(all(flag in reference["argv"] for flag in (
        "-funsigned-char","-nostdinc","-nostdlib","-fvisibility=hidden","-Wl,--no-undefined",
        "-ffunction-sections","-fdata-sections","-Wl,--gc-sections","-MD","-fwrapv","-fno-strict-overflow")),
        "C environment/linkage gate flag is absent")
    for channel in ("stdout","stderr"):
        require(collection.add(reference[channel]["path"],reference[channel])==b"","C compiler stream changed")
    library=collection.add(reference["library"]["path"],reference["library"])
    require(collection.add(reference["loaded_text"]["path"],reference["loaded_text"])==
            elf_text(library)[1],"Saved C loaded text differs from complete ELF")
    symbols=elf_dynamic_symbols(library)
    equal(symbols["exports"],sorted([*ORACLE_MAP.values(),GETTER]),"Unexpected C dynamic export")
    equal(symbols["undefined"],[],"C reference has an undefined import")
    region_rows=[]
    require(len(host["compiled_regions"])==7,"Wrong exact original region count")
    for region in host["compiled_regions"]:
        original=collection.add(collection.repo/relative_name(region["source_local_path"]))
        require(len(original)==region["source_bytes"] and sha(original)==region["source_sha256"] and
                git(original)==region["source_git_blob"],"Complete vsprintf original changed")
        compiled=region["compiled_file"]
        part=collection.add(collection.repo/relative_name(compiled["local_path"]),compiled)
        start,size=region["byte_offset"],region["bytes"]
        require(type(start) is int and type(size) is int and 0<=start<start+size<=len(original) and
                original[start:start+size]==part and sha(part)==region["sha256"] and
                git(part)==compiled["git_blob"],"Exact compiled original byte region differs")
        region_rows.append(region)
    require([r["function"] for r in region_rows]==["simple_strntoull","simple_strtoull","simple_strtoul","simple_strtol","strncmp","strlen","skip_spaces"],
            "Wrong original function-region order")
    equal(host["compiled_originals"],["lib/cmdline.c","lib/ctype.c","lib/kstrtox.c"],
          "Whole original C include set differs")
    equal(host["reference_output_observation"],{
        "full_final_roots_required":True,
        "metadata":"Pointer offsets computed after original returns;16 LE byte stores; no result data read; suffix unchanged.",
        "next_arg":"Original receives actual mutable arguments pointer; no copying or reconstructed argument writes.",
        "parse":"Actual original readonly pointers; both complete roots unchanged.",
        "per_original_C_load_store_trace_claimed":False},"Original root/metadata observation differs")
    equal(host["original_call_observation"],{
        "WARN_counter_present":False,"admission_not_return_code_controls_count":True,"getter":GETTER,
        "high32":"fixed zero","increment":"immediately before one unchanged target call",
        "low32":"actual adapter-observed original invocations,0 or1","reset":"every wrapper entry"},
        "Original serial entry/getter contract differs")
    selection=host["generic_string_selection"]
    require(selection["__HAVE_ARCH_STRLEN_must_be_undefined"] is True and
            selection["__HAVE_ARCH_STRNCMP_must_be_undefined"] is True,
            "Generic original string function selection differs")

    collection.walk_absolute("native-r1/linux-reference/report.json",reference)
    return {"actual_depfile":reference["dependency_file"],"actual_input_files":30,"copied_files":files,
      "original_host_lock":identity(lock_path),"dynamic_exports":symbols["exports"],"undefined_imports":[],
      "recorded_C_compiler_invocations":1,"new_C_compiler_invocations_in_retainer":0,
      "whole_original_C_includes":host["compiled_originals"],"compiled_original_regions":region_rows,
      "whole_vsprintf_translation_unit_compiled":False,"complete_vsprintf_original_retained":True}

def bind_replays(collection,native,reports,builds):
    expected_counts={
      "saved_ordinary_calls":5264,"saved_geometry_calls":128,"saved_reuse_calls":13,"saved_protected_calls":43,
      "saved_original_sequence_calls":7,"saved_extra_reuse_calls":6,
      "saved_incorrect_calls":3,"saved_total_hia_calls":5451,"saved_linux_wrapper_calls":5451,
      "saved_linux_getter_calls":5451,"saved_original_algorithm_entries":5312,"saved_fixed_zero_upper_word_sum":0,
      "saved_actual_native_entry_calls":16353,"saved_actual_call_events":32706,
      "saved_between_call_update_events":4,"saved_independent_guarded_allocations":21772,
      "static_builds_recomputed":4,"static_export_paths_recomputed":8,"original_C_dependency_files":30,
      "malformed_record_rejections":380,"new_subject_calls":0,"new_linux_wrapper_calls":0,
      "new_linux_getter_calls":0,"new_compiler_calls":0,"new_library_loads":0,
      "new_target_child_processes":0}
    results=[]
    for name in REPLAY_REPORTS:
        replay=reports[name]
        require(replay["schema"]=="heptakernel.linux-cmdline-helpers-replay.v1" and
                replay["status"]=="PASS","Original public replay did not pass")
        equal(replay["input"],{k:identity(collection.work/NATIVE_REPORT)[k]
                              for k in ("path","bytes","sha256")},"Replay native-report binding differs")
        for key,value in expected_counts.items():
            require(type(replay[key]) is int and replay[key]==value,"Replay count differs: "+key)
        require("new_child_processes" not in replay,"Target/static child scopes were conflated")
        equal(replay["saved_by_export"],native["ordinary_summary"]["by_export"],"Replay export summary differs")
        equal(replay["saved_classifications"],native["ordinary_summary"]["classifications"],
              "Replay classification summary differs")
        require(len(replay["read_inputs"])==747,"Complete replay observed-file set differs")
        for key,row in replay["read_inputs"].items():
            require(row["path"]==key,"Replay observed path alias differs");collection.add(key,row)
        equal(replay["scope"],native["scope"],"Replay changed observed scope")
        require((replay["replay_driver"]["bytes"],replay["replay_driver"]["sha256"])==CURRENT_READER_PIN,
                "Native/replay reader identity differs")
        equal(replay["replay_driver"],native["inputs"]["tests/replay_linux_cmdline_helpers_v1.py"],
              "Native inputs did not pin the actual public reader")
        equal(replay["verifier"],native["inputs"]["tests/test_linux_cmdline_helpers_v1_native.py"],
              "Native inputs did not pin the actual verifier")
        controls=strict(collection.add(replay["malformed_controls"]["path"],replay["malformed_controls"]))
        require(isinstance(controls,list) and len(controls)==380 and
                len({r["label"] for r in controls})==380 and
                all(r["rejected"] is True and isinstance(r["error"],str) and r["error"] and
                    "malformed_record" in r for r in controls),"Malformed-record refusal evidence differs")
        guard=replay["execution_guard"]
        equal(guard["blocked_execution_probes"],[
          "target-library","subprocess-target","direct-spawn-target","wrong-decoder-options"],
          "Saved execution-refusal probes differ")
        equal(guard["decoder_processes"],guard["decoder_posix_spawns"],
              "Static decoder request/spawn observations differ")
        require(len(guard["decoder_inputs"])==len(guard["decoder_processes"])==4,
                "Static decoder count differs")
        for index,build in enumerate(builds):
            address,text=elf_text(collection.add(build["library"]["path"],build["library"]))
            equal(guard["decoder_inputs"][index],{"address":address,"bytes":len(text),"sha256":sha(text)},
                  "Static decoder did not use complete retained text")
            argv=guard["decoder_processes"][index]
            expected=[replay["decoder"]["path"],"-D","-z","-w","-b","binary","-m","i386:x86-64",
                      "-M","intel","--insn-width=16","--adjust-vma="+str(address)]
            require(argv[:-1]==expected and type(argv[-1]) is str and
                    argv[-1].startswith(str(collection.work.parent/"tmp")+"/hepta-boot-stack-") and
                    argv[-1].endswith("/text.bin"),"Static decoder argv differs")
        results.append({"report":identity(collection.work/name),"malformed_records":replay["malformed_controls"],
          "read_inputs":747,"malformed_rejections":380,"static_decoder_processes":4,
          "static_builds":4,"static_export_paths":8,"blocked_execution_probes":4,
          "new_HIA_C_getter_compiler_library_calls_in_original_replay":0,
          "new_target_child_processes_in_original_replay":0,"replay_reexecuted_by_retainer":False})
    return results



def bind_source_history(collection,reports,native):
    workspace=reports["workspace-r1.json"]
    require(workspace["repository_snapshot_mode"]=="independent-fixed-input-snapshot" and
            workspace["git_directory_present"] is False and workspace["baseline_commit"]==FRAMEWORK_COMMIT and
            workspace["complete_original_files"]==7 and workspace["frozen_framework_donors"]==3 and
            len(workspace["files"])==17,"Original source snapshot differs")
    for key in ("C_reference_calls","compiler_invocations","native_target_calls","subject_library_loads","guest_calls"):
        require(workspace[key]==0,"Source snapshot was relabeled as execution")
    kinds=collections.Counter()
    for row in workspace["files"]:
        collection.add(row["path"],row);kinds[row["kind"]]+=1
        if row["kind"]=="frozen_framework_donor":
            require(row["commit"]==FRAMEWORK_COMMIT and row["repository"]=="TrillionniumFoundation/HeptaKernel",
                    "Original typed-framework donor origin differs")
    require(kinds["complete_linux_original"]==7 and kinds["frozen_framework_donor"]==3,
            "Original framework/original source counts differ")
    baseline=reports["native-harness-preparation-r1/baseline-inputs-r1.json"]
    require(type(baseline) is list and len(baseline)==50 and len({r["path"] for r in baseline})==50,
            "Native fixed baseline count differs")
    for row in baseline:
        path=collection.repo/relative_name(row["path"])
        require(row["commit"]==BASE_COMMIT and row["repository"]=="TrillionniumFoundation/HeptaKernel" and
                row["destination_path"]==str(path),"Fixed native baseline origin differs")
        collection.add(path,row)
    initial=reports["source-publication-r1/candidate-readback-r1.json"]
    require(initial["status"]=="PASS" and initial["commit"]==SOURCE_COMMIT and initial["file_count"]==18 and
            initial["total_bytes"]==335198 and initial["new_HIA_C_compiler_guest_calls"]==0 and
            initial["tree_commit_ref_changes"]==0,"Initial source publication differs")
    published=[];source_names=[]
    for row in initial["files"]:
        name=relative_name(row["repository_path"]);path=collection.repo/name
        require(row["complete_remote_and_local_bytes_equal"] is True,"Incomplete initial commit path readback")
        collection.add(path,row);source_names.append(name)
        published.append({"repository_path":name,**identity(path)})
    freeze=reports["source-freeze-r1.json"]
    require(freeze["status"]=="SOURCE_ONLY_FROZEN" and freeze["source_file_count"]==18 and
            freeze["source_bytes"]==335198 and freeze["original_source_inputs_unchanged"] is True,
            "Original source freeze differs")
    require({r["repository_path"] for r in freeze["source_files"]}==set(source_names),
            "Initial source freeze/publication path set differs")
    for row in freeze["source_files"]:collection.add(row["local_path"],row)
    reference=reports["C-source-publication-r1/candidate-readback-r1.json"]
    require(reference["status"]=="PASS" and reference["commit"]==REFERENCE_SOURCE_COMMIT and
            reference["total_files"]==38 and reference["total_bytes"]==378030 and
            reference["actual_candidate_GET_attempts"]==39 and reference["retained_failed_attempts"]==1 and
            reference["git_ref_mutations"]==reference["new_compiler_native_source_calls"]==0,
            "Original C source publication differs")
    reference_published=[]
    for row in reference["files"]:
        name=relative_name(row["repository_path"]);path=collection.repo/name
        require(row["status"]=="CANDIDATE_PATH_GET_EXACT_BYTES_EQUAL" and
                row["comparison"]=="FULL_LOCAL_AND_EXACT_COMMIT_BYTES_EQUAL" and
                row["ref"]==REFERENCE_SOURCE_COMMIT and row["actual_blob_sha"]==row["git_blob"],
                "Incomplete reference commit path readback")
        collection.add(path,row);source_names.append(name)
        reference_published.append({"repository_path":name,**identity(path)})
    history_specs=[
        ("source-publication-r1/root-publication-acquisition-r1.json",SOURCE_COMMIT,SOURCE_TREE),
        ("C-source-publication-r1/root-publication-acquisition-r1.json",REFERENCE_SOURCE_COMMIT,REFERENCE_SOURCE_TREE),
        ("harness-source-publication-r1/root-publication-acquisition-r1.json",HARNESS_SOURCE_COMMIT,HARNESS_SOURCE_TREE)]
    for name,commit,tree in history_specs:
        row=reports[name]
        require(row["published_commit"]==commit and row["tree"]==tree,"Original published commit/tree differs")
    harness=reports[history_specs[2][0]]
    require(harness["files"]==4 and harness["bytes"]==145324 and
            harness["complete_candidate_files_equal"] is True,"Four harness commit paths were not fully read")
    harness_published=[]
    for name in NATIVE_SOURCE_FILES:
        path=collection.repo/name;collection.add(path,native["inputs"][name]);source_names.append(name)
        harness_published.append({"repository_path":name,**identity(path)})
    require(len(source_names)==len(set(source_names))==60,"Source-only publication paths overlap or omit files")
    source=reports["source-eval-r1/report.json"]
    require(source["status"]=="PASS_SOURCE_ONLY" and source["ordinary_source_calls"]==5264 and
            source["incorrect_source_calls"]==3 and source["original_sequential_source_calls"]==7 and
            source["extra_reuse_source_calls"]==6 and source["source_call_count"]==5280 and
            source["event_count"]==10564 and source["between_call_update_events"]==4,
            "Typed source interpretation count differs")
    for key in ("compiler_calls","native_calls","original_C_calls","subject_library_loads","guest_calls"):
        require(source["scope"][key]==0,"Typed source interpretation was relabeled native")
    synthetic=reports["harness-synthetic-preflight-r1.json"]
    require(synthetic["status"]=="PASS_PURE_SYNTHETIC_PREFLIGHT" and
            synthetic["scope"]=="PURE_SYNTHETIC_READER_PREFLIGHT" and
            synthetic["ordinary_records"]==5264 and synthetic["geometry_records"]==128 and
            synthetic["reuse_records"]==13 and synthetic["same_allocation_update_events"]==4 and
            synthetic["protected_specification_records"]==43 and synthetic["incorrect_records"]==3 and
            synthetic["rejection_controls"]==380 and synthetic["source_inputs_count"]==108 and
            synthetic["actual_native_evidence_created"] is False,"Synthetic reader preflight scope differs")
    for key in ("compiler_calls","native_calls","original_C_calls","target_library_loads","child_processes"):
        require(synthetic[key]==0,"Synthetic data claimed target execution")
    borrowed=reports["retainer-preparation-r1/retained-original-donors/manifest.json"]
    require(borrowed["status"]=="PASS_DATA_RETENTION_ONLY" and len(borrowed["files"])==4,
            "Historical exact data donor retention differs")
    require([r["kind"] for r in borrowed["files"]]==[
        "historical-synthetic-parser-data","historical-synthetic-parser-data",
        "declared-original-source-region","declared-original-source-region"],
        "Historical whole-file versus exact-region donor set differs")
    for index,row in enumerate(borrowed["files"]):
        raw=collection.add(row["retained"]["path"],row["retained"])
        if row["kind"]=="historical-synthetic-parser-data":
            require(row["loaded_or_executed"] is False,"Historical parser data was executed")
            match_identity(raw,row["original"],"Retained historical whole-file payload")
        else:
            require(row["original_bytes_modified"] is False,"Original source region was modified")
            parent=collection.add(row["complete_original"]["path"],row["complete_original"])
            region=row["original_region"]
            source_lock=strict(collection.add(row["source_lock"]["path"],row["source_lock"]))
            equal(region,source_lock["inspected_function_regions"][index-2],
                  "Original declared region no longer matches the frozen source lock")
            require(region["function"]==("parse_option_str","next_arg")[index-2] and
                str(collection.repo/relative_name(region["local_path"]))==row["complete_original"]["path"],
                "Exact original region parent differs")
            begin,size=region["byte_offset"],region["bytes"]
            require(type(begin) is int and type(size) is int and 0<=begin<begin+size<=len(parent) and
                parent[begin:begin+size]==raw,"Retained original region is not the complete declared parent slice")
            match_identity(raw,region,"Retained exact original region bytes")
    docs=[identity(collection.repo/DOCUMENTATION),identity(ROOT/DOCUMENTATION)]
    require((docs[0]["bytes"],docs[0]["sha256"])==
            (14054,"43c6ab59143b790190eb75ae0583ce0e1a86f643c7e4d01f79256163dc720afc") and
            (docs[1]["bytes"],docs[1]["sha256"])==FINAL_DOC_PIN,"Historical/final prose identities differ")
    require(DOCUMENTATION not in native["inputs"] and
            "docs/native-linux-cmdline-helpers-v1-host-reference.md" in native["inputs"],
            "Main prose/host contract runtime input scope differs")
    return {"original_snapshot":identity(collection.work/"workspace-r1.json"),"complete_git_clone":False,
        "initial_source_framework_commit":FRAMEWORK_COMMIT,"initial_complete_Linux_originals":7,
        "typed_parent_inputs":3,"native_fixed_baseline_commit":BASE_COMMIT,"native_fixed_baseline_inputs":50,
        "source_only_commit":SOURCE_COMMIT,"source_only_tree":SOURCE_TREE,"source_only_files":published,
        "reference_source_only_commit":REFERENCE_SOURCE_COMMIT,"reference_source_only_tree":REFERENCE_SOURCE_TREE,
        "reference_source_only_files":reference_published,"reference_candidate_GET_attempts":39,
        "preserved_failed_reference_GET_attempts":1,
        "harness_source_only_commit":HARNESS_SOURCE_COMMIT,"harness_source_only_tree":HARNESS_SOURCE_TREE,
        "harness_source_only_files":harness_published,
        "original_source_publication_acquisitions":[identity(collection.work/n) for n,_,_ in history_specs],
        "source_names":sorted(source_names),"documentation_stages":docs,"main_prose_not_in_runtime_108_inputs":True,
        "typed_source_calls":5280,"typed_source_calls_are_not_native_calls":True,
        "typed_source_report":identity(collection.work/"source-eval-r1/report.json"),
        "synthetic_reader_preflight":identity(collection.work/"harness-synthetic-preflight-r1.json"),
        "synthetic_records_are_not_native_evidence":True,"frozen_harness_changed_after_native":False,
        "historical_donors_scope":"Exact saved data only; foreign qualification is not rerun.",
        "native_evidence_publication_commit":None}

def qualification(collection,reports):
    native=reports[NATIVE_REPORT]
    require(native["schema"]=="heptakernel.linux-cmdline-helpers-native.v1" and native["status"]=="PASS" and
            native["correct_build_reused"] is True and native["output"]==str(collection.work/"native-r1"),
            "Original native report/status differs")
    for key,value in EXPECTED_NATIVE_COUNTS.items():
        require(type(native[key]) is int and native[key]==value,"Original native count differs: "+key)
    equal(native["phase_counts"],EXPECTED_PHASES,"Original phase counts differ")
    equal(native["phase_counts_observed"],EXPECTED_PHASES,"Actual phase observations differ")
    require(len(native["inputs"])==108 and len(native["artifacts"])==609,"Original closure counts differ")
    for name,row in native["inputs"].items():
        path=collection.repo/relative_name(name);require(row["path"]==str(path),"Native source path differs")
        require(collection.add(path,row)==collection.add(collection.work/"native-r1/source-inputs"/name),
                "Frozen native source snapshot differs")
    verify_artifact_inventory(collection,collection.work/"native-r1",native["artifacts"])
    equal(native["scope"],EXPECTED_NATIVE_SCOPE,"Frozen actual helpers scope differs")
    history=bind_source_history(collection,reports,native);builds=bind_builds(collection,native)
    for row in [native["loaded_subject"],native["loaded_linux"]]+[r["loaded"] for r in native["controls"]]:
        verify_loaded(collection,row)
    reference=bind_C_reference(collection,native)
    records=bind_native_journals(collection,native,reports)
    replays=bind_replays(collection,native,reports,builds)
    return {"original_native_counts":EXPECTED_NATIVE_COUNTS,"record_associations":records,
        "static_builds":builds,"original_subject_compiler_invocations":8,
        "original_gate_compiler_invocations":4,"original_C_compiler_invocations":1,
        "actual_C_reference":reference,"source_history":history,"saved_replays":replays,"scope":native["scope"],
        "new_compiler_calls":0,"new_target_calls":0,"new_C_calls":0,"new_getter_calls":0,
        "new_library_loads":0,"new_mapping_calls":0,"new_target_child_processes":0,
        "new_static_decoder_processes":0,"new_guest_calls":0,
        "original_oracle_interpreter_or_verifier_reexecuted":False}


def bind_recovered_runtime(collection,reports):
    recovery=reports["controller-recovery-r1/report.json"]
    require(recovery["status"]=="RECOVERED_SUCCESSFUL_PHASE_INPUTS_AND_STREAMS" and
        recovery["successful_jobs"]==5 and recovery["new_compiler_C_native_calls"]==
        recovery["new_source_interpreter_calls"]==0 and recovery["old_reports_modified"] is False and
        recovery["original_runtime_files_modified"] is False,"Original controller recovery scope differs")
    require([r["job_id"] for r in recovery["jobs"]]==list(RECOVERED_JOBS),
            "Original recovered job set differs")
    expected_sizes=(349,1172,1039,446,634);verified={};file_count=0
    for row,stdout_size in zip(recovery["jobs"],expected_sizes,strict=True):
        job=row["job_id"];directory=collection.work/"controller-recovery-r1/original-durable-files"/job
        parts={}
        for item in row["original_files"]:
            record=item["retained"];path=Path(record["path"])
            require(path.parent==directory and path.name not in parts and
                    item["original_runtime_path"].endswith("/jobs/"+job+"/"+path.name),
                    "Copied runtime file/job association differs")
            parts[path.name]=collection.add(path,record);file_count+=1
        required={"request.json","launch.json","started.json","child.json","exit.json","exit.witness.json",
                  "stdout.log","stderr.log"}
        require(set(parts)==required|({"stdin.bin"} if row["original_stdin"] is not None else set()),
                "Incomplete original durable runtime file set")
        request=strict(parts["request.json"]);launch=strict(parts["launch.json"])
        started=strict(parts["started.json"]);child=strict(parts["child.json"])
        status=strict(parts["exit.json"]);witness=strict(parts["exit.witness.json"])
        require(request["job_id"]==started["job_id"]==status["job_id"]==witness["job_id"]==job and
                request["launch_nonce"]==started["launch_nonce"]==status["launch_nonce"]==witness["launch_nonce"],
                "Original runtime job/nonce mismatch")
        require(launch["backend"]=="systemd" and launch["unit"]==request["unit"]=="hepta-runtime-job-"+job and
                request["terminal_publication_protocol"]==status["terminal_publication_protocol"]==
                witness["terminal_publication_protocol"]==1 and
                witness["exit_sha256"]==sha(parts["exit.json"]),"Original terminal witness differs")
        require(type(started["supervisor_pid"]) is int and started["supervisor_pid"]>0 and
                type(child["pid"]) is int and child["pid"]>0 and
                started["at_unix_ms"]<=status["at_unix_ms"] and
                status["exit_code"]==0 and status["timed_out"] is False and status["cancelled"] is False and
                status["output_complete"] is True and status["output_durable"] is True,
                "Recovered runtime completion differs")
        streams={}
        for channel,size in (("stdout",stdout_size),("stderr",0)):
            raw=parts[channel+".log"]
            require(status["log_bytes"][channel]["seen"]==status["log_bytes"][channel]["stored"]==len(raw)==size and
                status["log_synced"][channel] is True and status["log_truncated"][channel] is False and
                status["log_errors"][channel] is None,"Recovered original stream was incomplete")
            streams[channel]={"bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw)}
        equal(status,row["raw_terminal_metadata"],"Copied original terminal/report differs")
        require(row["complete_stdout_bytes"]==stdout_size and row["complete_stderr_bytes"]==0 and
            row["recovery_source"]=="Exact original durable runtime files, not a recreated tool-response envelope.",
            "Controller recovery was relabeled as an original MCP return")
        verified[job]={"original_runtime_files":row["original_files"],"original_request":row["original_runtime_request"],
            "original_stdin":row["original_stdin"],"status":status,"streams":streams,
            "evidence_kind":"Exact copied original runtime bytes; not reconstructed MCP envelopes."}
    require(file_count==44,"Original recovered file count differs")
    gaps=recovery["remaining_gaps"]
    require(type(gaps) is list and len(gaps)==3 and "1331930" in gaps[0] and
        "not reconstructed" in gaps[0] and "MCP start" in gaps[1] and
        "visible original transcript" in gaps[2],"Original controller recovery limitations changed")
    return {"report":identity(collection.work/"controller-recovery-r1/report.json"),
        "verified_original_runtime_jobs":verified,"copied_runtime_files":44,
        "remaining_gaps":gaps,"original_MCP_envelopes_reconstructed":False}

def bind_original_processes(documents):
    # These two data-preparation provenance exceptions are kept as different evidence classes.
    # They never waive the normal launch requirement for any build/native/replay process.
    missing_start="1a2c36520ab-49c7-199be"
    transient_start="1a2c37913fd-49c7-19c64"
    ordinary={k:v for k,v in EXPECTED_JOBS.items() if k not in (missing_start,transient_start)}
    terminal=process_bindings(documents,ordinary)
    observed=[r for doc in documents.values() for r in nested_objects(doc)]
    exceptional={}
    for job,kind in ((missing_start,"TERMINAL_AND_STREAMS_PRESENT_START_ENVELOPE_UNAVAILABLE"),
                     (transient_start,"INITIAL_LAUNCH_UNKNOWN_LATER_SAME_JOB_COMPLETE")):
        starts=[r for r in observed if isinstance(r.get("job"),dict) and r["job"].get("id")==job]
        if job==missing_start:require(starts==[],"Unexpected provenance change for unavailable original start")
        else:require(starts and all(r["job"].get("launch_state")=="launch_unknown" for r in starts),
                     "Original transient launch state was rewritten")
        statuses=[r for r in observed if r.get("job_id")==job and
            {"exit_code","output_complete","log_bytes"}<=set(r)]
        finals=[r for r in statuses if r.get("exit_code")==0 and r.get("output_complete") is True and
            r.get("timed_out") is False and all(r["log_bytes"][c]["seen"]==r["log_bytes"][c]["stored"] and
                r["log_synced"][c] is True and r["log_truncated"][c] is False and r["log_errors"][c] is None
                for c in ("stdout","stderr"))]
        require(finals,"Missing actual complete data-preparation terminal: "+job)
        reads=[r for r in observed if r.get("job_id")==job and {"stdout","stderr"}<=set(r) and
               all(isinstance(r[c],dict) for c in ("stdout","stderr"))]
        require(reads,"Missing original data-preparation complete streams: "+job)
        status=finals[-1]
        streams={c:assemble_process_channel(reads,c,status["log_bytes"][c]["stored"]) for c in ("stdout","stderr")}
        exceptional[job]={"evidence_class":kind,"original_start_responses":starts,"actual_terminal":status,
            "original_output_reads":reads,"verified_stream_assembly":streams,"expected_exit_code":0,
            "final_status":"SUCCEEDED","original_launched_envelope_claimed":False}
    require(len(terminal["verified_required_processes"])==27 and
        all(job in terminal["verified_required_processes"] for job in PRIMARY_JOBS),
        "A primary original build/native/replay launch is missing")
    terminal["preserved_exceptional_data_preparation_processes"]=exceptional
    terminal["original_processes_with_launched_envelope_and_complete_streams"]=27
    terminal["original_selected_processes_with_complete_terminal_and_streams"]=29
    terminal["original_launch_envelope_missing_jobs"]=[missing_start]
    terminal["original_transient_launch_unknown_later_succeeded_jobs"]=[transient_start]
    terminal["final_UNKNOWN_jobs"]=[]
    equal({j:r["exit_code"] for j,r in terminal["preserved_prior_nonzero_processes"].items()},
          {"1a2c3533207-49c7-19721":1},"Original prior pure-review failure differs")
    return terminal

def collect_tree(collection,directory,excluded=()):
    require(directory.is_dir() and not directory.is_symlink(),"Missing evidence directory: "+str(directory))
    for path in sorted(directory.rglob("*")):
        if any(path==p or path.is_relative_to(p) for p in excluded):continue
        require(not path.is_symlink(),"Symlink in retained evidence")
        if path.is_file():collection.add(path)

def load_catalogs(work,collection):
    catalogs={name:pinned(work,name,CATALOG_PINS) for name in CATALOG_PINS}
    inventory=catalogs["retainer-preparation-r1/input-inventory-r2.json"]
    require(inventory["files_count"]==len(inventory["files"])==6509 and
        inventory["total_bytes"]==104738927 and len(inventory["profile_files"])==8,
        "Frozen original file/profile inventory differs")
    require(inventory["excluded_unrelated_directory"]=="No sibling modules are included" and
        inventory["excluded_runtime_lock_name_prefix"]==".hepta-lock-","Original evidence boundary differs")
    expected_dirs=["build-r1","C-source-publication-r1","C-source-transfer-r1","controller-recovery-r1",
        "harness-source-preparation-r1","harness-source-publication-r1","harness-synthetic-preflight-r1",
        "host-reference-preparation-r1","independent-evaluator-review-r1","independent-native-harness-review-r1",
        "independent-source-review-r1","native-harness-preparation-r1","native-r1","preparation-r1",
        "producer-replay-r1","repo","root-replay-r1","source-eval-r1","source-preflight-r1",
        "source-publication-r1","terminal-provenance"]
    expected_root_files=["author-source-r1.json","case-model-preflight-r1.json","harness-synthetic-preflight-r1.json",
        "host-reference-preflight-r1.json","root-C-source-review-r1.json","root-harness-source-review-r1.json",
        "source-freeze-r1.json","workspace-r1.json"]
    equal(inventory["allowed_directories"],expected_dirs,"Original explicit directory scope differs")
    equal(inventory["allowed_root_files"],expected_root_files,"Original explicit root-file scope differs")
    files={}
    for row in inventory["files"]:
        name=relative_name(row["relative_path"])
        require(name not in files and row["path"]==str(work/name) and
            not Path(name).name.startswith(".hepta-lock-") and
            (name in expected_root_files or name.split("/")[0] in expected_dirs or
             name.startswith("retainer-preparation-r1/retained-original-donors/")),
            "Original inventory path escaped its exact scope")
        files[name]=row;collection.add(work/name,row)
    for row in inventory["profile_files"]:collection.add(row["path"],row)
    catalog=catalogs["retainer-preparation-r1/identity-catalog-r2.json"]
    process=catalogs["retainer-preparation-r1/process-discovery-r2.json"]
    require(len(catalog["document_names"])==len(set(catalog["document_names"]))==459,
            "Original JSON-document inventory differs")
    equal(catalog["negative_payload_documents"],EXPECTED_NEGATIVE_DOCUMENTS,"Negative raw payload set differs")
    equal(catalog["opaque_data_documents"],EXPECTED_OPAQUE_DOCUMENTS,"Historical data-only scope differs")
    reports={name:fixed_json(work,name,files) for name in catalog["document_names"]}
    for name,(size,digest) in PRIMARY_PINS.items():
        raw=collection.add(work/name);require(len(raw)==size and sha(raw)==digest,"Primary raw record changed: "+name)
    for name in CATALOG_PINS:collection.add(work/name)
    collection.bind_catalog(reports,catalog)
    equal(process["complete_processes"],EXPECTED_JOBS,"Original selected complete terminal set differs")
    equal(process["process_documents"],EXPECTED_PROCESS_DOCUMENTS,"Original process-document set differs")
    require(process["unclosed"]==[] and len(process["process_documents"])==29,
            "Unclosed selected original process")
    documents={name:fixed_json(work,name,files) for name in process["process_documents"]}
    terminal=bind_original_processes(documents)
    recovery=bind_recovered_runtime(collection,reports)
    terminal["controller_reset_runtime_recovery"]=recovery
    selected=set(EXPECTED_JOBS);recovered=set(recovery["verified_original_runtime_jobs"])
    require(len(selected|recovered)==31 and len(selected&recovered)==3,
            "Distinct original runtime/selected process count differs")
    terminal["distinct_selected_or_recovered_original_processes"]=31
    terminal["recovered_jobs_already_in_selected_process_set"]=sorted(selected&recovered)
    terminal["recovered_jobs_additional_to_selected_process_set"]=sorted(recovered-selected)
    terminal["protected_fork_children_are_not_durable_h_jobs"]=43
    return reports,process["process_documents"],terminal

def source_publication_plan(work,qualified,collection):
    names=qualified["source_history"]["source_names"]+[RETAINER_PATH]
    require(len(names)==len(set(names))==61,"Expected 60 published sources plus the new retainer")
    rows=[]
    for name in names:
        source=ROOT/name if name in (DOCUMENTATION,RETAINER_PATH) else work/"repo"/name
        raw=collection.add(source);target=ROOT/relative_name(name);allowed_path(target,(ROOT,))
        rows.append({"repository_path":name,"source_path":str(source),"publication_path":str(target),
            "bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw),"present_before_packaging":target.exists()})
        if target.exists():require(raw_regular(target)==raw,"Existing staging source differs")
    return rows

def process_compact(terminal):
    result={}
    for job,row in terminal["verified_required_processes"].items():
        result[job]={"evidence_class":"ORIGINAL_LAUNCHED_ENVELOPE_AND_COMPLETE_TERMINAL_STREAMS",
            "expected_exit_code":row["expected_exit_code"],"idempotency_key":row["start"]["job"]["idempotency_key"],
            "streams":{c:{k:row["verified_stream_assembly"][c][k] for k in ("bytes","sha256","original_read_count")}
                       for c in ("stdout","stderr")}}
    for job,row in terminal.get("preserved_exceptional_data_preparation_processes",{}).items():
        result[job]={"evidence_class":row["evidence_class"],"expected_exit_code":row["expected_exit_code"],
            "original_launched_envelope_claimed":False,"final_status":"SUCCEEDED",
            "streams":{c:{k:row["verified_stream_assembly"][c][k] for k in ("bytes","sha256","original_read_count")}
                       for c in ("stdout","stderr")}}
    return result


def preparation_processes(collection):
    docs={}
    prefixes=(collection.work/"retainer-preparation-r1",collection.work/"retainer-preparation-r2")
    for name in sorted(collection.files):
        path=Path(name)
        if not any(path.is_relative_to(p) for p in prefixes) or not path.name.endswith(".json"):continue
        if "acquisition" not in path.name and "receipt" not in path.name:continue
        docs[str(path.relative_to(collection.work))]=strict(collection.add(path))
    observed=[r for doc in docs.values() for r in nested_objects(doc)]
    expected={};original=set(EXPECTED_JOBS)|set(RECOVERED_JOBS)
    for row in observed:
        job=row.get("job_id")
        if isinstance(job,str) and job not in original and row.get("output_complete") is True and type(row.get("exit_code")) is int:
            require(job not in expected or expected[job]==row["exit_code"],"Conflicting new preparation terminal")
            expected[job]=row["exit_code"]
    terminal=process_bindings(docs,expected)
    terminal["kind"]="Additional retainer data-preparation processes; separate from original qualification."
    terminal["original_processes_excluded_from_new_preparation_count"]=sorted(original)
    return terminal,docs

def preflight(work,output):
    global WRITE_ROOT
    work=canonical(str(work));output=canonical(str(output));WRITE_ROOT=work
    require(ROOT==work/"publication-r1/repo","Use independent helpers final publication-r1 staging")
    allowed_path(output,(work/"retainer-preparation-r2",))
    require(not output.exists(),"Use a fresh preflight output")
    output.mkdir(parents=True,exist_ok=False);save(output/"retainer-source.py",raw_regular(Path(__file__)))
    failure={"schema":PLAN_SCHEMA,"status":"FAIL_PREFLIGHT","new_target_calls":0,"new_compiler_calls":0,
        "archive_created":False,"publication_copied":False}
    try:
        collection=Collector(work);reports,documents,terminal=load_catalogs(work,collection)
        qualified=qualification(collection,reports);source_plan=source_publication_plan(work,qualified,collection)
        collect_tree(collection,work/"retainer-preparation-r1")
        collect_tree(collection,work/"retainer-preparation-r2",excluded=(output,))
        for profile in collection.roots[1:]:collect_tree(collection,profile)
        preparation,preparation_docs=preparation_processes(collection)
        for path,row in collection.files.items():match_identity(raw_regular(Path(path)),row,path)
        for path,row in collection.system.items():match_identity(Path(path).read_bytes(),row,path)
        plan={"schema":PLAN_SCHEMA,"status":"READY_FOR_ROOT_REVIEW",
            "retainer_source":identity(Path(__file__)),"work_root":str(work),"publication_root":str(ROOT),
            "initial_original_file_inventory":identity(work/"retainer-preparation-r1/input-inventory-r2.json"),
            "initial_original_files":6509,"initial_original_bytes":104738927,
            "observed_files":collection.files,"system_prerequisites":collection.system,
            "owned_roots":[str(p) for p in collection.roots],"source_publication_plan":source_plan,
            "source_file_count":61,"text_artifact_count":8,"archive_part_bytes":PART_BYTES,
            "planned_publication_file_count":"61 sources + 8 text artifacts + actual archive part count",
            "qualification":qualified,"explicit_relative_field_bindings":collection.relative,
            "historical_identity_bindings":collection.historical,
            "original_identity_references_checked":10052,"generic_relative_identity_paths_allowed":False,
            "process_documents":{name:identity(work/name) for name in documents},
            "original_processes":process_compact(terminal),
            "original_selected_complete_terminals_with_streams":29,
            "original_launched_envelopes_with_complete_terminal_streams":27,
            "original_selected_failed_processes":1,
            "original_start_envelope_missing":terminal["original_launch_envelope_missing_jobs"],
            "original_launch_unknown_later_completed":terminal["original_transient_launch_unknown_later_succeeded_jobs"],
            "controller_runtime_recovery":terminal["controller_reset_runtime_recovery"],
            "distinct_original_selected_or_recovered_jobs":31,
            "additional_preparation_processes":process_compact(preparation),
            "additional_preparation_process_documents":{name:identity(work/name) for name in preparation_docs},
            "protected_fork_children_are_separate":43,
            "original_raw_JSON_and_u64_bytes_preserved":True,"signed_mmap_fd_minus_one_preserved":True,
            "preflight_scope":"Saved bytes and associations only; no archive/copy or old interpreter/oracle/verifier/compiler/decoder/target/C/getter/library/mapping/child/guest execution.",
            "archive_created":False,"publication_copied":False,"new_target_calls":0,"new_compiler_calls":0,
            "new_static_decoder_processes":0,"new_target_child_processes":0,"git_refs_updated":0}
        path=output/"retention-plan.json";save(path,dumps(plan))
        report={"schema":PLAN_SCHEMA,"status":"PASS_PREFLIGHT","plan":identity(path),
            "retainer_source":identity(Path(__file__)),"original_reports":459,"original_identity_references":10052,
            "explicit_relative_fields":len(collection.relative),"historical_identity_bindings":121,
            "original_selected_complete_terminals_with_streams":29,
            "original_launched_envelopes_with_complete_terminal_streams":27,
            "original_selected_failed_processes":1,"distinct_original_selected_or_recovered_jobs":31,
            "original_start_envelope_missing":terminal["original_launch_envelope_missing_jobs"],
            "original_launch_unknown_later_completed":terminal["original_transient_launch_unknown_later_succeeded_jobs"],
            "additional_completed_preparation_processes":len(preparation["verified_required_processes"]),
            "protected_fork_children":43,"observed_logical_files":len(collection.files),
            "observed_logical_bytes":sum(r["bytes"] for r in collection.files.values()),
            "unique_payloads":len(collection.objects),"planned_source_files":61,"planned_text_artifacts":8,
            "archive_part_bytes":PART_BYTES,"planned_publication_file_count":plan["planned_publication_file_count"],
            "original_native_counts":EXPECTED_NATIVE_COUNTS,"replay_reports":qualified["saved_replays"],
            "record_associations":qualified["record_associations"],"archive_created":False,"publication_copied":False,
            "new_compiler_calls":0,"new_HIA_C_getter_calls":0,"new_library_mapping_guest_calls":0,
            "new_target_child_processes":0,"new_static_decoder_processes":0,"git_refs_updated":0}
        save(output/"preflight-report.json",dumps(report))
        print(json.dumps({k:v for k,v in report.items() if k not in
            ("replay_reports","record_associations","original_native_counts")},sort_keys=True))
    except BaseException as error:
        failure["error"]=repr(error);save(output/"preflight-failure.json",dumps(failure));raise

def restore_plan_collection(plan):
    work=canonical(plan["work_root"])
    require(plan["schema"]==PLAN_SCHEMA and plan["status"]=="READY_FOR_ROOT_REVIEW",
        "A completed reviewed preflight plan is required")
    require(ROOT==canonical(plan["publication_root"])==work/"publication-r1/repo","Wrong final staging")
    match_identity(raw_regular(Path(__file__)),plan["retainer_source"],"Reviewed retainer source")
    require(plan["source_file_count"]==61 and plan["text_artifact_count"]==8 and
        plan["archive_part_bytes"]==PART_BYTES and plan["archive_created"] is False and
        plan["publication_copied"] is False,"Reviewed publication scope differs")
    collection=Collector(work);equal([str(p) for p in collection.roots],plan["owned_roots"],"Plan roots differ")
    for name,row in plan["observed_files"].items():collection.add(name,row)
    for name,row in plan["system_prerequisites"].items():collection.add(name,row)
    collection.relative=plan["explicit_relative_field_bindings"];collection.historical=plan["historical_identity_bindings"]
    require(len(collection.historical)==121 and plan["original_identity_references_checked"]==10052,
        "Fixed historical identity table differs")
    return collection



def readme(summary):
    a=summary["archive"];parts=summary["archive_parts"]
    part_rows="\n".join("| "+Path(p["path"]).name+" | "+str(p["bytes"])+" | "+p["sha256"]+" |" for p in parts)
    return f"""# Ordinary parse_option_str / next_arg evidence

The preserved native campaign contains 5,264 ordinary, 128 geometry, seven original
sequential, six extra reuse, 43 protected child, and three incorrect-source calls.
The actual totals are 5,448 correct / 5,451 total HIA calls, 5,451 C-wrapper calls,
5,451 immediately adjacent getter calls, 5,312 original algorithm entries,
32,706 attempt/return events, four caller input updates, and 21,772 allocation
occurrences. The getter upper word is fixed zero; no WARN counter exists.

All 108 frozen inputs, 609 native artifacts, four builds/eight export paths and
30 actual C depfile inputs are retained. Three whole original C units and seven
exact regions were used. Whole vsprintf.c, string.c and string_helpers.c were not
compiled. The existing 65,536-byte stack gate is unchanged; parse/next_arg require
13,936/19,552 bytes. Two original saved public replays each consumed 747 files,
rejected 380 malformed records, blocked four forbidden-execution probes and used
four restricted static decoder subprocesses. They made no new target/C/getter/
compiler/library calls. The retainer does not rerun those replays or decoders.

## Separate source and synthetic stages

The saved pure Python source campaign contains 5,280 source calls and 10,564 events,
including four caller updates. All 5,135 unique gzip load traces (9,553,926 compressed
bytes) remain present. Data verification reconstructs every root with four-byte load
records and stores at their saved loads_before positions; it does not interpret HIA.
The 5,280 corresponding source/native inputs and outcomes are associated exactly.
Synthetic reader records remain synthetic and original KUnit literals remain data.
No original kernel test or consumer was executed.

The three historical SOURCE_ONLY commits are {SOURCE_COMMIT} (18 files),
{REFERENCE_SOURCE_COMMIT} (38 C files), and {HARNESS_SOURCE_COMMIT} (four harness files).
Their original prose and reports remain separate from final publication documents.

## Process provenance

Twenty-nine selected original processes have complete terminals and full streams;
27 have launched start envelopes. Job 1a2c36520ab-49c7-199be lacks its original
start envelope in those documents. The root C writer 1a2c37913fd-49c7-19c64 first
reported launch_unknown, then completed the same job with exit 0 and full streams;
it is not a final UNKNOWN task.

Controller recovery retains 44 exact runtime files for five original successful
jobs. Three overlap the selected set and two are additional, for 31 distinct jobs.
These are original runtime files, not recreated MCP response envelopes. The source
interpreter start recovered verbatim from the visible transcript is labeled.
A 1,331,930-character author request was rejected before a job existed; its full
request body was not saved before controller reset. Its surviving original rejection
metadata is retained, and missing bytes are not invented. One prior pure-review
process remains a recorded exit-1 failure. New data-preparation jobs are separate.

## Complete archive

Full archive: **{a['bytes']} bytes**  
SHA-256: **{a['sha256']}**  
Git blob: **{a['git_blob']}**

archive-parts.json specifies {len(parts)} ordered parts, each at most {PART_BYTES}
bytes, with exact offsets/lengths/SHA/Git identities and the full concatenated-stream
identity. The original compressed stream bytes are unchanged by splitting.

| Part | Bytes | SHA-256 |
| --- | ---: | --- |
{part_rows}

There are {summary['logical_files']} logical files / {summary['unique_objects']}
unique objects, {summary['logical_bytes']} logical / {summary['unique_bytes']} unique
bytes. The archive reader reads every part and every member, without extracting.
Original absolute paths are provenance labels only. Owned payloads are limited to
the helpers work root and two exact compiler profile roots; /usr entries are
system prerequisites. Other modules and stopped tasks are not traversed.

    python3 -I -S -B tools/retain_linux_cmdline_helpers_v1_evidence.py \\
      --verify-archive validation/native-linux-cmdline-helpers-v1-20261228/archive-parts.json \\
      --expected-sha256 {a['sha256']}

Eight text artifacts accompany the parts: manifest.json, archive-parts.json,
native-report.json, saved-replay-report.json, process-observations.json,
terminal-statuses.json, summary.json and README.md. The native/producer reports are
exact raw byte copies; the complete root replay is also archived. Original JSON
and all u64 text remain unchanged. The package operation's own final terminal is
saved separately after packaging, because it cannot be inside its own completed
archive.

No old interpreter/oracle/verifier, compiler, decoder, C/HIA/getter, library, mapping,
child or guest is executed by retention. Global Linux acceptance remains HOLD and
default-runtime adoption false. This evidence concerns ordinary owned resident
buffers in userspace; it does not claim kernel integration, concurrency, arbitrary
aliasing, intermediate native-store tracing, physical operations or guest coverage.
"""



def package(plan_path,output,extra_evidence):
    global WRITE_ROOT
    plan_path=canonical(str(plan_path));plan_raw=raw_regular(plan_path);plan=strict(plan_raw)
    collection=restore_plan_collection(plan);work=collection.work;WRITE_ROOT=work
    output=canonical(str(output));allowed_path(output,(ROOT/"validation",))
    require(not output.exists(),"Packaging requires a fresh validation output")
    require(plan_path.is_relative_to(work/"retainer-preparation-r2"),"Use the reviewed preflight plan")
    collection.add(plan_path)
    for row in plan["source_publication_plan"]:
        source=canonical(row["source_path"]);target=canonical(row["publication_path"])
        require(target==ROOT/relative_name(row["repository_path"]),"Publication destination differs")
        allowed_path(target,(ROOT,));raw=collection.add(source,row)
        if target.exists():require(raw_regular(target)==raw,"Existing final source differs")
        else:save(target,raw)
        collection.add(target,row)
    collect_tree(collection,work/"retainer-preparation-r1")
    collect_tree(collection,work/"retainer-preparation-r2")
    for path in extra_evidence:
        path=canonical(str(path));allowed_path(path,(work,))
        require(path!=work and str(path.relative_to(work)).split("/")[0].startswith(
            ("independent-","root-","terminal-provenance","retainer-preparation-")),
            "Extra evidence must be separately named preparation/acquisition/review material")
        if path.is_dir():collect_tree(collection,path)
        else:collection.add(path)
    documents={name:strict(collection.add(work/relative_name(name),row))
               for name,row in plan["process_documents"].items()}
    terminal=bind_original_processes(documents)
    equal(process_compact(terminal),plan["original_processes"],"Original process observations changed")
    require(terminal["launches_without_complete_terminal_in_selected_documents"]==[],
            "An original known job lost its terminal")
    terminal["controller_reset_runtime_recovery"]=plan["controller_runtime_recovery"]
    terminal["distinct_selected_or_recovered_original_processes"]=31
    terminal["protected_fork_children_are_not_durable_h_jobs"]=43
    preparation,preparation_docs=preparation_processes(collection)
    observations={"schema":"heptakernel.cmdline-helpers-complete-process-documents.v1",
        "documents":{name:{"identity":identity(work/name),"original_utf8":raw_regular(work/name).decode("utf-8")}
                     for name in plan["process_documents"]},
        "original_selected_complete_terminals_with_streams":29,"original_launched_envelope_processes":27,
        "original_start_envelope_missing":plan["original_start_envelope_missing"],
        "original_launch_unknown_later_completed":plan["original_launch_unknown_later_completed"],
        "controller_runtime_recovery":plan["controller_runtime_recovery"],
        "distinct_original_selected_or_recovered_jobs":31,"protected_fork_children_separately_retained":43,
        "additional_preparation_documents":{name:{"identity":identity(work/name),
            "original_utf8":raw_regular(work/name).decode("utf-8")} for name in preparation_docs},
        "additional_completed_preparation_processes":len(preparation["verified_required_processes"]),
        "original_u64_text_not_reformatted":True,"signed_mmap_fd_minus_one_preserved":True,
        "original_request_and_API_documents_retained_as_recorded":True,
        "new_target_calls":0,"new_compiler_calls":0,
        "package_own_terminal_saved_after_completion_outside_its_archive":True}
    terminal["additional_retainer_preparation"]=preparation
    qualified=plan["qualification"]
    manifest={"schema":SCHEMA,"files":collection.files,"system_prerequisites":collection.system,
        "owned_roots":[str(p) for p in collection.roots],"original_work_root":str(work),
        "original_repository_root":str(work/"repo"),"publication_repository_root":str(ROOT),
        "qualification":qualified,"scope":qualified["scope"],"preflight_plan":identity(plan_path),
        "relative_field_bindings":collection.relative,"historical_identity_bindings":collection.historical,
        "generic_relative_identity_paths_allowed":False,"original_raw_unsigned_and_signed_integer_text_preserved":True,
        "original_process_provenance_limits":{
            "missing_start":plan["original_start_envelope_missing"],
            "launch_unknown_later_completed":plan["original_launch_unknown_later_completed"],
            "controller_gaps":plan["controller_runtime_recovery"]["remaining_gaps"]},
        "new_target_calls":0,"new_compiler_calls":0,"new_target_child_processes":0,"new_static_decoder_processes":0,
        "archive_reader_scope":"All byte identities, with no extraction or old proof/oracle/decoder/native execution."}
    output.mkdir(parents=True,exist_ok=False);allowed_path(output,(ROOT/"validation",))
    manifest_raw=dumps(manifest);save(output/"manifest.json",manifest_raw)
    archive_directory=work/"publication-r1/archive-work-r1"
    require(not archive_directory.exists(),"Use a fresh complete-archive work directory")
    archive_directory.mkdir(parents=True,exist_ok=False);allowed_path(archive_directory,(work,))
    archive_path=archive_directory/"evidence.tar.xz"
    with tarfile.open(archive_path,"x:xz",preset=6,format=tarfile.USTAR_FORMAT) as archive:
        entries=[("manifest.json",None,manifest_raw)]+[
            ("objects/"+digest,collection.objects[digest],None) for digest in sorted(collection.objects)]
        for name,path,inline in entries:
            raw=inline if path is None else raw_regular(path)
            if path is not None:require(sha(raw)==name[8:],"Payload changed before archive write")
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
            archive.addfile(info,io.BytesIO(raw))
    complete=raw_regular(archive_path)
    require(0<len(complete)<=512*1024*1024,"Complete archive exceeds this format's size limit")
    parts=[];offset=0
    while offset<len(complete):
        index=len(parts);name="evidence.tar.xz.part-%04d"%index
        chunk=complete[offset:offset+PART_BYTES];save(output/name,chunk)
        parts.append({"index":index,"name":name,"offset":offset,"bytes":len(chunk),"sha256":sha(chunk),"git_blob":git(chunk)})
        offset+=len(chunk)
    descriptor={"schema":PART_SCHEMA,"archive":archive_identity(complete),"part_bytes":PART_BYTES,
        "parts":parts,"part_count":len(parts),
        "reassembly":"Concatenate parts in index order without modifying any byte."}
    save(output/"archive-parts.json",dumps(descriptor))
    verified=verify_archive(output/"archive-parts.json",sha(complete))
    require(archive_identity(raw_regular(archive_path))==descriptor["archive"],"Local complete stream changed")
    for name,row in collection.files.items():match_identity(raw_regular(Path(name)),row,"After packaging: "+name)
    require(raw_regular(plan_path)==plan_raw,"Reviewed preflight plan changed")
    save(output/"native-report.json",raw_regular(work/NATIVE_REPORT))
    save(output/"saved-replay-report.json",raw_regular(work/REPLAY_REPORTS[0]))
    save(output/"process-observations.json",dumps(observations));save(output/"terminal-statuses.json",dumps(terminal))
    artifact_count=8+len(parts);publication_count=61+artifact_count
    summary=dict(verified,manifest=identity(output/"manifest.json"),preflight_plan=identity(plan_path),
        complete_local_archive=identity(archive_path),native_report=identity(work/NATIVE_REPORT),
        producer_saved_replay=identity(work/REPLAY_REPORTS[0]),root_saved_replay=identity(work/REPLAY_REPORTS[1]),
        final_source_files=plan["source_publication_plan"],explicit_relative_identity_fields=len(collection.relative),
        historical_identity_bindings=121,original_identity_references_checked=10052,
        original_selected_complete_terminals_with_streams=29,original_launched_envelope_processes=27,
        original_start_envelope_missing=plan["original_start_envelope_missing"],
        original_launch_unknown_later_completed=plan["original_launch_unknown_later_completed"],
        distinct_original_selected_or_recovered_jobs=31,protected_fork_children=43,
        source_file_count=61,text_artifact_count=8,archive_part_count=len(parts),artifact_count=artifact_count,
        publication_file_count=publication_count,original_reports_and_bytes_unchanged=True,
        original_oracle_interpreter_or_verifier_reexecuted=False)
    save(output/"summary.json",dumps(summary));save(output/"README.md",readme(summary).encode())
    require({p.name for p in output.iterdir()}==TEXT_ARTIFACTS|{p["name"] for p in parts},
            "Published text/part artifact set differs")
    def publication_row(name,path):
        row=identity(path)
        return {"repository_path":name,"local_path":row["path"],"bytes":row["bytes"],
            "sha256":row["sha256"],"git_blob":row["git_blob"]}
    inventory={"schema":"heptakernel.linux-cmdline-helpers-publication.v1",
        "files":[publication_row(row["repository_path"],Path(row["publication_path"]))
                 for row in plan["source_publication_plan"]]+[
                 publication_row(str(path.relative_to(ROOT)),path) for path in sorted(output.iterdir())],
        "source_file_count":61,"text_artifact_count":8,"archive_part_count":len(parts),
        "artifact_count":artifact_count,"file_count":publication_count,"source_only_commit":SOURCE_COMMIT,
        "reference_source_only_commit":REFERENCE_SOURCE_COMMIT,"harness_source_only_commit":HARNESS_SOURCE_COMMIT,
        "native_evidence_commit":None,"all_local_paths_in_publication_staging":True,
        "original_snapshot_unchanged":True,"git_refs_updated":0}
    require(len(inventory["files"])==len({r["repository_path"] for r in inventory["files"]})==publication_count,
            "Final publication path count differs")
    inventory_path=work/"publication-r1/publication-inventory-r1.json";save(inventory_path,dumps(inventory))
    print(json.dumps({"status":"PASS","archive":descriptor["archive"],
        "archive_descriptor":identity(output/"archive-parts.json"),"archive_parts":verified["archive_parts"],
        "summary":identity(output/"summary.json"),"inventory":identity(inventory_path),
        "logical_files":verified["logical_files"],"unique_objects":verified["unique_objects"],
        "logical_bytes":verified["logical_bytes"],"unique_bytes":verified["unique_bytes"],
        "publication_files":publication_count,"new_target_calls":0,"new_compiler_calls":0,"git_refs_updated":0},sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--preflight-output", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--extra-evidence", type=Path, action="append", default=[])
    parser.add_argument("--verify-archive", type=Path)
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    if args.verify_archive:
        require(args.work is None and args.preflight_output is None and args.plan is None and
                args.output is None and not args.extra_evidence,
                "Archive verification accepts no destinations or source roots")
        print(json.dumps(verify_archive(args.verify_archive, args.expected_sha256), sort_keys=True))
    elif args.preflight_output:
        require(args.work is not None and args.plan is None and args.output is None and
                args.expected_sha256 is None and not args.extra_evidence,
                "Pure preflight requires --work and a fresh --preflight-output")
        preflight(args.work, args.preflight_output)
    else:
        require(args.plan is not None and args.output is not None and args.work is None and
                args.expected_sha256 is None,
                "Packaging requires the reviewed --plan and fresh --output")
        package(args.plan, args.output, args.extra_evidence)

if __name__ == "__main__":
    main()
