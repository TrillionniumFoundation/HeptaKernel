#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain frozen ordinary get_options qualification as exact raw bytes.
Pure preflight binds historical files, actual call records, saved guards and process
receipts. Packaging creates a content-addressed archive; the reader hashes every
member without extracting it. No oracle, original verifier, decoder, compiler,
HIA/C/getter, target library, mapping, child or guest is executed by this tool.
"""
from __future__ import annotations
import argparse, collections, gzip, hashlib, io, json, os, re, stat, struct, sys, tarfile, difflib
from pathlib import Path
if not __debug__: raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-cmdline-options-retained-evidence.v1"
PLAN_SCHEMA="heptakernel.linux-cmdline-options-retention-plan.v1"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
SOURCE_COMMIT="728a6c966a2c349ad90fccba72168985b71df5ca"
SOURCE_TREE="48c69c7059efda3b294bfb1eee39dd956413b6f6"
REFERENCE_SOURCE_COMMIT="84cd3b83ff912693a70d7c60f941473a6ca8a643"
REFERENCE_SOURCE_TREE="74c09df3f07defca7f559837ff233c337f7ef1e6"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
RETAINER_PATH="tools/retain_linux_cmdline_options_v1_evidence.py"
DOCUMENTATION="docs/native-linux-cmdline-options-v1.md"
NATIVE_REPORT="native-r1/report.json"
REPLAY_REPORTS=("producer-saved-replay-r1/report.json","root-saved-replay-r1/report.json")
CATALOG_PINS={
  "retainer-preparation-r1/input-inventory-r3.json": [
    628190,
    "e7a18552b9d7c4b251ed3aab3c8dc342f4b3cb9e0806646b858f10d3ed5d86c4"
  ],
  "retainer-preparation-r1/identity-catalog-r2.json": [
    5146346,
    "bf66cfa46f61b742baa300776ef737494548d8b1a66fb2418039d74bd5471c7c"
  ],
  "retainer-preparation-r1/process-discovery-r2.json": [
    388711,
    "ba413dffce909e2f42b1a11bbac3b094d2f5c8c1b551023ed6d76c097f01d5ab"
  ]
}
PRIMARY_PINS={
  "native-r1/report.json": [
    389334,
    "eb1dfbb50915274385d47ebc2ac36b47fbe08def8075dd4a7870f90701d5e59a"
  ],
  "producer-saved-replay-r1/report.json": [
    265335,
    "f0b1de206a8dd171765c4d0238f71748deabdd607836e3af90f6c043c4991356"
  ],
  "root-saved-replay-r1/report.json": [
    265331,
    "198599fa0e440254b26a79b475df811f7109800b211efed88563274c923d85dc"
  ],
  "source-eval-r1/report.json": [
    51733,
    "00d0d75d934ce4aa39045fd206743369c617508b2dd0eecd1cf7414b4eea9540"
  ],
  "candidate-readback-r1/report.json": [
    10527,
    "c0253e37ac55819fd882d6d9cdc6b27c3b476dc589a9dbdc43d1d3e8aa049e98"
  ],
  "publication-reference-harness-source-only-r1/candidate-readback-r1/report.json": [
    14828,
    "2691c9db13c7633dcbe70abeae62eac77d67a70dfe1eb7a15d3a7714aad82893"
  ],
  "root-native-source-review-r2.json": [
    3585,
    "3e9c77bdfb2e96b63fbc33eda7ffa611336f7a24e2d449a03612fa164ce6d93d"
  ],
  "memory-reader-independent-review-by-uname-r1.json": [
    7282,
    "67fdcbcd82db01fa4c72ce84eba2f2560b87efb39cc8964f804abfd1bbbaad08"
  ],
  "main-make-independent-review-by-toolchain-r1.json": [
    10551,
    "4adf8d368eb985220d8b60e7aa5cab30b7e397af4b18665da0414b51b32657c2"
  ]
}
PRIMARY_ACQUISITION_PINS={
  "terminal-provenance/root-build-native-saved-replay-acquisition-r1.json": [
    55258,
    "d8bc6145ab503bfcaa63139d43ad38f4f7bfa2c3980eb2b524f1d55216e42ffd"
  ],
  "terminal-provenance/producer-saved-replay-acquisition-r1.json": [
    10598,
    "6013bbe387dfad9c77493123af0b0d3bb6d190f60df8a73108f0fb86b2c99c80"
  ],
  "terminal-provenance/root-complete-native-and-replay-readback-acquisition-r1.json": [
    881151,
    "ad9e5d30cf5a8df0db73ec521677d675ecd35733350fcf7f206a1e671ad1d128"
  ],
  "candidate-readback-r1/root-publication-acquisition-r1.json": [
    1288845,
    "b1499ece1e71e29832365cbe67d6d5f44cf8de812f4de7993f0ab839589a691d"
  ],
  "publication-reference-harness-source-only-r1/root-publication-acquisition-r1.json": [
    572794,
    "023940d0fe5a1a7bef78aa1ebd9ec7b0a149d408f003522eb602b5d91416add9"
  ]
}
EXPECTED_JOBS={
  "1a2c2fbdd41-49c7-18b8b": 0,
  "1a2c3035c85-49c7-18c7b": 0,
  "1a2c305ed30-49c7-18cd0": 0,
  "1a2c308893b-49c7-18d27": 0,
  "1a2c314e44a-49c7-18ec0": 0,
  "1a2c31b4cbd-49c7-18fb1": 0,
  "1a2c321d44b-49c7-1909e": 0,
  "1a2c325c012-49c7-19152": 0,
  "1a2c335be53-49c7-19316": 0,
  "1a2c3366e81-49c7-19325": 1,
  "1a2c337bc68-49c7-1935e": 0,
  "1a2c338b697-49c7-19385": 0,
  "1a2c338ecbf-49c7-1938d": 0,
  "1a2c33af2ad-49c7-193d3": 0,
  "1a2c33e52ef-49c7-1943a": 0,
  "1a2c344c536-49c7-194d8": 0,
  "1a2c3456d6a-49c7-194f9": 0,
  "1a2c3480883-49c7-19561": 0,
  "1a2c349aca1-49c7-195a0": 0,
  "1a2c34c0190-49c7-195e7": 0,
  "1a2c34ca7ac-49c7-1960f": 0,
  "1a2c34ce843-49c7-19619": 1,
  "1a2c34d8f43-49c7-19631": 0
}

UNKNOWN_DATA_OPERATION="heptakernel-b6dee9659703-options-root-complete-report-readback-acquisition-r1"
UNKNOWN_CONTEXT="retainer-preparation-r1/root-data-writer-unknown-context-r1.json"
PRIMARY_JOBS=("1a2c3456d6a-49c7-194f9","1a2c349aca1-49c7-195a0",
              "1a2c34c0190-49c7-195e7","1a2c34ca7ac-49c7-1960f")
GET_OPTIONS="native_linux_get_options_v1"
EXPORTS={GET_OPTIONS:{"effects":14,"parameters":[6,1,7]}}
ORACLE_MAP={GET_OPTIONS:"reference_linux_get_options_v1"}
GETTER="reference_linux_cmdline_options_observations_v1"
BAD_SHAPE=(1<<64)-256
CASE_FIELDS=("id","family","export","captured_hex","raw_nints","initial_output_hex")
VARIANT_SOURCES={
 "correct":"70415914baccacfbc9e1e0adc737ee33089df357b30f282b9d4e8304b0b5969f",
 "range-diff-wrap":"9dce152c3b209583dc9b84c7c72417de70654cf2bfdbb947f93a9135d193b1ad",
 "drop-attempt-write":"30d42e460e65222e5bd6acef00352cf1797af6690765026e8adef91780aa42d7",
 "unsigned-count-guard":"655a80e3b846ac2022b331683ec8c88db400fdadffa1e5dceb3656f1eca96b8b"}
EXPECTED_NATIVE_COUNTS={
 "ordinary_calls":5183,"geometry_calls":144,"reuse_calls":17,"protected_calls":44,
 "subject_calls":5388,"incorrect_variant_calls":3,"total_hia_calls":5391,
 "linux_wrapper_calls":5391,"linux_getter_calls":5391,"linux_original_algorithm_entries":4972,
 "linux_warning_requests":0,"actual_native_entry_calls":16173,"actual_call_events":32346,
 "between_call_update_events":13,"independent_guarded_allocations":21512}
EXPECTED_PHASES={phase+"-"+kind:count for phase,count in
 (("ordinary",5183),("geometry",144),("reuse",17),("protected",44),("incorrect",3))
 for kind in ("HIA","wrapper","getter")}
CURRENT_READER_PIN=(32660,"157acb4cc64e9827bf6e84bd77ca126f21dfd91bab22d5efcb9d4a80d3e1f018")
OLD_READER_PIN=(32650,"8b89ad1a93a4bc73f6bbd081ef846f7c3258d9a34a81b3e86f2a59f98b40503a")
CURRENT_HARNESS_PIN=(62223,"e18dbc3514d812b4e7e2fb78e7b81caa50b5e57e933564b4c81d4c72b9524d73")
NATIVE_SOURCE_FILES=("tests/test_linux_cmdline_options_v1_native.py",
 "tests/linux_cmdline_options_v1_memory.py","tests/replay_linux_cmdline_options_v1.py",
 "tools/linux_cmdline_options_v1.mk")
ARTIFACTS={"manifest.json","evidence.tar.xz","native-report.json","saved-replay-report.json",
 "process-observations.json","terminal-statuses.json","summary.json","README.md"}
EXPECTED_NATIVE_SCOPE=json.loads("{\"accepted_owned_view_lengths_fully_resident\":true,\"actual_C_dependency_files\":27,\"allocation_extra_alignment_bytes\":7,\"checked_range_difference_separate\":true,\"compiled_vsprintf_regions\":[\"simple_strntoull\",\"simple_strtoull\",\"simple_strtoul\",\"simple_strtol\"],\"compiled_whole_original_units\":[\"lib/cmdline.c\",\"lib/kstrtox.c\",\"lib/ctype.c\"],\"complete_raw_nints_retained\":true,\"complete_readonly_input_and_output_observed\":true,\"complete_vsprintf_original_retained\":true,\"counter_thread_safety_claimed\":false,\"default_runtime_adopted\":false,\"extracted_original_range_rows\":27,\"full_linux_acceptance\":\"HOLD\",\"guard_minimum_bytes_per_side\":32,\"guarded_live_disjoint_roots\":true,\"guest_calls\":0,\"ignored_input_suffix_preserved\":true,\"input_owned_length_maximum\":4096,\"input_owned_length_minimum\":0,\"intermediate_memory_writes_observed\":false,\"kernel_warning_output_integrated\":false,\"logical_parameters\":{\"native_linux_get_options_v1\":[6,1,7]},\"main_prose_is_runtime_input\":false,\"negative_final_count_bit_patterns_preserved\":true,\"nints_projection\":\"signed32 of raw_nints low32\",\"ordinary_allocations_per_triplet\":{\"native_linux_get_options_v1\":4},\"ordinary_counter_wrap\":\"-fno-strict-overflow and -fwrapv\",\"original_C_all_complete_int_slots_initialized_from_output\":true,\"original_C_all_complete_int_slots_unconditionally_copied_back\":true,\"original_C_userspace_only\":true,\"original_consumer_executed\":false,\"original_entry_admission\":\"Shape/capacity plus conditional NUL; quick paths and all syntax/count/range outcomes enter once when admitted.\",\"original_kernel_tests_executed\":false,\"original_random_generator_calls\":0,\"output_multiple_of_four_required\":false,\"output_owned_length_maximum\":4096,\"output_owned_length_minimum\":4,\"parsing_path\":\"zero or >=2; first in-view NUL required after shape/capacity\",\"partial_tail_and_untouched_slots_preserved\":true,\"physical_argument_words\":{\"native_linux_get_options_v1\":5},\"physical_memory_operations\":false,\"positive_nints_capacity\":\"nints <= floor(output_length/4)\",\"protected_boundary_campaign\":\"ordinary host mappings in isolated fork children\",\"protected_inaccessible_cases\":\"Explicit raw-ABI access-order probes; inaccessible bytes are not claimed resident or observed during target calls.\",\"protected_no_access_categories\":[\"shape\",\"empty-parsing-input\",\"missing-NUL-output\",\"quick-input\"],\"quick_path\":\"negative nints or one; zero only first LE32; no input data read\",\"requested_alignments\":[0,1,2,3,4,5,6,7],\"returned_cursor_is_stopping_offset\":true,\"serial_wrapper_getter_pairing\":true,\"uncounted_attempt_and_range_writes_preserved\":true,\"warning_request_counter_present\":false,\"warning_upper_word_observed\":true,\"whole_vsprintf_translation_unit_compiled\":false,\"wrapper_entry_counter_observed\":true}")
EXPECTED_NEGATIVE_DOCUMENTS=[
  "harness-preparation-r1/diagnostic-controls-r1.json",
  "harness-synthetic-preflight-r2/synthetic-malformed-controls.json",
  "producer-saved-replay-r1/malformed-record-controls.json",
  "root-saved-replay-r1/malformed-record-controls.json"
]
EXPECTED_OPAQUE_DOCUMENTS=[
  "harness-preparation-r1/donors/harness-synthetic-preflight-r1.json",
  "retainer-preparation-r1/retained-original-donors/scalar-host-reference-lock.json",
  "retainer-preparation-r1/retained-original-donors/scalar-workspace.json",
  "retainer-preparation-r1/retained-original-donors/uuid-build-report.json"
]
EXPECTED_PROCESS_DOCUMENTS=[
  "candidate-readback-r1/root-publication-acquisition-r1.json",
  "candidate-readback-r1/terminal-acquisition-r1.json",
  "harness-preparation-r1/handoff-acquisition-r2.json",
  "harness-preparation-r1/terminal-acquisition-r1.json",
  "harness-preparation-r1/terminal-acquisition-r2.json",
  "model-preparation-r1/author-acquisition-r1.json",
  "model-preparation-r1/model-acquisition-r1.json",
  "publication-reference-harness-source-only-r1/candidate-readback-r1/terminal-acquisition-r1.json",
  "publication-reference-harness-source-only-r1/closure-terminal-acquisition-r1.json",
  "publication-reference-harness-source-only-r1/inventory-terminal-acquisition-r1.json",
  "publication-reference-harness-source-only-r1/root-publication-acquisition-r1.json",
  "reference-preparation-r1/terminal-acquisition-r1.json",
  "root-native-source-review-acquisition-r1.json",
  "source-eval-preparation-r1/evaluation-acquisition-r1.json",
  "source-finalization-r1/github-receipt-retention-terminal-r1.json",
  "source-finalization-r1/terminal-acquisition-r1.json",
  "source-preparation-r1/workspace-acquisition-r1.json",
  "terminal-provenance/producer-saved-replay-acquisition-r1.json",
  "terminal-provenance/producer-saved-replay-receipt-failed-attempt-r1.json",
  "terminal-provenance/producer-saved-replay-receipt-writer-acquisition-r2.json",
  "terminal-provenance/root-build-native-saved-replay-acquisition-r1.json"
]
WRITE_ROOT=None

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
def verify_archive(path,expected_sha256=None):
    path=Path(path).resolve();original=identity(path)
    if expected_sha256 is not None:require(original["sha256"]==expected_sha256,"Archive SHA differs")
    objects=None;manifest=None;seen=set();total=0
    with tarfile.open(path,"r:xz") as archive:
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
    require(identity(path)==original,"Archive changed during reading")
    return dict(schema=SCHEMA,status="PASS",archive=original,
                logical_files=len(manifest["files"]),unique_objects=len(objects),
                logical_bytes=sum(row["bytes"] for row in manifest["files"].values()),
                unique_bytes=total,all_members_read=True,extracted_files=0,
                new_target_calls=0,new_compiler_calls=0,qualification=manifest["qualification"])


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
    return {"schema":"heptakernel.cmdline-options-original-preparation-observations.v1",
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
        require(catalog["unresolved"]==[] and len(catalog["identity_references"])==5684,
                "Frozen exact-reference catalog is incomplete")
        expected={(r["document"],r["pointer"]):r for r in catalog["identity_references"]}
        require(len(expected)==5684,"Duplicate catalog document/pointer")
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
        equal(dict(counts),{"exact-declared-or-document-relative":5486,
                           "exact-retained-historical-payload":198},"Reference kind counts differ")
        require(len(self.historical)==198 and self.reference_count==5684,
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



def record_memory(target, record, side, protected=False):
    memory = target["buffers"]
    require(set(memory) == {"before", "after"}, "Incomplete saved root observations")
    before, after = memory["before"], memory["after"]
    wanted = {"input", "output"}
    require(set(before) == set(after) == wanted, "Saved root set differs")
    captured = bytes_hex(record["captured_hex"])
    initial = bytes_hex(record["initial_output_hex"])
    final_output = bytes_hex(target["output_hex"])
    spans = []
    for kind in sorted(wanted):
        old, new = before[kind], after[kind]
        require(set(old) == set(new), "Root metadata fields differ")
        equal({k: v for k, v in old.items() if k != "bytes_hex"},
              {k: v for k, v in new.items() if k != "bytes_hex"},
              "Root address or geometry changed during call")
        first, last = bytes_hex(old["bytes_hex"]), bytes_hex(new["bytes_hex"])
        expected_input = captured if kind == "input" else initial
        expected_output = captured if kind == "input" else final_output
        require(old["role"] == side + "-" + kind and
                old["root_bytes"] == len(expected_input) == len(expected_output),
                "Saved root role or resident extent differs")
        offset = old["root_offset"]
        require(type(offset) is int and 0 <= offset <= len(first) and
                offset + len(expected_input) <= len(first) == len(last),
                "Saved accessible root lies outside complete observation")
        require(first[offset:offset + len(expected_input)] == expected_input and
                last[offset:offset + len(expected_output)] == expected_output,
                "Saved root bytes disagree with actual complete allocation")
        require(first[:offset] == last[:offset] and
                first[offset + len(expected_input):] == last[offset + len(expected_output):],
                "Saved guard or suffix bytes changed")
        if kind == "input":
            require(first == last, "Recorded original input changed")
        exact_u64(old["root_address"], "root address")
        if protected:
            require(old["page_bytes"] == old["observed_page_bytes"] == 4096 and
                    old["mapping_bytes"] == 12288 and len(first) == 4096 and
                    old["observed_page_address"] == old["mapping_address"] + 4096 and
                    old["root_address"] == old["observed_page_address"] + offset and
                    old["root_alignment"] == old["root_address"] % 8 and
                    old["inaccessible_guard_pages_observed"] is False,
                    "Saved protected mapping geometry differs")
            spans.append((old["mapping_address"], old["mapping_address"] + 12288))
        else:
            require(old["allocation_bytes"] == len(first) == old["root_bytes"] + 71 and
                    old["root_address"] == old["address"] + offset and
                    old["alignment"] == old["root_address"] % 8 and
                    32 <= offset <= 39 and len(first) - offset - len(expected_input) >= 32,
                    "Saved ordinary allocation geometry differs")
            spans.append((old["address"], old["address"] + len(first)))
    return spans

def ordinary_arguments(record,target):
    before=target["buffers"]["before"]
    args=[before["input"]["root_address"],len(bytes_hex(record["captured_hex"])),
          record["raw_nints"],before["output"]["root_address"],
          len(bytes_hex(record["initial_output_hex"]))]
    for value in args:exact_u64(value,"ordinary physical argument")
    return args

def signed32(value):
    low=value&0xffffffff
    return low-(1<<32) if low&(1<<31) else low

def admission(captured,initial,raw_nints,ilen,olen):
    n=signed32(exact_u64(raw_nints,"full raw_nints"))
    shape=(0<=ilen<=4096 and 4<=olen<=4096 and (n<=0 or n<=olen//4))
    if not shape:return n,False,"shape-no-access"
    if n<0 or n==1:return n,True,"quick-input-no-access"
    if not captured:return n,False,"empty-input-no-access"
    if b"\0" not in captured:return n,False,"missing-NUL-output-no-access"
    return n,True,"parse"

def event_pair(events, phase, index, entry, arguments, result, before=None, after=None):
    expected = {
        "event": "attempt", "phase": phase, "index": index, "entry": entry,
        "arguments": arguments, "buffers": before}
    equal(next(events, None), expected, "Original attempt event is missing or reordered")
    expected.update(event="return", buffers=after, result=result)
    equal(next(events, None), expected, "Original return event is missing or reordered")

def triplet_events(events, phase, index, record, protected=False):
    for side, suffix, entry in (
        ("hia", "HIA", record["export"]),
        ("linux", "wrapper", ORACLE_MAP[record["export"]])):
        target = record[side]
        args = target["arguments"] if protected else ordinary_arguments(record, target)
        event_pair(events, phase + "-" + suffix, index, entry, args, target["result"],
                   target["buffers"]["before"], target["buffers"]["after"])
    event_pair(events, phase + "-getter", index, GETTER, [], record["linux"]["observations"])

def observed_record(record,index,incorrect=False,protected=False):
    require(type(record["index"]) is int and record["index"]==index and record["export"]==GET_OPTIONS,
            "Saved call order or export differs")
    captured=bytes_hex(record["captured_hex"]);initial=bytes_hex(record["initial_output_hex"])
    raw_nints=exact_u64(record["raw_nints"],"full raw_nints")
    model=record["model"];exact_u64(model["return_code"],"saved independent return")
    model_output=bytes_hex(model["output_hex"])
    require(len(model_output)==len(initial),"Saved independent output length differs")
    if protected:
        ilen=exact_u64(record["declared_input_length"],"full declared input length")
        olen=exact_u64(record["declared_output_length"],"full declared output length")
    else:ilen,olen=len(captured),len(initial)
    n,admitted,kind=admission(captured,initial,raw_nints,ilen,olen)
    if not protected:
        label={"shape-no-access":"refused-shape","empty-input-no-access":"refused-empty-input",
               "missing-NUL-output-no-access":"refused-missing-NUL"}.get(kind)
        if admitted:
            label=("admitted-negative-quick" if n<0 else "admitted-one-quick" if n==1
                   else "admitted-count-only" if n==0 else "admitted-materializing")
        require(record["classification"]==label,"Actual saved case classification differs")
    if kind!="shape-no-access":
        require(ilen==len(captured) and olen==len(initial),
                "Shape-admitted declared lengths differ from the saved allocated roots")
    require(type(model["original_entries"]) is int and model["original_entries"]==int(admitted),
            "Saved admission does not follow complete roots, signed32 capacity and conditional NUL")
    if not admitted:
        require(model["return_code"]==BAD_SHAPE and model_output==initial,
                "Saved refused adapter result or output differs")
    elif kind=="quick-input-no-access":
        require(model["return_code"]==0 and model_output[:4]==b"\0"*4 and
                model_output[4:]==initial[4:],"Saved quick return/count-only write differs")
    else:
        require(model["return_code"]<=captured.index(0),
                "Saved stopping cursor exceeds the first in-view NUL")
        limit=4 if n==0 else 4*n
        require(model_output[limit:]==initial[limit:],"Saved untouched slots or partial tail changed")
    for side in ("hia","linux"):
        target=record[side];exact_u64(target["result"],side+" saved return")
        expected_result,expected_output=model["return_code"],model["output_hex"]
        if incorrect and side=="hia":
            expected_result,expected_output=incorrect["wrong_return_code"],incorrect["wrong_output_hex"]
        require(target["result"]==expected_result and target["output_hex"]==expected_output,
                "Actual saved result differs from the saved independent expectation")
    linux=record["linux"];exact_u64(linux["observations"],"observed getter word")
    require(linux["observations"]==linux["original_entries"]==int(admitted) and
            linux["warning_requests"]==0,"Actual serial entry getter or fixed upper word differs")
    if incorrect:
        require(record["discrepancy_detected"] is True and admitted and
                (record["hia"]["result"],record["hia"]["output_hex"])!=
                (linux["result"],linux["output_hex"]),"Actual incorrect witness did not differ")
    spans=[]
    for side in ("hia","linux"):spans.extend(record_memory(record[side],record,side,protected))
    spans.sort()
    require(len(spans)==4 and all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),
            "Actual HIA/C roots are not separately owned")
    return len(spans),int(admitted)

def verify_reuse_update(record, previous, events):
    transition = record["transition"]
    require(set(transition) == {"hia", "linux"}, "Missing saved same-allocation update")
    for side in ("hia", "linux"):
        change = transition[side]
        require(set(change) == {"before", "after"}, "Unexpected update fields")
        equal(change["before"], previous[side]["buffers"]["after"],
              "Reuse update does not start at the previous actual postimage")
        equal(change["after"], record[side]["buffers"]["before"],
              "Next actual call does not start at the recorded update postimage")
        before, after = change["before"], change["after"]
        require(set(before) == set(after), "Reuse update changed root set")
        if "output" in before:
            equal(before["output"], after["output"],
                  "Same-allocation reuse reset the output or its guards")
        left, right = before["input"], after["input"]
        equal({k: v for k, v in left.items() if k != "bytes_hex"},
              {k: v for k, v in right.items() if k != "bytes_hex"},
              "Reuse update replaced an allocation or changed its geometry")
        old, new = bytes_hex(left["bytes_hex"]), bytes_hex(right["bytes_hex"])
        offset, size = left["root_offset"], left["root_bytes"]
        require(old[:offset] == new[:offset] and old[offset + size:] == new[offset + size:],
                "Reuse update changed input guards")
        require(new[offset:offset + size] == bytes_hex(record["captured_hex"]),
                "Reuse update does not contain the next full captured input")
    equal(next(events, None), {
        "phase": "reuse-input-update", "index": record["index"],
        "event": "observed", "buffers": transition},
        "Separate between-call update event is missing or reordered")

def support_events_from_saved_mapping(row):
    ordered = [row[side]["buffers"]["before"][kind]
               for side in ("hia", "linux") for kind in ("input", "output")
               if kind in row[side]["buffers"]["before"]]
    result = []
    for value in ordered:
        address = value["mapping_address"]
        result.extend([
            {"entry": "mmap", "arguments": [0, 12288, 3, 34, -1, 0], "result": address},
            {"entry": "mprotect", "arguments": [address, 4096, 0], "result": 0},
            {"entry": "mprotect", "arguments": [address + 8192, 4096, 0], "result": 0}])
    for side in ("hia", "linux"):
        for kind in ("input", "output"):
            if kind in row[side]["buffers"]["before"]:
                value = row[side]["buffers"]["before"][kind]
                result.append({"entry": "mprotect",
                    "arguments": [value["observed_page_address"], 4096, value["protection_during_target"]],
                    "result": 0})
        for kind in ("input", "output"):
            if kind in row[side]["buffers"]["before"]:
                value = row[side]["buffers"]["before"][kind]
                result.append({"entry": "mprotect",
                    "arguments": [value["observed_page_address"], 4096, 3], "result": 0})
    for value in reversed(ordered):
        result.append({"entry": "munmap",
            "arguments": [value["mapping_address"], value["mapping_bytes"]], "result": 0})
    return result

def bind_protected_records(collection,native):
    records=native["protected"]["records"]
    require(len(records)==44,"Incomplete protected-child set")
    count=entries=mappings=0;pids=set();categories=collections.Counter()
    for index,item in enumerate(records):
        require(item["index"]==index,"Protected schedule order differs")
        directory=collection.work/"native-r1/protected"/("%02d"%index)
        require(Path(item["child"]["path"])==directory/"child.json" and
                Path(item["process"]["path"])==directory/"process.json","Wrong protected directory")
        child=strict(collection.add(item["child"]["path"],item["child"]))
        process=strict(collection.add(item["process"]["path"],item["process"]))
        require({p.name for p in directory.iterdir()}=={
          "child.json","process.json","child.stdout","child.stderr","call-events.jsonl.gz",
          "inherited-hia.before.text","inherited-hia.after.text",
          "inherited-linux.before.text","inherited-linux.after.text"},"Nine-file child inventory differs")
        require(process["exit_code"]==process["wait_status"]==0 and process["timed_out"] is False and
                process["timeout_seconds"]==20 and type(process["pid"]) is int and
                process["pid"]>0 and process["pid"] not in pids,"Original child did not exit normally")
        pids.add(process["pid"])
        for channel in ("stdout","stderr"):
            require(Path(process[channel]["path"])==directory/("child."+channel),"Wrong child stream")
            require(collection.add(process[channel]["path"],process[channel])==b"","Child stream is not empty")
        require(child["status"]=="PASS" and child["index"]==index,"Incomplete protected observation")
        equal(child["spec"],item["spec"],"Parent/child specification differs")
        spec=child["spec"];captured=bytes_hex(spec["captured_hex"]);initial=bytes_hex(spec["initial_output_hex"])
        for key in ("declared_input_length","declared_output_length","raw_nints"):exact_u64(spec[key],key)
        n,admitted,kind=admission(captured,initial,spec["raw_nints"],
                                spec["declared_input_length"],spec["declared_output_length"])
        require(spec["access_kind"]==kind,"Protected access-order category differs")
        if kind!="shape-no-access":
            require(spec["declared_input_length"]==len(captured) and
                    spec["declared_output_length"]==len(initial),"Shape-admitted view extents differ")
        row=dict(spec,index=index,hia=child["hia"],linux=child["linux"],model=child["model"])
        allocations,original_entries=observed_record(row,index,protected=True)
        for side in ("hia","linux"):
            target=child[side];roots=target["buffers"]["before"]
            args=[roots["input"]["root_address"],spec["declared_input_length"],spec["raw_nints"],
                  roots["output"]["root_address"],spec["declared_output_length"]]
            equal(target["arguments"],args,"Protected full physical arguments differ")
            for role,value in roots.items():
                if kind in ("shape-no-access","empty-input-no-access"):protection=0
                elif kind=="quick-input-no-access":protection=0 if role=="input" else 3
                elif kind=="missing-NUL-output-no-access":protection=1 if role=="input" else 0
                else:protection=1 if role=="input" else 3
                require(value["protection_during_target"]==protection,"Saved page protection differs")
        equal(child["support_events"],support_events_from_saved_mapping(child),
              "Original ordinary mmap/mprotect/munmap event sequence differs")
        equal(child["phase_counts"],{"protected-HIA":1,"protected-wrapper":1,"protected-getter":1},
              "Protected entry counts differ")
        scope=child["scope"]
        expected={"inherited_ordinary_libraries":True,"new_target_library_loads":0,"guest_calls":0,
          "physical_memory_operations":False,"system_mapping_handle":"ctypes.CDLL(None)",
          "accessible_page_bytes_fully_observed":True,"access_kind":kind,
          "raw_abi_access_order_probe":kind!="parse",
          "admitted_quick_input_inaccessible_probe":kind=="quick-input-no-access",
          "resident_owned_admission_case":kind=="parse"}
        for key,value in expected.items():
            require(type(scope[key]) is type(value) and scope[key]==value,"Protected scope differs: "+key)
        for name in ("loaded_subject","loaded_linux"):
            verify_loaded(collection,child[name])
            equal(child[name]["library"],native[name]["library"],"Child inherited another library")
        events=iter(json_lines(collection,child["events"]))
        triplet_events(events,"protected",index,row,protected=True)
        require(next(events,None) is None,"Trailing protected event")
        collection.walk_absolute(str(directory.relative_to(collection.work))+"/child.json",child)
        collection.walk_absolute(str(directory.relative_to(collection.work))+"/process.json",process)
        count+=1;mappings+=allocations;entries+=original_entries;categories[kind]+=1
    result={"calls":count,"child_processes":len(pids),"actual_allocations":mappings,
      "original_entries":entries,"admitted_resident_owned_calls":categories["parse"],
      "admitted_quick_input_no_access_probes":categories["quick-input-no-access"],
      "raw_abi_shape_capacity_no_access_calls":categories["shape-no-access"],
      "raw_abi_empty_parsing_input_no_access_calls":categories["empty-input-no-access"],
      "raw_abi_missing_NUL_no_output_access_calls":categories["missing-NUL-output-no-access"],
      "access_categories":dict(categories),"warning_requests":0,"new_target_library_loads":0,
      "accessible_page_bytes_recorded_before":mappings*4096,
      "accessible_page_bytes_recorded_after":mappings*4096,"inaccessible_guard_bytes_claimed":0}
    equal(result,native["protected_summary"],"Protected report summary differs")
    equal(result,native["protected"]["summary"],"Protected nested summary differs")
    equal(dict(categories),{"parse":16,"quick-input-no-access":8,"shape-no-access":14,
                           "empty-input-no-access":2,"missing-NUL-output-no-access":4},
          "Protected category coverage differs")
    require((count,mappings,entries)==(44,176,24),"Protected observed counts differ")
    return result

def bind_native_journals(collection,native):
    source=pinned(collection.work,"source-eval-r1/report.json",PRIMARY_PINS)
    source_records=iter(json_lines(collection,source["journal"]))
    source_events=iter(json_lines(collection,source["events"]))
    def source_association(record,index,incorrect=None):
        old=next(source_records,None)
        require(old is not None and old["index"]==index and
                old["kind"]==("incorrect_source" if incorrect else "ordinary_source"),
                "Original source-call association/order differs")
        fields=CASE_FIELDS+(("variant",) if incorrect else ())
        equal({k:record[k] for k in fields},{k:old["case"][k] for k in fields},
              "Actual native inputs differ from the pinned independent source catalog")
        equal(record["model"],old["independent_expected"],"Independent expected result changed")
        observed=old["observed_source"];case=old["case"]
        expected_result=case["wrong_return_code"] if incorrect else record["model"]["return_code"]
        expected_output=case["wrong_output_hex"] if incorrect else record["model"]["output_hex"]
        require(observed["return_code"]==expected_result and
                observed["output_after_hex"]==expected_output and
                observed["captured_after_hex"]==record["captured_hex"],
                "Original typed-source result changed")
        attempt=next(source_events,None);returned=next(source_events,None)
        require(isinstance(attempt,dict) and isinstance(returned,dict),"Missing typed-source events")
        require(attempt["stage"]=="source_attempt" and returned["stage"]=="source_return" and
                attempt["index"]==returned["index"]==index and
                attempt["kind"]==returned["kind"]==old["kind"],"Typed-source event order differs")
        equal(attempt["case"],case,"Typed-source attempt input differs")
        for key in ("return_code","captured_after_hex","output_after_hex"):
            require(returned[key]==observed[key],"Typed-source return event differs")
        return old
    events=iter(json_lines(collection,native["call_events"]))
    counts=collections.Counter();by_export=collections.Counter();classifications=collections.Counter()
    families=collections.Counter();returns=collections.Counter();alignments=collections.Counter()
    entry_total=allocation_total=ordinary_entries=ordinary_changed=ordinary_quick=ordinary_negative=0
    ids=set();tuples=set();geometry=[];reuse=[]
    reuse_order=tuple((sequence,step) for sequence,steps in enumerate((3,6,4,4)) for step in range(steps))
    for phase,expected_count,reference in (
       ("ordinary",5183,native["journal"]),("geometry",144,native["owned_memory"]["geometry"]),
       ("reuse",17,native["owned_memory"]["reuse"])):
        previous=None
        for index,record in enumerate(json_lines(collection,reference)):
            counts[phase]+=1
            if phase=="reuse":
                require((record["sequence"],record["step"])==reuse_order[index],"Reuse schedule differs")
                if record["step"]==0:
                    require(record["transition"] is None,"Unexpected initial reuse transition")
                    previous=None
                else:
                    require(previous is not None and previous["export"]==record["export"],
                            "Reuse lost the preceding allocation")
                    verify_reuse_update(record,previous,events)
                reuse.append(record)
            elif phase=="geometry":geometry.append(record)
            allocations,entries=observed_record(record,index)
            triplet_events(events,phase,index,record);entry_total+=entries
            if phase!="reuse" or record["step"]==0:allocation_total+=allocations
            if phase=="ordinary":
                source_association(record,index)
                require(record["id"] not in ids,"Duplicate ordinary id");ids.add(record["id"])
                key=tuple(record[k] for k in ("export","captured_hex","raw_nints","initial_output_hex"))
                require(key not in tuples,"Duplicate complete ordinary input");tuples.add(key)
                by_export[record["export"]]+=1;classifications[record["classification"]]+=1
                families[record["family"]]+=1;returns[str(record["hia"]["result"])]+=1
                roots=record["hia"]["buffers"]["before"]
                alignments[record["export"]+"/"+str(roots["input"]["alignment"])+"/"+
                           str(roots["output"]["alignment"])]+=1
                ordinary_entries+=entries;ordinary_changed+=int(record["hia"]["output_hex"]!=record["initial_output_hex"])
                ordinary_quick+=int(record["classification"] in ("admitted-negative-quick","admitted-one-quick"))
                if entries:ordinary_negative+=int(signed32(int.from_bytes(bytes_hex(record["hia"]["output_hex"])[:4],"little"))<0)
            previous=record
        require(counts[phase]==expected_count,"Incomplete saved "+phase+" journal")
    wrong=source["wrong_source_observations"]
    require(len(wrong)==len(native["controls"])==3,"Incomplete incorrect cases")
    for index,control in enumerate(native["controls"]):
        record=strict(collection.add(control["observation"]["path"],control["observation"]))
        case=wrong[index]["case"]
        require(record["variant"]==control["variant"]==list(VARIANT_SOURCES)[index+1],
                "Incorrect implementation order differs")
        equal(source_association(record,5183+index,incorrect=case),wrong[index],
              "Original incorrect source witness/report differs")
        allocations,entries=observed_record(record,index,incorrect=case)
        triplet_events(events,"incorrect",index,record)
        entry_total+=entries;allocation_total+=allocations;counts["incorrect"]+=1
    require(next(events,None) is None and next(source_records,None) is None and
            next(source_events,None) is None,"Trailing native/source event or observation")
    ordinary={"calls":5183,"admitted_calls":ordinary_entries,"refused_shape_capacity_or_conditional_NUL":5183-ordinary_entries,
      "quick_calls":ordinary_quick,"negative_final_count_calls":ordinary_negative,
      "returns":dict(returns),"families":dict(families),"by_export":dict(by_export),
      "classifications":dict(classifications),"original_entries":ordinary_entries,"warning_requests":0,
      "changed_output_roots":ordinary_changed,"observed_alignments":dict(alignments),
      "independent_guarded_allocations":5183*4}
    equal(ordinary,native["ordinary_summary"],"Complete ordinary summary differs")
    for export in EXPORTS:
        pairs=[k[len(export)+1:].split("/") for k in alignments if k.startswith(export+"/")]
        require({int(p[0]) for p in pairs}=={int(p[1]) for p in pairs}==set(range(8)),
                "Actual ordinary alignments are incomplete")
    for name,rows in (("geometry",geometry),("reuse",reuse)):
        summary={"calls":len(rows),"by_export":dict(collections.Counter(r["export"] for r in rows)),
          "original_entries":sum(r["linux"]["original_entries"] for r in rows),"warning_requests":0,
          "allocation_observations":4*len(rows)}
        equal(summary,native["owned_memory"][name+"_summary"],"Saved owned-memory summary differs")
    owned={"calls":161,"geometry_calls":144,"reuse_calls":17,"original_entries":127,
           "warning_requests":0,"actual_allocations":592,"between_call_update_events":13}
    equal(owned,native["owned_memory_summary"],"Owned-memory aggregate differs")
    protected=bind_protected_records(collection,native)
    counts["protected"]=protected["calls"];entry_total+=protected["original_entries"]
    allocation_total+=protected["actual_allocations"]
    equal(dict(counts),{"ordinary":5183,"geometry":144,"reuse":17,"incorrect":3,"protected":44},
          "Complete observed call phases differ")
    require(entry_total==4972 and allocation_total==21512,"Actual entry/allocation counts differ")
    return {"saved_journal_calls_checked":5391,"saved_actual_attempt_return_records":32346,
      "saved_main_event_lines":32095,"saved_protected_event_lines":264,
      "saved_between_call_input_updates":13,"same_allocation_sequences":4,"same_allocation_calls":17,
      "protected":protected,"saved_original_entries":entry_total,
      "independent_allocation_occurrences":allocation_total,"source_native_case_associations":5186,
      "source_event_records_checked":10372,"original_replay_or_oracle_reexecuted":False,
      "scope":"Complete recorded root/guard bytes and event associations; no new oracle, decoder, HIA, C, library, mapping, child or guest execution."}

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
        expected_stack={GET_OPTIONS:{"body_bytes":9304,"required_stack_bytes":32032}}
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
        require(len(elf_text(obj)[1]) == build["text_bytes"] and build["metadata_bytes"] == 352,
                "Saved text/metadata size differs")
        require(build["text_bytes"] == 21227 and len(obj) == 22336 and
                build["library"]["bytes"] == 34024, "Saved object/library size differs")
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
    lock_path=collection.repo/"compatibility/native-linux-cmdline-options-v1-host-reference-lock.json"
    host=strict(collection.add(lock_path))
    require(host["reference_revision"]=="r1" and host["required_actual_C_dependency_files"]==27 and
            host["whole_vsprintf_translation_unit_compiled"] is False,"Reference stage/scope differs")
    files=reference["files"];manifest=reference["dependency_manifest"]
    require(len(files)==len(manifest["inputs"])==manifest["resolved_count"]==27,
            "Actual C compile input count differs")
    equal(manifest["inputs"],files,"Actual depfile/captured C layout differs")
    require(set(files)==set(host["compile_input_layout"]),"Frozen and actual C input paths differ")
    require(len(manifest["raw_tokens"])==27 and sorted(manifest["relative_inputs"])==sorted(files),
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
    require(tokens and tokens[0]=="heptakernel-cmdline-options-reference:","Wrong actual -MD target")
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
    require(len(host["compiled_regions"])==4,"Wrong exact vsprintf region count")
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
    require([r["function"] for r in region_rows]==["simple_strntoull","simple_strtoull","simple_strtoul","simple_strtol"],
            "Wrong original function-region order")
    equal(host["compiled_originals"],["lib/cmdline.c","lib/ctype.c","lib/kstrtox.c"],
          "Whole original C include set differs")
    for key in ("initialize_every_complete_output_slot_before_original",
                "unconditional_complete_slot_copyback_after_original","no_filter_by_count_or_return",
                "uncounted_attempt_writes_exposed","count_only_negative_count_exposed",
                "quick_path_never_loads_input","quick_return_avoids_empty_pointer_subtraction",
                "trailing_one_to_three_bytes_never_accessed","shape_rejection_never_accesses_input_or_output",
                "refused_admission_never_accesses_output","stable_exclusive_disjoint_views_required"):
        require(host["reference_output_observation"][key] is True,
                "Original complete-slot output observation differs: "+key)
    observation=host["original_call_observation"]
    require(observation["reset_at_every_wrapper_entry"] is True and
            observation["increment_immediately_before_original_call"] is True and
            observation["serial_wrapper_then_getter_required"] is True and
            observation["warning_request_counter_present"] is False and
            observation["high32"]=="Fixed zero","Original serial entry/getter contract differs")

    collection.walk_absolute("native-r1/linux-reference/report.json",reference)
    return {"actual_depfile":reference["dependency_file"],"actual_input_files":27,"copied_files":files,
      "original_host_lock":identity(lock_path),"dynamic_exports":symbols["exports"],"undefined_imports":[],
      "recorded_C_compiler_invocations":1,"new_C_compiler_invocations_in_retainer":0,
      "whole_original_C_includes":host["compiled_originals"],"compiled_original_regions":region_rows,
      "whole_vsprintf_translation_unit_compiled":False,"complete_vsprintf_original_retained":True}

def bind_replays(collection,native,reports,builds):
    expected_counts={
      "saved_ordinary_calls":5183,"saved_geometry_calls":144,"saved_reuse_calls":17,"saved_protected_calls":44,
      "saved_incorrect_calls":3,"saved_total_hia_calls":5391,"saved_linux_wrapper_calls":5391,
      "saved_linux_getter_calls":5391,"saved_original_algorithm_entries":4972,"saved_warning_requests":0,
      "saved_actual_native_entry_calls":16173,"saved_actual_call_events":32346,
      "saved_between_call_update_events":13,"saved_independent_guarded_allocations":21512,
      "static_builds_recomputed":4,"static_export_paths_recomputed":4,"original_C_dependency_files":27,
      "malformed_record_rejections":215,"new_subject_calls":0,"new_linux_wrapper_calls":0,
      "new_linux_getter_calls":0,"new_compiler_calls":0,"new_library_loads":0,
      "new_target_child_processes":0}
    results=[]
    for name in REPLAY_REPORTS:
        replay=reports[name]
        require(replay["schema"]=="heptakernel.linux-cmdline-options-replay.v1" and
                replay["status"]=="PASS","Original public replay did not pass")
        equal(replay["input"],{k:identity(collection.work/NATIVE_REPORT)[k]
                              for k in ("path","bytes","sha256")},"Replay native-report binding differs")
        for key,value in expected_counts.items():
            require(type(replay[key]) is int and replay[key]==value,"Replay count differs: "+key)
        require("new_child_processes" not in replay,"Target/static child scopes were conflated")
        equal(replay["saved_by_export"],native["ordinary_summary"]["by_export"],"Replay export summary differs")
        equal(replay["saved_classifications"],native["ordinary_summary"]["classifications"],
              "Replay classification summary differs")
        require(len(replay["read_inputs"])==742,"Complete replay observed-file set differs")
        for key,row in replay["read_inputs"].items():
            require(row["path"]==key,"Replay observed path alias differs");collection.add(key,row)
        equal(replay["scope"],native["scope"],"Replay changed observed scope")
        require((replay["replay_driver"]["bytes"],replay["replay_driver"]["sha256"])==CURRENT_READER_PIN,
                "Native/replay reader identity differs")
        equal(replay["replay_driver"],native["inputs"]["tests/replay_linux_cmdline_options_v1.py"],
              "Native inputs did not pin the actual public reader")
        equal(replay["verifier"],native["inputs"]["tests/test_linux_cmdline_options_v1_native.py"],
              "Native inputs did not pin the actual verifier")
        controls=strict(collection.add(replay["malformed_controls"]["path"],replay["malformed_controls"]))
        require(isinstance(controls,list) and len(controls)==215 and
                len({r["label"] for r in controls})==215 and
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
          "read_inputs":742,"malformed_rejections":215,"static_decoder_processes":4,
          "static_builds":4,"static_export_paths":4,"blocked_execution_probes":4,
          "new_HIA_C_getter_compiler_library_calls_in_original_replay":0,
          "new_target_child_processes_in_original_replay":0,"replay_reexecuted_by_retainer":False})
    return results

def bind_source_history(collection,reports,native):
    workspace=reports["workspace-r1.json"]
    require(workspace["workspace_kind"]=="independent fixed-input snapshot" and
            workspace["fixed_baseline_commit"]==BASE_COMMIT and workspace["git_checkout"] is False and
            len(workspace["baseline_inputs"])==50 and len(workspace["originals"])==16 and
            len(workspace["typed_donors"])==3 and workspace["compiler_calls"]==
            workspace["native_calls"]==0,"Fixed source snapshot differs")
    for row in workspace["baseline_inputs"]:
        require(row["commit"]==BASE_COMMIT and row["repository"]=="TrillionniumFoundation/HeptaKernel",
                "Fixed baseline origin differs")
        raw=collection.add(collection.repo/relative_name(row["path"]),row)
        require(raw==collection.add(row["copied"]["path"],row["copied"]),"Fixed baseline copy differs")
    for row in workspace["typed_donors"]:
        raw=collection.add(collection.repo/relative_name(row["local_path"]),row)
        require(raw==collection.add(row["copied"]["path"],row["copied"]),"Typed donor copy differs")
    publication=reports["candidate-readback-r1/report.json"]
    require(publication["status"]=="PASS_ALL_29_COMPLETE_COMMIT_PATHS" and
            publication["candidate_commit"]==SOURCE_COMMIT and publication["root_supplied_tree"]==SOURCE_TREE and
            publication["file_count"]==29 and publication["total_bytes"]==586942 and
            publication["source_files_unchanged"] is True and publication["compiler_calls"]==
            publication["native_calls"]==publication["original_C_calls"]==0,
            "Original SOURCE_ONLY publication differs")
    published=[];source_names=[]
    for row in publication["files"]:
        name=relative_name(row["repository_path"]);path=collection.repo/name;collection.add(path,row)
        require(row["complete_commit_path_equal"] is True,"Incomplete original source commit readback")
        source_names.append(name);published.append({"repository_path":name,**identity(path)})
    require(len(set(source_names))==29,"Repeated SOURCE_ONLY path")
    reference_publication=reports["publication-reference-harness-source-only-r1/candidate-readback-r1/report.json"]
    candidate=reference_publication["candidate"]
    require(reference_publication["status"]=="PASS_COMPLETE_COMMIT_PATH_READBACK" and
            candidate["commit"]==REFERENCE_SOURCE_COMMIT and candidate["tree"]==REFERENCE_SOURCE_TREE and
            reference_publication["file_count"]==25 and reference_publication["total_bytes"]==211760,
            "Reference/harness SOURCE_ONLY publication differs")
    for key in ("all_Git_blob_equal","all_SHA256_equal","every_current_byte_equal","original_29_source_files_unchanged"):
        require(reference_publication[key] is True,"Incomplete reference source readback")
    for key in ("new_compiler_calls","new_native_target_calls","new_original_C_calls"):
        require(reference_publication[key]==0,"Reference SOURCE_ONLY publication was relabeled")
    reference_published=[]
    for row in reference_publication["files"]:
        name=relative_name(row["repository_path"]);path=collection.repo/name;collection.add(path,row)
        require(row["complete_commit_path_GET"] is True and row["git_blob"]==row["returned_git_blob"],
                "Reference source commit readback differs")
        source_names.append(name);reference_published.append({"repository_path":name,**identity(path)})
    require(len(source_names)==len(set(source_names))==54,"Two source publication sets overlap or omit files")
    source_names=sorted(source_names)
    old_path=collection.work/"harness-source-r1"/NATIVE_SOURCE_FILES[2]
    old=collection.add(old_path);new=collection.add(collection.repo/NATIVE_SOURCE_FILES[2])
    before=b'semantic_change("coherent-quick-first-int",source,lambda row:flip_output(row,0))'
    after=b'semantic_change("coherent-quick-first-int-"+category,source,lambda row:flip_output(row,0))'
    require((len(old),sha(old))==OLD_READER_PIN and (len(new),sha(new))==CURRENT_READER_PIN and
            old.count(before)==1 and old.replace(before,after)==new,
            "Reader correction was not the exact one-line duplicate-label change")
    for name in (NATIVE_SOURCE_FILES[0],NATIVE_SOURCE_FILES[1],NATIVE_SOURCE_FILES[3]):
        require(collection.add(collection.work/"harness-source-r1"/name)==collection.add(collection.repo/name),
                "Another pre-native harness file changed")
    source=reports["source-eval-r1/report.json"]
    require(source["status"]=="PASS_SOURCE_ONLY" and source["ordinary_source_calls"]==5183 and
            source["incorrect_source_calls"]==3 and source["source_call_count"]==5186 and
            source["event_count"]==10372,"Typed-source observation count differs")
    for key in ("compiler_calls","native_calls","original_C_calls","subject_library_loads","guest_calls"):
        require(source["scope"][key]==0,"Typed-source interpretation was relabeled native")
    synthetic=reports["harness-synthetic-preflight-r2.json"]
    require(synthetic["status"]=="PASS_PURE_SYNTHETIC_PREFLIGHT" and
            synthetic["scope"]=="PURE_SYNTHETIC_READER_PREFLIGHT" and
            synthetic["ordinary_records"]==5183 and synthetic["geometry_records"]==144 and
            synthetic["reuse_records"]==17 and synthetic["same_allocation_update_events"]==13 and
            synthetic["protected_specification_records"]==44 and synthetic["incorrect_records"]==3 and
            synthetic["rejection_controls"]==215 and synthetic["source_inputs_count"]==102 and
            synthetic["actual_native_evidence_created"] is False,"Synthetic unit preflight was relabeled")
    for key in ("compiler_calls","native_calls","original_C_calls","target_library_loads","child_processes"):
        require(synthetic[key]==0,"Synthetic fixtures claimed actual execution")
    failure=reports["harness-synthetic-preflight-r1.json"]
    require(failure["status"].startswith("FAIL") and failure["native_calls"]==failure["compiler_calls"]==0,
            "Original failed synthetic preflight was not preserved")
    borrowed=reports["retainer-preparation-r1/retained-original-donors/manifest.json"]
    require(borrowed["status"]=="PASS_DATA_RETENTION_ONLY" and len(borrowed["files"])==4,
            "Exact historical donor retention differs")
    for row in borrowed["files"]:
        raw=collection.add(row["retained"]["path"],row["retained"])
        match_identity(raw,row["original"],"Retained historical data bytes")
    docs=[identity(collection.repo/DOCUMENTATION),identity(ROOT/DOCUMENTATION)]
    require((docs[0]["bytes"],docs[0]["sha256"])==
            (20707,"e4475e35ef95d2ae51781b4c3bb0e68ce56e0486eec32fb4d3efb853bc250b55") and
            docs[0]["sha256"]!=docs[1]["sha256"],"Source-only and native documentation were conflated")
    require(DOCUMENTATION not in native["inputs"] and
            "docs/native-linux-cmdline-options-v1-host-reference.md" in native["inputs"],
            "Main prose/host-contract runtime distinction differs")
    return {"original_snapshot":identity(collection.work/"workspace-r1.json"),"complete_git_clone":False,
      "fixed_baseline_inputs":50,"complete_Linux_originals":16,"typed_parent_inputs":3,
      "source_only_commit":SOURCE_COMMIT,"source_only_tree":SOURCE_TREE,"source_only_files":published,
      "reference_source_only_commit":REFERENCE_SOURCE_COMMIT,"reference_source_only_tree":REFERENCE_SOURCE_TREE,
      "reference_source_only_files":reference_published,
      "original_source_publication_reports":[identity(collection.work/"candidate-readback-r1/report.json"),
          identity(collection.work/"publication-reference-harness-source-only-r1/candidate-readback-r1/report.json")],
      "main_prose_not_in_runtime_102_inputs":True,"documentation_stages":docs,
      "pre_native_reader_label_change":{"old":identity(old_path),"new":identity(collection.repo/NATIVE_SOURCE_FILES[2]),
        "only_change":"Append the quick category to the previously duplicate malformed-control label."},
      "C_reference_revision":"r1","reader_changed_after_native_qualification":False,
      "typed_source_report":identity(collection.work/"source-eval-r1/report.json"),
      "typed_source_calls":5186,"typed_source_calls_are_not_native_calls":True,
      "synthetic_reader_preflight":identity(collection.work/"harness-synthetic-preflight-r2.json"),
      "failed_synthetic_preflight":identity(collection.work/"harness-synthetic-preflight-r1.json"),
      "synthetic_records_are_not_native_evidence":True,"historical_donors_scope":"Exact immutable data only; no foreign qualification rerun.",
      "native_evidence_publication_commit":None,"source_names":source_names}

def qualification(collection,reports):
    native=reports[NATIVE_REPORT]
    require(native["schema"]=="heptakernel.linux-cmdline-options-native.v1" and native["status"]=="PASS" and
            native["correct_build_reused"] is True and native["output"]==str(collection.work/"native-r1"),
            "Original native report/status differs")
    for key,value in EXPECTED_NATIVE_COUNTS.items():
        require(type(native[key]) is int and native[key]==value,"Original native count differs: "+key)
    equal(native["phase_counts"],EXPECTED_PHASES,"Original phase counts differ")
    equal(native["phase_counts_observed"],EXPECTED_PHASES,"Actual phase observations differ")
    require(len(native["inputs"])==102 and len(native["artifacts"])==609,"Original closure counts differ")
    for name,row in native["inputs"].items():
        path=collection.repo/relative_name(name);require(row["path"]==str(path),"Native source path differs")
        require(collection.add(path,row)==collection.add(collection.work/"native-r1/source-inputs"/name),
                "Frozen native source snapshot differs")
    verify_artifact_inventory(collection,collection.work/"native-r1",native["artifacts"])
    scope=native["scope"]
    equal(scope,EXPECTED_NATIVE_SCOPE,"Frozen actual options scope differs")
    history=bind_source_history(collection,reports,native)
    builds=bind_builds(collection,native)
    for row in [native["loaded_subject"],native["loaded_linux"]]+[r["loaded"] for r in native["controls"]]:
        verify_loaded(collection,row)
    reference=bind_C_reference(collection,native)
    records=bind_native_journals(collection,native)
    replays=bind_replays(collection,native,reports,builds)
    return {"original_native_counts":EXPECTED_NATIVE_COUNTS,"record_associations":records,
      "static_builds":builds,"original_subject_compiler_invocations":8,
      "original_gate_compiler_invocations":4,"original_C_compiler_invocations":1,
      "actual_C_reference":reference,"source_history":history,"saved_replays":replays,"scope":scope,
      "new_compiler_calls":0,"new_target_calls":0,"new_C_calls":0,"new_getter_calls":0,
      "new_library_loads":0,"new_mapping_calls":0,"new_target_child_processes":0,
      "new_static_decoder_processes":0,"new_guest_calls":0,
      "original_oracle_or_verifier_reexecuted":False}

def collect_tree(collection, directory, excluded=()):
    require(directory.is_dir() and not directory.is_symlink(),
            "Missing ordinary evidence directory: " + str(directory))
    for path in sorted(directory.rglob("*")):
        if any(path == excluded_path or path.is_relative_to(excluded_path)
               for excluded_path in excluded):
            continue
        require(not path.is_symlink(), "Symlink in full retained evidence tree")
        if path.is_file():
            collection.add(path)

def load_catalogs(work,collection):
    catalogs={name:pinned(work,name,CATALOG_PINS) for name in CATALOG_PINS}
    inventory=catalogs["retainer-preparation-r1/input-inventory-r3.json"]
    require(inventory["files_count"]==len(inventory["files"])==1569 and
            inventory["total_bytes"]==76459605 and len(inventory["profile_files"])==8,
            "Frozen original work/profile inventory differs")
    require(inventory["excluded_unrelated_directory"]=="command-line-helper-preparation-r1" and
            inventory["excluded_runtime_lock_name_prefix"]==".hepta-lock-","Unrelated module boundary differs")
    files={}
    for row in inventory["files"]:
        name=relative_name(row["relative_path"])
        require(name not in files and row["path"]==str(work/name),"Original inventory path differs")
        require(not name.startswith("command-line-helper-preparation-r1/") and
                not Path(name).name.startswith(".hepta-lock-"),"Unrelated input entered qualification")
        files[name]=row;collection.add(work/name,row)
    for row in inventory["profile_files"]:collection.add(row["path"],row)
    shapes=catalogs["retainer-preparation-r1/identity-catalog-r2.json"]
    process=catalogs["retainer-preparation-r1/process-discovery-r2.json"]
    require(len(shapes["document_names"])==len(set(shapes["document_names"]))==477,
            "Original report-document inventory differs")
    equal(shapes["negative_payload_documents"],EXPECTED_NEGATIVE_DOCUMENTS,
          "Negative-record raw payload set differs")
    equal(shapes["opaque_data_documents"],EXPECTED_OPAQUE_DOCUMENTS,
          "Historical data-only donor report scope differs")
    reports={name:fixed_json(work,name,files) for name in shapes["document_names"]}
    for pins in (PRIMARY_PINS,PRIMARY_ACQUISITION_PINS):
        for name,(size,digest) in pins.items():
            raw=collection.add(work/name)
            require(len(raw)==size and sha(raw)==digest,"Pinned primary raw record differs: "+name)
    for name in CATALOG_PINS:collection.add(work/name)
    collection.bind_catalog(reports,shapes)
    equal(process["complete_processes"],EXPECTED_JOBS,"Historical complete durable job set differs")
    equal(process["process_documents"],EXPECTED_PROCESS_DOCUMENTS,"Original process-document set differs")
    require(process["unclosed"]==[] and len(process["process_documents"])==21,
            "Unexpected incomplete job in original selected process documents")
    documents={name:fixed_json(work,name,files) for name in process["process_documents"]}
    terminal=process_bindings(documents,EXPECTED_JOBS)
    require(len(terminal["verified_required_processes"])==23 and
            terminal["launches_without_complete_terminal_in_selected_documents"]==[],
            "Complete original process set differs")
    require(all(job in terminal["verified_required_processes"] for job in PRIMARY_JOBS),
            "A primary correct-build/native/replay job is incomplete")
    equal({job:row["exit_code"] for job,row in terminal["preserved_prior_nonzero_processes"].items()},
          {"1a2c3366e81-49c7-19325":1,"1a2c34ce843-49c7-19619":1},
          "Original synthetic-label and data-receipt failures were not preserved")
    unknown_raw=collection.add(work/UNKNOWN_CONTEXT)
    require(len(unknown_raw)==1374 and
            sha(unknown_raw)=="10598d965a1fe4aef5fb8fe2d2f4557f73b964a3304568904ff0a6f571ae5ecb",
            "Explicit UNKNOWN operation context differs")
    unknown=strict(unknown_raw)
    require(unknown["idempotency_key"]==UNKNOWN_DATA_OPERATION and unknown["status"]=="UNKNOWN" and
            unknown["job_id"] is None and unknown["authoritative_start_response_available"] is False and
            unknown["authoritative_terminal_available"] is False and
            unknown["terminal_inferred_from_file"] is False and
            unknown["writer_retried_by_retainer"] is False and
            unknown["original_data_process_status_reconstructed"] is False,
            "Unknown data-writer terminal or job identity was invented")
    collection.add(unknown["result_file"]["path"],unknown["result_file"])
    terminal["explicit_unknown_data_writer"]=unknown
    terminal["unknown_operation_not_counted_as_known_job"]=True
    terminal["protected_fork_children_are_not_durable_h_jobs"]=44
    return reports,process["process_documents"],terminal

def source_publication_plan(work,qualified,collection):
    names=qualified["source_history"]["source_names"]+[RETAINER_PATH]
    require(len(names)==len(set(names))==55,"Expected 54 published module files plus the new retainer")
    rows=[]
    for name in names:
        source=ROOT/name if name in (DOCUMENTATION,RETAINER_PATH) else work/"repo"/name
        raw=collection.add(source);target=ROOT/relative_name(name)
        allowed_path(target,(ROOT,))
        rows.append({"repository_path":name,"source_path":str(source),"publication_path":str(target),
          "bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw),"present_before_packaging":target.exists()})
        if target.exists():require(raw_regular(target)==raw,"Existing publication file differs")
    return rows

def process_compact(terminal):
    return {
        job: {"expected_exit_code": row["expected_exit_code"],
              "idempotency_key": row["start"]["job"]["idempotency_key"],
              "streams": {
                  name: {key: row["verified_stream_assembly"][name][key]
                         for key in ("bytes", "sha256", "original_read_count")}
                  for name in ("stdout", "stderr")}}
        for job, row in terminal["verified_required_processes"].items()}

def preflight(work,output):
    global WRITE_ROOT
    work=canonical(str(work));output=canonical(str(output))
    allowed_path(work,(work,));WRITE_ROOT=work
    require(ROOT==work/"publication-r2/repo","Use independent final publication-r2 staging")
    allowed_path(output,(work/"retainer-preparation-r2",))
    require(not output.exists(),"Use a fresh preflight output directory")
    output.mkdir(parents=True,exist_ok=False);allowed_path(output,(WRITE_ROOT,))
    save(output/"retainer-source.py",raw_regular(Path(__file__)))
    failure={"schema":PLAN_SCHEMA,"status":"FAIL_PREFLIGHT","new_target_calls":0,
             "new_compiler_calls":0,"archive_created":False,"publication_copied":False}
    try:
        collection=Collector(work);reports,documents,terminal=load_catalogs(work,collection)
        qualified=qualification(collection,reports)
        source_plan=source_publication_plan(work,qualified,collection)
        # Original qualification uses only its frozen explicit allowlist. Retainer preparation
        # is separately named; the concurrent next-module directory is never traversed.
        collect_tree(collection,work/"retainer-preparation-r1")
        collect_tree(collection,work/"retainer-preparation-r2",excluded=(output,))
        for profile in collection.roots[1:]:collect_tree(collection,profile)
        for path,row in collection.files.items():match_identity(raw_regular(Path(path)),row,path)
        for path,row in collection.system.items():match_identity(Path(path).read_bytes(),row,path)
        plan={"schema":PLAN_SCHEMA,"status":"READY_FOR_ROOT_REVIEW",
          "retainer_source":identity(Path(__file__)),"work_root":str(work),"publication_root":str(ROOT),
          "initial_original_file_inventory":identity(work/"retainer-preparation-r1/input-inventory-r3.json"),
          "initial_original_files":1569,"initial_original_bytes":76459605,
          "observed_files":collection.files,"system_prerequisites":collection.system,
          "owned_roots":[str(p) for p in collection.roots],"source_publication_plan":source_plan,
          "source_file_count":55,"artifact_count":8,"planned_publication_file_count":63,
          "qualification":qualified,"explicit_relative_field_bindings":collection.relative,
          "historical_identity_bindings":collection.historical,
          "original_identity_references_checked":5684,"generic_relative_identity_paths_allowed":False,
          "process_documents":{name:identity(work/name) for name in documents},
          "original_durable_processes":process_compact(terminal),"original_complete_durable_processes_count":23,"original_failed_durable_processes_count":2,
          "unknown_data_writer":terminal["explicit_unknown_data_writer"],
          "protected_fork_children_are_separate":44,
          "original_raw_JSON_and_u64_bytes_preserved":True,"signed_mmap_fd_minus_one_preserved":True,
          "preflight_scope":"Saved bytes and record associations only; no archive/copy, original oracle/verifier, decoder, compiler, target, library, mapping, child or guest execution.",
          "archive_created":False,"publication_copied":False,"new_target_calls":0,
          "new_compiler_calls":0,"new_static_decoder_processes":0,"new_target_child_processes":0,"git_refs_updated":0}
        path=output/"retention-plan.json";save(path,dumps(plan))
        report={"schema":PLAN_SCHEMA,"status":"PASS_PREFLIGHT","plan":identity(path),
          "retainer_source":identity(Path(__file__)),"original_reports":477,"original_identity_references":5684,
          "explicit_relative_fields":len(collection.relative),"historical_identity_bindings":198,
          "original_complete_durable_processes":23,"preserved_prior_failures":2,"unknown_data_writer":UNKNOWN_DATA_OPERATION,
          "protected_fork_children":44,"observed_logical_files":len(collection.files),
          "observed_logical_bytes":sum(r["bytes"] for r in collection.files.values()),
          "unique_payloads":len(collection.objects),"planned_source_files":55,"planned_artifacts":8,
          "planned_publication_files":63,"original_native_counts":EXPECTED_NATIVE_COUNTS,
          "replay_reports":qualified["saved_replays"],"record_associations":qualified["record_associations"],
          "archive_created":False,"publication_copied":False,"new_compiler_calls":0,"new_HIA_C_getter_calls":0,
          "new_library_mapping_guest_calls":0,"new_target_child_processes":0,
          "new_static_decoder_processes":0,"git_refs_updated":0}
        save(output/"preflight-report.json",dumps(report))
        print(json.dumps({k:v for k,v in report.items() if k not in
             ("replay_reports","record_associations","original_native_counts")},sort_keys=True))
    except BaseException as error:
        failure["error"]=repr(error);save(output/"preflight-failure.json",dumps(failure));raise

def restore_plan_collection(plan):
    work=canonical(plan["work_root"])
    require(plan["schema"]==PLAN_SCHEMA and plan["status"]=="READY_FOR_ROOT_REVIEW",
            "A completed reviewed preflight plan is required")
    require(ROOT==canonical(plan["publication_root"])==work/"publication-r2/repo",
            "Wrong independent publication staging")
    match_identity(raw_regular(Path(__file__)),plan["retainer_source"],"Reviewed retainer source")
    require(plan["source_file_count"]==55 and plan["artifact_count"]==8 and
            plan["planned_publication_file_count"]==63 and plan["archive_created"] is False and
            plan["publication_copied"] is False,"Reviewed publication scope differs")
    collection=Collector(work);equal([str(p) for p in collection.roots],plan["owned_roots"],"Plan roots differ")
    for name,row in plan["observed_files"].items():collection.add(name,row)
    for name,row in plan["system_prerequisites"].items():collection.add(name,row)
    collection.relative=plan["explicit_relative_field_bindings"]
    collection.historical=plan["historical_identity_bindings"]
    require(len(collection.historical)==198 and plan["original_identity_references_checked"]==5684,
            "Fixed historical identity table differs")
    return collection

def readme(summary):
    archive=summary["archive"]
    return f"""# Ordinary HIA get_options qualification

This package retains the completed bounded Linux `get_options` adapter campaign.
The fixed original Linux commit is `{LINUX_COMMIT}`.
The 29-file SOURCE_ONLY publication `{SOURCE_COMMIT}` and the 25-file reference/
harness SOURCE_ONLY publication `{REFERENCE_SOURCE_COMMIT}` are retained with
their complete commit-path readbacks. Neither earlier publication is relabeled
as having executed native code.

## Actual calls and recorded memory

| Observation | Count |
| --- | ---: |
| Ordinary cursor/count/range cases | 5,183 |
| Additional alignment/geometry calls | 144 |
| Same-allocation calls across four sequences | 17 |
| Protected-boundary fork calls | 44 |
| Correct HIA calls | 5,388 |
| Deliberate incorrect-implementation witness calls | 3 |
| Total HIA calls | 5,391 |
| Original C wrapper calls | 5,391 |
| Immediately paired getter calls | 5,391 |
| Entries into the original C function | 4,972 |
| Attempt/return event records | 32,346 |
| Separate observed between-call input updates | 13 |
| Independent ordinary/protected allocations | 21,512 |

Every recorded HIA/C root and its accessible guards is retained before and after
its call. The 44 actual fork children retain nine files each: complete empty
stdout/stderr, normal-zero wait status, observed mapping/protection calls,
full central-page bytes, inherited library text and six call events.
Their categories are 16 resident parsing cases, eight admitted quick-input
no-access probes, 14 raw shape/capacity no-access probes, two empty parsing-input
no-access probes and four missing-NUL no-output-access probes. The 176 observed
central pages contain 720,896 bytes before and 720,896 bytes after target calls.
No inaccessible guard bytes are claimed observed. Quick inaccessible-input
probes are explicitly raw-ABI access-order tests; they do not establish general
ownership for inaccessible pointers.

Full raw u64 nints, the signed32 low-word projection, declared ABI lengths,
actual resident roots and signed mmap fd -1 remain distinct. Original entry is
derived from shape/capacity and conditional NUL, never from a zero cursor or
zero/negative final count. Original C initializes and unconditionally copies
back every complete output int slot, exposing uncounted writes and preserving
partial trailing bytes. The getter's upper word is fixed zero, not a WARN counter.

The three incorrect variants were each separately double-compiled, admitted,
loaded and called once. Their actual wrong observations remain separate from
correct calls. The historical 5,186 interpreted-source calls and synthetic unit
fixtures contribute zero native calls. Four exact historical donor files are
raw data dependencies only; no foreign qualification is rerun.

## Build, C and saved replay closure

All four actual builds retain the unchanged stack policy:
`3 * (9304 + 8) + 4096 = 32032 <= 65536`.
The body is 9,304 bytes, entry-inclusive peak 9,312 and required policy budget
32,032. The correct build was explicitly reused. Eight original subject
compiler outputs and four original admission-gate outputs are retained.

The C build records exactly 27 actual `-MD` dependencies, two dynamic exports
and zero undefined imports. Complete cmdline.c, kstrtox.c and ctype.c are compiled.
Four exact vsprintf.c regions are compiled: simple_strntoull (2057,610),
simple_strtoull (2939,147), simple_strtoul (3383,122) and simple_strtol (3796,175),
where each pair is byte offset and length. The complete 92,468-byte parent is
retained; it is not described as a whole compiled translation unit.
The actual LP64/GCC invocation includes -fno-strict-overflow and -fwrapv.

Both actual public saved replays passed against 742 observed inputs. Each
recomputed four original static builds/four export paths, rejected 215 malformed
records and blocked four execution probes. Each used four precisely allowed
static decoder processes with paired spawn observations. New target children,
HIA/C/getter calls, compiler calls and target-library loads were all zero.
This retainer invokes no decoder, original verifier/oracle, compiler, target,
library, mapping, fork child or guest.

## Original process facts

The fixed original process inventory has 23 complete durable h jobs, including
two preserved nonzero attempts: the synthetic duplicate-control-label failure
and a data-receipt writer's atime comparison failure. Their later corrections
are separate actual jobs. The 44 protected fork children are counted separately.

One post-qualification data-writer operation remains **UNKNOWN**:
`{UNKNOWN_DATA_OPERATION}`. No job ID, original start response or terminal was
obtained. Its 881,151-byte output receipt exists and its complete SHA256 is
verified. Existence is not used to infer a terminal or success, and the writer
is not repeated. This uncertainty does not concern the correct build, actual
native campaign or either saved replay; all four have authoritative terminals
and complete original streams.

The input snapshot has no .git. It retains 50 fixed baseline files, 16 complete
Linux originals and three typed-parent data fixtures. All 102 native inputs
remain byte-identical. Every raw JSON/u64 payload is archived unchanged.
The frozen 5,684-reference table binds exact document/JSON-pointer/target bytes;
198 historical aliases have explicit retained targets. No public-reader live
hash search or path rewriting is used. The unrelated next-module preparation
directory and transport lock files are outside this qualification.

## Archive identity and verification

- Archive: `evidence.tar.xz`
- Bytes: {archive["bytes"]}
- SHA256: `{archive["sha256"]}`
- Logical files: {summary["logical_files"]}
- Unique payloads: {summary["unique_objects"]}
- Logical bytes: {summary["logical_bytes"]}
- Unique bytes: {summary["unique_bytes"]}

Every archive member and manifest identity is read completely and checked by
SHA256 and Git blob identity. Verification performs no extraction:

```sh
python3 tools/retain_linux_cmdline_options_v1_evidence.py \
  --verify-archive validation/native-linux-cmdline-options-v1-20261228/evidence.tar.xz \
  --expected-sha256 {archive["sha256"]}
```

Eight evidence artifacts accompany 55 source/documentation files. This is
ordinary host adapter qualification. No kernel consumer, guest, default runtime
or full Linux acceptance is established; full acceptance remains HOLD.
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
        require(target==ROOT/relative_name(row["repository_path"]),"Publication target differs from plan")
        allowed_path(target,(ROOT,))
        raw=collection.add(source,row)
        if target.exists():require(raw_regular(target)==raw,"Existing final source differs")
        else:save(target,raw)
        collection.add(target,row)
    collect_tree(collection,work/"retainer-preparation-r2")
    for path in extra_evidence:
        path=canonical(str(path));allowed_path(path,(work,))
        require(not any(path==root or path.is_relative_to(root) for root in (
            work/"repo",work/"native-r1",work/"build-r1",ROOT)),
            "Extra evidence must be separately named acquisition/review material")
        if path.is_dir():collect_tree(collection,path)
        else:collection.add(path)
    documents={name:strict(collection.add(work/relative_name(name),row))
               for name,row in plan["process_documents"].items()}
    terminal=process_bindings(documents,EXPECTED_JOBS)
    equal(process_compact(terminal),plan["original_durable_processes"],"Original process observations changed")
    require(terminal["launches_without_complete_terminal_in_selected_documents"]==[],
            "An original known job lost its complete terminal")
    require(plan["unknown_data_writer"]["status"]=="UNKNOWN" and
            plan["unknown_data_writer"]["job_id"] is None and
            plan["unknown_data_writer"]["authoritative_terminal_available"] is False,
            "Historical UNKNOWN operation was relabeled")
    terminal["explicit_unknown_data_writer"]=plan["unknown_data_writer"]
    terminal["protected_fork_children_are_not_durable_h_jobs"]=44
    observations={"schema":"heptakernel.cmdline-options-complete-process-documents.v1",
      "documents":{name:{"identity":identity(work/name),"original_utf8":raw_regular(work/name).decode("utf-8")}
                   for name in plan["process_documents"]},
      "original_complete_durable_processes":23,"unknown_data_writer":plan["unknown_data_writer"],
      "protected_fork_children_separately_retained":44,"original_u64_text_not_reformatted":True,
      "signed_mmap_fd_minus_one_preserved":True,"original_request_and_API_documents_retained_as_recorded":True,
      "new_target_calls":0,"new_compiler_calls":0,"retention_preparation_receipts_retained_in_archive":True}
    qualified=plan["qualification"]
    manifest={"schema":SCHEMA,"files":collection.files,"system_prerequisites":collection.system,
      "owned_roots":[str(p) for p in collection.roots],"original_work_root":str(work),
      "original_repository_root":str(work/"repo"),"publication_repository_root":str(ROOT),
      "qualification":qualified,"scope":qualified["scope"],"preflight_plan":identity(plan_path),
      "relative_field_bindings":collection.relative,"historical_identity_bindings":collection.historical,
      "generic_relative_identity_paths_allowed":False,"original_raw_unsigned_and_signed_integer_text_preserved":True,
      "unknown_historical_data_job":plan["unknown_data_writer"],"new_target_calls":0,"new_compiler_calls":0,
      "new_target_child_processes":0,"new_static_decoder_processes":0,
      "archive_reader_scope":"All byte identities without extraction or original proof/oracle/decoder/native execution."}
    output.mkdir(parents=True,exist_ok=False);allowed_path(output,(ROOT/"validation",))
    manifest_raw=dumps(manifest);save(output/"manifest.json",manifest_raw)
    archive_path=output/"evidence.tar.xz";allowed_path(archive_path,(ROOT/"validation",))
    with tarfile.open(archive_path,"x:xz",preset=6,format=tarfile.USTAR_FORMAT) as archive:
        entries=[("manifest.json",None,manifest_raw)]+[
          ("objects/"+digest,collection.objects[digest],None) for digest in sorted(collection.objects)]
        for name,path,inline in entries:
            raw=inline if path is None else raw_regular(path)
            if path is not None:require(sha(raw)==name[8:],"Payload changed before archive write")
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
            archive.addfile(info,io.BytesIO(raw))
    verified=verify_archive(archive_path)
    for name,row in collection.files.items():match_identity(raw_regular(Path(name)),row,"Original after packaging: "+name)
    require(raw_regular(plan_path)==plan_raw,"Reviewed preflight plan changed")
    save(output/"native-report.json",raw_regular(work/NATIVE_REPORT))
    save(output/"saved-replay-report.json",raw_regular(work/REPLAY_REPORTS[0]))
    save(output/"process-observations.json",dumps(observations));save(output/"terminal-statuses.json",dumps(terminal))
    summary=dict(verified,manifest=identity(output/"manifest.json"),preflight_plan=identity(plan_path),
      native_report=identity(work/NATIVE_REPORT),producer_saved_replay=identity(work/REPLAY_REPORTS[0]),
      root_saved_replay=identity(work/REPLAY_REPORTS[1]),final_source_files=plan["source_publication_plan"],
      explicit_relative_identity_fields=len(collection.relative),historical_identity_bindings=198,
      original_identity_references_checked=5684,original_complete_durable_processes=23,
      unknown_data_writer=plan["unknown_data_writer"],protected_fork_children=44,
      source_file_count=55,artifact_count=8,publication_file_count=63,
      original_reports_and_bytes_unchanged=True,original_oracle_or_verifier_reexecuted=False)
    save(output/"summary.json",dumps(summary));save(output/"README.md",readme(summary).encode("utf-8"))
    require({p.name for p in output.iterdir()}==ARTIFACTS,"Eight-artifact set differs")
    def publication_row(name,path):
        row=identity(path)
        return {"repository_path":name,"local_path":row["path"],"bytes":row["bytes"],
                "sha256":row["sha256"],"git_blob":row["git_blob"]}
    inventory={"schema":"heptakernel.linux-cmdline-options-publication.v1",
      "files":[publication_row(row["repository_path"],Path(row["publication_path"]))
               for row in plan["source_publication_plan"]]+[
               publication_row(str(path.relative_to(ROOT)),path) for path in sorted(output.iterdir())],
      "source_file_count":55,"artifact_count":8,"file_count":63,"source_only_commit":SOURCE_COMMIT,
      "reference_source_only_commit":REFERENCE_SOURCE_COMMIT,
      "native_evidence_commit":None,"all_local_paths_in_publication_staging":True,
      "original_snapshot_unchanged":True,"git_refs_updated":0}
    require(len(inventory["files"])==len({r["repository_path"] for r in inventory["files"]})==63,
            "Final publication path count differs")
    inventory_path=work/"publication-r2/publication-inventory-r1.json";save(inventory_path,dumps(inventory))
    print(json.dumps({"status":"PASS","archive":identity(archive_path),"summary":identity(output/"summary.json"),
      "inventory":identity(inventory_path),"logical_files":verified["logical_files"],
      "unique_objects":verified["unique_objects"],"logical_bytes":verified["logical_bytes"],
      "unique_bytes":verified["unique_bytes"],"publication_files":63,"new_target_calls":0,
      "new_compiler_calls":0,"git_refs_updated":0},sort_keys=True))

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
