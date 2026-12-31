#!/usr/bin/env python3
"""Saved-evidence stack-context admission for the fixed poll0 VFS candidate.

This module neither compiles, decodes nor loads subject libraries.
Import-time ctypes process-image handles belong to the pre-import outer audit. It does not change
the rejected primitive-stack report. The result is a bounded substitution in
one already qualified syscall/callback context, not a new kernel image.
"""
from __future__ import annotations
import argparse
import collections
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import traceback

SUPPORT_ROOT = Path(__file__).resolve().parents[1]
FROZEN_ROOT = Path("/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/worktree")
sys.path.insert(0, str(FROZEN_ROOT / "tests"))
import test_x86_vfs_poll_zero_v1_dispatch_native as original

SCHEMA = "heptakernel.poll-zero-dispatch-stack-context-admission.v1"
ENTRY = "native_linux_vfs_dispatch"
RAW_ANALYZER_LIMIT = 65536
CAPACITY = 262144
MULTIPLE = 3
RESERVE = 4096
PINS = {
    "failed_build": (440619, "5a54fedef3893cc14575abd61fddc11a35fc7931a2a1ceab3a4d19ecbe3e46a2",
                     "8ff0b02d49a392d3157783b607c59bfb1d0a2ad9"),
    "diagnostic": (73947, "d68864e1eb0866ffc6cb0a96711c5b704c6e802cb9b51ea5163156c7c09d2db4",
                   "5fb949f04f9d62847530354b7ae2ed340447a606"),
    "runtime104_extract": (1777088, "363876a1553ed9a31e9a4e10efc5cb60930088876d2cae6c381c56a60ea66529",
                           "3e82fd862f3d96bbf22b2a169470ee221f1dfe05"),
}
ORIGINAL_REPORT = (7365946, "09ab48ef240121b8b82d45725584605b07c38e8f31dd80ea0d3b9fc6f44a96c1")
ORIGINAL_ROUTER = (24832, "7bed2f1423411afc2af71a8f4fa895717ba51e94fa31e541322b540b9b01bb7f")
ORIGINAL_ROUTER_TEXT = (17851, "3ccb746a6dc76901009be959abe0b9b7794299b9a77b426d9e7acc5612062235")
EXPECTED_BASE_BODY = 28568
EXPECTED_NEW_BODY = 28840
EXPECTED_DELTA = 272
EXPECTED_MAXIMUM = 56464
EXPECTED_REQUIRED = 173488

def require(value, message):
    if value is not True:
        raise ValueError(message)

def integer(value, label, minimum=0):
    require(type(value) is int and value >= minimum, label + ": exact integer required")
    return value

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def exact(left, right):
    return canonical(left) == canonical(right)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key: " + key)
        result[key] = value
    return result

def strict(raw):
    return json.loads(raw, object_pairs_hook=unique_object,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))

def bound_read(path, pin=None):
    path = Path(path)
    require(path.is_absolute(), "Absolute ordinary file path required")
    for parent in list(path.parents)[:-1]:
        require(stat.S_ISDIR(os.lstat(parent).st_mode), "Symlink/non-directory parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "Ordinary regular file required")
        chunks = []
        while True:
            piece = os.read(fd, 1048576)
            if not piece:
                break
            chunks.append(piece)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    fields = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_size,
                          row.st_mtime_ns, row.st_ctime_ns)
    require(fields(before) == fields(after) == fields(os.lstat(path)), "File changed during read")
    raw = b"".join(chunks)
    identity = {"path":str(path), "bytes":len(raw), "sha256":digest(raw),
                "git_blob":hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                "mode":stat.S_IMODE(before.st_mode)}
    if pin is not None:
        require(exact([identity["bytes"], identity["sha256"], identity["git_blob"]], list(pin)),
                "Fixed evidence bytes differ: " + str(path))
    return raw, identity

def propagated_bounds(functions, replacement_start, replacement_bytes):
    """A conservative summary replacement over a complete acyclic saved graph."""
    integer(replacement_start, "replacement address", 1)
    integer(replacement_bytes, "replacement bytes")
    require(type(functions) is list and bool(functions), "Nonempty complete function graph required")
    by_start = {}
    edges = 0
    for row in functions:
        start = integer(row["start"], "function start", 1)
        integer(row["bytes"], "function bound")
        require(start not in by_start, "Duplicate function address")
        require(type(row["calls"]) is list, "Explicit complete calls required")
        by_start[start] = row
    require(replacement_start in by_start, "Replacement function absent")
    require(replacement_bytes >= by_start[replacement_start]["bytes"], "This certificate only admits nonnegative growth")
    for row in functions:
        for call in row["calls"]:
            integer(call["address"], "call address", 1)
            integer(call["target"], "call target", 1)
            integer(call["caller_debt"], "caller debt")
            integer(call["bound"], "call bound")
            require(call["target"] in by_start, "Unresolved saved call target")
            require(call["bound"] == call["caller_debt"] + 8 + by_start[call["target"]]["bytes"],
                    "Saved call bound is not debt + return + callee")
            require(call["bound"] <= row["bytes"], "Call exceeds saved function bound")
            edges += 1
    active, values, visits = set(), {}, {}
    def walk(start):
        require(start not in active, "Recursive saved call graph")
        if start in values:
            return values[start]
        active.add(start)
        row = by_start[start]
        maximum = row["bytes"]
        count = int(start == replacement_start)
        for call in row["calls"]:
            child = walk(call["target"])
            count = max(count, int(start == replacement_start) + visits[call["target"]])
            if start != replacement_start:
                maximum = max(maximum, call["caller_debt"] + 8 + child)
        if start == replacement_start:
            maximum = replacement_bytes
        active.remove(start)
        values[start], visits[start] = maximum, count
        return maximum
    for row in functions:
        walk(row["start"])
    require(max(visits.values()) == 1, "Replacement appears more than once on a nested path")
    delta = replacement_bytes - by_start[replacement_start]["bytes"]
    require(all(0 <= values[key] - row["bytes"] <= delta for key, row in by_start.items()),
            "Replacement growth does not compose once")
    changed = [{"start":row["start"], "name":row["name"], "old_bytes":row["bytes"],
                "new_bytes":values[row["start"]], "delta":values[row["start"]]-row["bytes"]}
               for row in functions if values[row["start"]] != row["bytes"]]
    return {"nodes":len(by_start), "edges":edges, "values":values, "changed":changed,
            "max_nested_replacements":max(visits.values()), "acyclic":True}

def derive_saved(runtime, failed, diagnostic):
    """Verify exact saved relationships; this function performs no I/O or FFI."""
    require(runtime["schema"] == "heptakernel.existing-runtime104-json-read.v1" and
            runtime["qualification_commit"] == "66bda445c72f88aca316edae6619a82989ab9dec",
            "Wrong original runtime qualification")
    require(exact([runtime["source_file"]["bytes"], runtime["source_file"]["sha256"]],
                  list(ORIGINAL_REPORT)), "Original report identity differs")
    require(exact({key:runtime[key] for key in ("new_compilers", "new_guests", "new_native_decoders", "new_targets")},
                  {"new_compilers":0,"new_guests":0,"new_native_decoders":0,"new_targets":0}),
            "Original extraction executed new qualification")
    old = runtime["original_fields"]
    proof = old["/proofs/syscall_exit_stack_proof"]
    returned = old["/proofs/callback_finish_stack_proof"]
    require(old["/status"] == "BUILT" and exact(old["/native_linked_object_count"], 104),
            "Original full runtime is not the fixed 104-object result")
    require(proof["schema"] == "heptakernel.disk-init-syscall-exit-stack-proof.v3" and
            returned["schema"] == "heptakernel.disk-init-callback-dispatch-stack-proof.v1" and
            proof["status"] == returned["status"] == "PASS", "Original complete stack proofs missing")
    scalar_contract = {"configured_stack_bytes":CAPACITY, "minimum_capacity_multiple":MULTIPLE,
                       "additional_reserve_bytes":RESERVE, "maximum_stack_bytes":56192,
                       "required_stack_bytes":172672, "initial_stack_bytes":224,
                       "native_regions":104, "native_reachable_instructions":249170,
                       "ordinary_user_return_qualified":False, "irq_or_nested_entry_qualified":False,
                       "runtime_qualified":False, "guest_executions":0, "privileged_host_executions":0}
    for report in (proof, returned):
        require(exact({key:report[key] for key in scalar_contract}, scalar_contract),
                "Original context policy/count/qualification boundary differs")
        require(exact(report["images"], {"linked":old["/executable/linked"], "image":old["/executable/image"]}),
                "Original full image identities disagree")
    require(returned["ordinary_callback_ret_bound"] is True and
            returned["captured_frame_return_restored"] is True and
            returned["return_addresses_included"] is True and
            returned["terminal_exit_proof_sha256"] == digest(canonical(proof)),
            "Normal callback RET proof is not bound to this entire syscall proof")
    require(exact({key:proof[key] for key in ("recursive_calls","unknown_instructions",
        "unknown_stack_mutations","unresolved_indirect_calls","inconsistent_stack_merges")},
        {"recursive_calls":0,"unknown_instructions":0,"unknown_stack_mutations":0,
         "unresolved_indirect_calls":0,"inconsistent_stack_merges":0}),
        "Original graph contains unsupported stack/control flow")
    require(exact([proof["syscall_stack_address"],proof["syscall_top_address"]],[4460544,4722688]) and
            proof["syscall_top_address"]-proof["syscall_stack_address"] == CAPACITY and
            proof["actual_PT_LOAD_bytes_bound"] is True and proof["complete_native_text_binding"] and
            proof["all_original_objects_reread"] is True and proof["all_reachable_native_calls_analyzed"] is True,
            "Actual original context allocation/loaded-text binding missing")

    raw = proof["complete_raw_object_binding"]
    text = proof["complete_native_text_binding"]
    sealed = old["/executable/sealed_inputs"]
    require(type(raw) is list and type(text) is list and len(raw) == len(text) == 104,
            "Complete original object/text inventory required")
    require(exact(sorted(row["object"]["sha256"] for row in raw), sorted(sealed["object_sha256"])) and
            exact([sealed["objects"],sealed["seals"],sealed["observer_seals"],
                  sealed["original_compiler_objects_preserved"]],[104,15,15,True]),
            "Original sealed raw-object multiset differs")
    projection = [{key:row[key] for key in ("exports","loaded_text_sha256","text_base","text_bytes")}
                  for row in raw]
    require(exact(projection, text), "104 raw/loaded text projections differ")

    require(failed["schema"] == original.SCHEMA + ".build" and failed["status"] == "FAIL" and
            failed["error"] == "ValueError('Stack policy exceeded')",
            "The original rejected build must remain an exact stack rejection")
    require(exact({key:failed[key] for key in ("compiler_attempts","prelink_calls",
        "build_library_loads","build_system_handle_loads","fixture_calls","original_c_calls",
        "guest_executions","default_runtime_adopted")},
        {"compiler_attempts":59,"prelink_calls":3,"build_library_loads":6,
         "build_system_handle_loads":3,"fixture_calls":0,"original_c_calls":0,
         "guest_executions":0,"default_runtime_adopted":False}),
        "Original production attempt counts differ")
    require(type(failed["source_inputs"]) is dict and len(failed["source_inputs"]) == 122 and
            failed["export_stacks"] == {}, "Original failure source inventory/stage differs")
    require(diagnostic["status"] == "REJECTED_STACKS_MEASURED_WITHOUT_EXECUTION" and
            diagnostic["stack_limit_unchanged"] == RAW_ANALYZER_LIMIT and
            diagnostic["failed_build_report_sha256"] == PINS["failed_build"][1],
            "Wrong fixed rejected-stack diagnostic")
    require(exact({key:diagnostic[key] for key in ("new_compilers","new_subject_calls",
        "new_subject_library_loads","guests")},
        {"new_compilers":0,"new_subject_calls":0,"new_subject_library_loads":0,"guests":0}),
        "Diagnostic executed a subject")
    da = diagnostic["execution_audit"]
    require(exact({key:da[key] for key in ("static_decoder_subprocess_attempts",
        "new_subject_compiler_processes","new_subject_entry_calls","new_ctypes_library_loads",
        "rejected_attempts","active","scope_completed")},
        {"static_decoder_subprocess_attempts":2,"new_subject_compiler_processes":0,
         "new_subject_entry_calls":0,"new_ctypes_library_loads":0,"rejected_attempts":0,
         "active":False,"scope_completed":True}), "Diagnostic operation inventory differs")
    require(exact(da["decoder"],failed["decoder"]), "Actual static decoder identity differs")
    require(exact(diagnostic["policy"]["separate_stack_bytes"],
                  {"fault":16384,"syscall":CAPACITY,"irq":CAPACITY}) and
            exact([diagnostic["policy"]["minimum_capacity_multiple"],
                   diagnostic["policy"]["additional_reserve_bytes"]],[MULTIPLE,RESERVE]),
            "Original unchanged policies differ")

    libraries = failed["libraries"]
    require(set(libraries) == {"candidate","original"} and set(diagnostic["libraries"]) == set(libraries),
            "Exactly the candidate and original-control images required")
    output = Path(failed["output"])
    old_paths = libraries["original"]["object_paths"]
    new_paths = libraries["candidate"]["object_paths"]
    require(type(old_paths) is list and type(new_paths) is list and len(old_paths) == len(new_paths) == 23 and
            exact(old_paths[:22],new_paths[:22]), "The first 22 VFS objects must be reused verbatim")
    object_matches = []
    selected_original = []
    selected_candidate = []
    for index, (old_path,new_path) in enumerate(zip(old_paths,new_paths)):
        old_name = str(Path(old_path).relative_to(output))
        new_name = str(Path(new_path).relative_to(output))
        prior = failed["compiled_objects"][old_name]
        current = failed["compiled_objects"][new_name]
        old_file = failed["output_files"][old_name]
        new_file = failed["output_files"][new_name]
        require(prior["object_sha256"] == old_file["sha256"] and
                current["object_sha256"] == new_file["sha256"], "Raw compiled-object inventory differs")
        matches = [row for row in raw if row["object"]["sha256"] == old_file["sha256"] and
                   row["object"]["bytes"] == old_file["bytes"]]
        require(len(matches) == 1 and matches[0] is raw[index], "Original VFS object is not uniquely bound to original context")
        matched = matches[0]
        require(exact([matched["original_text_sha256"],matched["text_bytes"]],
                      [prior["text_sha256"],prior["text_bytes"]]),
                "Original raw/text identity differs")
        exports = sorted(row["name"] for row in prior["abi"] if row["kind"] == 2)
        require(exact(exports,sorted(matched["exports"])) and
                exact(prior["abi"],current["abi"]), "VFS export/import/parameter/width contract changed")
        if index < 22:
            require(exact(old_file,new_file), "An unchanged VFS provider was replaced")
        else:
            require(exact([old_file["bytes"],old_file["sha256"]],list(ORIGINAL_ROUTER)) and
                    exact([prior["text_bytes"],prior["text_sha256"]],list(ORIGINAL_ROUTER_TEXT)) and
                    old_file["sha256"] != new_file["sha256"], "Wrong old/new router object")
        selected_original.append(prior)
        selected_candidate.append(current)
        object_matches.append({"index":index,"original_path":old_path,"candidate_path":new_path,
            "old_file":old_file,"new_file":new_file,"runtime104_object":matched["object"],
            "original_text_sha256":matched["original_text_sha256"],"text_bytes":matched["text_bytes"],
            "exports":exports,"abi_exact":True,"unchanged_object":index<22})
    require(sum(len(row["abi"]) for row in selected_original) == 53 and
            sum(sum(item["kind"] == 2 for item in row["abi"]) for row in selected_original) == 23 and
            sum(sum(item["kind"] == 1 for item in row["abi"]) for row in selected_original) == 30,
            "23-object / 53-record / 23-export / 30-import contract differs")
    public = sorted(name for row in raw[:23] for name in row["exports"])
    require(len(public) == len(set(public)) == 23, "Duplicate/missing public VFS symbol")
    for row in selected_original:
        require(all(item["name"] in public for item in row["abi"] if item["kind"] == 1),
                "VFS import escapes the bound original subgraph")
    relocations = [item for row in raw[:23] for item in row["relocations"]]
    require(len(relocations) == 36 and all(item["target"] in public for item in relocations),
            "36 original relocation sites are not closed over VFS exports")

    functions = proof["functions"]
    require(len(functions) == 949 and exact(proof["reachable_functions"],949),
            "Complete original 949-function graph required")
    by_name = {}
    for row in functions:
        by_name.setdefault(row["name"], []).append(row)
    exports_checked = {}
    for name in ("candidate","original"):
        metadata = libraries[name]
        saved = diagnostic["libraries"][name]
        require(exact(metadata["exports"],public) and exact(saved["file"],metadata["file"]) and
                saved["text_sha256"] == metadata["text"]["sha256"],
                "Diagnostic is not bound to the actual full library")
        rows = saved["exports"]
        require(type(rows) is list and len(rows) == 23 and
                sorted(row["export"] for row in rows) == public,
                "All 23 exports, without exclusions, must have actual bounds")
        values = {}
        for row in rows:
            symbol = row["export"]
            body = integer(row["body_bytes"], "export body")
            required = integer(row["required_stack_bytes"], "export margin")
            returns = integer(row["return_sites"], "return sites", 1)
            integer(row["handoff_sites"], "handoff sites")
            require(row["handoff_sites"] == 0 and body <= RAW_ANALYZER_LIMIT and
                    required == MULTIPLE*(body+8)+RESERVE and
                    exact(row["fits_unchanged_limit"], required <= RAW_ANALYZER_LIMIT),
                    "Raw analyzer, balanced-return or original primitive result changed")
            chain = row["longest_chain"]
            require(type(chain) is list and bool(chain) and
                    exact(chain[0]["derived_bytes"],body) and chain[0]["symbol"] == symbol,
                    "Actual longest-chain root differs")
            require(len(by_name.get(symbol,[])) == 1, "Original context export is absent or ambiguous")
            prior = by_name[symbol][0]
            if name == "original" or symbol != ENTRY:
                require(body == prior["bytes"], "Unchanged original export bound differs")
            values[symbol] = {"body_bytes":body,"required_stack_bytes":required,
                "primitive_margin_passed":row["fits_unchanged_limit"],
                "return_sites":returns,"handoff_sites":0}
        exports_checked[name] = values
    require(exact([exports_checked["original"][ENTRY]["body_bytes"],
                   exports_checked["candidate"][ENTRY]["body_bytes"]],
                  [EXPECTED_BASE_BODY,EXPECTED_NEW_BODY]), "Unexpected fixed router growth")
    rejected = [key for key,value in exports_checked["original"].items()
                if not value["primitive_margin_passed"]]
    require(exact(sorted(rejected), sorted([ENTRY,"native_vfs_preadv_syscalls","native_vfs_preadv2_syscalls"])),
            "Historical primitive-limit rejection set changed")
    router = by_name[ENTRY][0]
    graph = propagated_bounds(functions,router["start"],EXPECTED_NEW_BODY)
    require(exact([graph["nodes"],graph["edges"],len(graph["changed"])],[949,4562,8]) and
            all(row["delta"] == EXPECTED_DELTA for row in graph["changed"]),
            "Full-context summary replacement differs")
    bridge = by_name["native_disk_init_usercopy_frame"][0]
    require(bridge["bytes"] == proof["bridge_transitive_bound_bytes"] == 55960 and
            proof["initial_stack_bytes"]+8+bridge["bytes"] == proof["maximum_stack_bytes"],
            "Original highest bridge chain differs")
    new_bridge = graph["values"][bridge["start"]]
    components = copy.deepcopy(proof["component_bounds"])
    require(components["bridge_call"] == proof["maximum_stack_bytes"] and
            max(components.values()) == proof["maximum_stack_bytes"],
            "Original full component maximum differs")
    components["bridge_call"] = proof["initial_stack_bytes"]+8+new_bridge
    maximum = max(components.values())
    required = MULTIPLE*maximum+RESERVE
    require(exact([new_bridge,maximum,required],[56232,EXPECTED_MAXIMUM,EXPECTED_REQUIRED]) and
            required <= CAPACITY, "New bounded substitution exceeds the unchanged syscall capacity")
    require(exact(returned["component_bounds"],
        {**proof["component_bounds"],"normal_callback_completion":returned["dispatch_peak_stack_bytes"]}),
        "Normal callback completion was not included alongside the full bridge")
    return {
        "status":"SAVED_CONTEXT_SUBSTITUTION_BOUND",
        "old_failed_build_status":"FAIL",
        "primitive_limit_bytes":RAW_ANALYZER_LIMIT,
        "primitive_helper_unchanged":True,
        "all_23_exports":exports_checked,
        "original_primitive_rejections_preserved":sorted(rejected),
        "original_full_images":proof["images"],
        "original_syscall_proof_schema":proof["schema"],
        "original_callback_proof_schema":returned["schema"],
        "original_proof_sha256":digest(canonical(proof)),
        "original_stack_interval":[proof["syscall_stack_address"],proof["syscall_top_address"]],
        "original_raw_objects":104,
        "matched_original_vfs_objects":object_matches,
        "changed_raw_objects":1,
        "object_count":23,"records":53,"relocations":36,"public_exports":23,"imports":30,
        "graph_nodes":graph["nodes"],"graph_edges":graph["edges"],
        "acyclic":graph["acyclic"],"max_nested_router_occurrences":graph["max_nested_replacements"],
        "changed_nodes":graph["changed"],
        "body_delta":EXPECTED_DELTA,"old_bridge_body":bridge["bytes"],"new_bridge_bound":new_bridge,
        "initial_debt":224,"call_return_bytes":8,"old_maximum_stack_bytes":56192,
        "maximum_stack_bytes":maximum,"minimum_capacity_multiple":MULTIPLE,
        "additional_reserve_bytes":RESERVE,"required_stack_bytes":required,
        "configured_stack_bytes":CAPACITY,"capacity_after_margin":CAPACITY-required,
        "component_bounds":components,
        "ordinary_callback_ret_bound_preserved":True,
        "ordinary_user_return_qualified":False,"irq_or_nested_entry_qualified":False,
        "new_kernel_image_built":False,"default_runtime_adopted":False,
        "host_stack_precondition_established":False,"fixture_execution_qualified":False,
        "full_linux_acceptance":"HOLD",
        "limitations":[
            "This is a summary replacement in the fixed saved syscall/callback graph, not a new loaded kernel image.",
            "Other raw objects, public/import ABI, entry and return transport are unchanged obligations.",
            "Boot, fault, IRQ, user return, SMP, compiler correctness and general memory safety are not newly qualified.",
            "A new host entry must separately bind its current thread stack interval and machine-entry RSP before any target call."
        ]
    }

def verify_failed_artifacts(path, failed):
    """Reuse the original non-stack gates with their exact original source globals."""
    path = Path(path)
    output = Path(failed["output"])
    require(path == output/"report.json", "Original failed report path changed")
    original.verify_sources(output,failed["source_inputs"])
    original.verify_tools(failed["tools"])
    require(exact(failed["source_check"],original.check_source()), "Original source inverse changed")
    original.transport.check_identity(failed["original_router_source"])
    require(Path(failed["original_router_source"]["path"]) == output/"original-router-source.hepta" and
            Path(failed["original_router_source"]["path"]).read_bytes() == original.original_router_source(),
            "Exact original control source changed")
    libraries = original.verify_original_reports(output,failed,failed["tools"])
    original.verify_build_audit(output,failed,failed["tools"])
    require(exact(failed["decoder"],original.native.trusted_decoder()), "Original decoder changed")
    require(exact(failed["libraries"],libraries) and
            exact(failed["output_files"],original.artifacts(output)),
            "Complete original build artifacts changed")
    return libraries

def source_paths():
    return sorted(set(original.source_paths()) | {Path(__file__).resolve(),
        SUPPORT_ROOT/"tests/test_x86_vfs_poll_zero_v1_dispatch_stack_context.py",
        SUPPORT_ROOT/"docs/native-x86-vfs-poll-zero-dispatch-context-v1.md"})

def source_inputs():
    return {str(path):bound_read(path)[1] for path in source_paths()}

def read_evidence(paths):
    require(set(paths) == set(PINS), "Exactly the three fixed saved evidence roles required")
    data, identities = {}, {}
    for role in PINS:
        raw, identity = bound_read(Path(paths[role]),PINS[role])
        data[role], identities[role] = strict(raw), identity
    return data, identities

def verified_context(paths):
    data, identities = read_evidence(paths)
    value = derive_saved(data["runtime104_extract"],data["failed_build"],data["diagnostic"])
    libraries = verify_failed_artifacts(paths["failed_build"],data["failed_build"])
    for role, row in identities.items():
        require(exact(bound_read(Path(row["path"]),PINS[role])[1],row),
                "Evidence changed after full verification")
    return value, libraries, identities, data["failed_build"]

def admit(output, failed_path, diagnostic_path, runtime_extract_path):
    output = Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    paths = {"failed_build":str(Path(failed_path).absolute()),
             "diagnostic":str(Path(diagnostic_path).absolute()),
             "runtime104_extract":str(Path(runtime_extract_path).absolute())}
    report = {"schema":SCHEMA,"status":"RUNNING","output":str(output),"evidence_paths":paths,
              "new_compilers":0,"new_decoders":0,"new_subject_library_loads":0,"new_targets":0,
              "new_guests":0,"default_runtime_adopted":False}
    original.save(output/"report.json",report)
    try:
        frozen = source_inputs()
        report["source_inputs"] = frozen
        derived,libraries,evidence,_ = verified_context(paths)
        require(exact(frozen,source_inputs()), "Admission source/tool closure changed")
        report.update(status="ADMITTED_CONTEXT",derived=derived,libraries=libraries,evidence=evidence,
                      host_stack_precondition_established=False,
                      original_failed_report_unchanged=True)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc())
        raise
    finally:
        original.save(output/"report.json",report)
    try:
        verify_admission(output/"report.json")
    except BaseException as error:
        report.update(status="FAIL",failure_stage="final-file-only-admission-verification",
                      error=repr(error),traceback=traceback.format_exc())
        original.save(output/"report.json",report)
        raise
    return report

def verify_admission(path):
    raw,_ = bound_read(Path(path))
    report = strict(raw)
    require(report["schema"] == SCHEMA and report["status"] == "ADMITTED_CONTEXT" and
            Path(path) == Path(report["output"])/"report.json", "Incomplete independent context admission")
    require(exact(report["source_inputs"],source_inputs()), "Admission source closure differs")
    derived,libraries,evidence,failed = verified_context(report["evidence_paths"])
    require(exact(report["derived"],derived) and exact(report["libraries"],libraries) and
            exact(report["evidence"],evidence), "Saved context admission differs from full recomputation")
    require(exact({key:report[key] for key in ("new_compilers","new_decoders",
        "new_subject_library_loads","new_targets","new_guests","default_runtime_adopted",
        "host_stack_precondition_established","original_failed_report_unchanged")},
        {"new_compilers":0,"new_decoders":0,"new_subject_library_loads":0,"new_targets":0,
         "new_guests":0,"default_runtime_adopted":False,
         "host_stack_precondition_established":False,"original_failed_report_unchanged":True}),
        "Context admission acquired execution or adoption credit")
    return failed

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--admit",action="store_true")
    group.add_argument("--verify",type=Path)
    parser.add_argument("--failed-build",type=Path)
    parser.add_argument("--diagnostic",type=Path)
    parser.add_argument("--runtime104-extract",type=Path)
    parser.add_argument("--output",type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"Use -I -S -B")
    if args.verify:
        failed = verify_admission(args.verify)
        result = {"status":"VERIFIED_CONTEXT","original_failed_build_status":failed["status"],
                  "new_targets":0,"new_decoders":0,"new_compilers":0,"default_runtime_adopted":False}
    else:
        require(all((args.failed_build,args.diagnostic,args.runtime104_extract,args.output)),
                "All exact evidence inputs and fresh output required")
        report = admit(args.output,args.failed_build,args.diagnostic,args.runtime104_extract)
        result = {"status":report["status"],"required_stack_bytes":report["derived"]["required_stack_bytes"],
                  "configured_stack_bytes":CAPACITY,"new_targets":0,"new_decoders":0,
                  "new_compilers":0,"default_runtime_adopted":False}
    print(json.dumps(result,sort_keys=True))

if __name__ == "__main__":
    main()
