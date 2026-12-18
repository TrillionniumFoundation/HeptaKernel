#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure saved-byte review of the exact activated boot101 result.

No original builder, compiler, linker, disassembler, Analyzer, prove, context
builder, native entry or guest is invoked. The enclosing source loader preserves
all original top-level order. The only reused operations are data admission,
original command-receipt checks, and complete original ELF/text/metadata binding.
The original context/core ACTUAL_BINDING values are not modified.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Original byte assertions must remain enabled")

ACTUAL_BINDING = {
  "schema": "heptakernel.vm-account-boot101-caller-context-actual-inputs.v1",
  "files": {
    "parent_report": {
      "bytes": 341393,
      "sha256": "44c45ed0353c9d57b44c424ce60e4aa852355c0345d8d0c294a5a09b0c295126",
      "git_blob": "2fe4681b87b2749418a30317de43c8cdb03d8f3d"
    },
    "whole_link_binding": {
      "bytes": 199381,
      "sha256": "0dfb6bbde91709b5d23cfceb2b60327fcf792192a27a6397fabe09c85e2a4f11",
      "git_blob": "78eb3169b490212dabb6a874fbd29df63c2378c4"
    },
    "runtime_bindings": {
      "bytes": 108023,
      "sha256": "838d3b48fa407e988fa5049b62beb2587cb6eefa2446d8bf9c083d5028a6379b",
      "git_blob": "b8ce6777e2190a8a133c1dc4b018d85160ed4aac"
    },
    "object_admission": {
      "bytes": 173761,
      "sha256": "ec53e2fe41d49915ebfd041cc92e95f83d90366aa22384181b96570a35388a1a",
      "git_blob": "f43f0658a4411f504f8e0328029a22abb6b1f20f"
    },
    "ELF64": {
      "bytes": 2910880,
      "sha256": "815d3fed3527ac031437c5b3df120a5d5c00670a65b75fe8462b9c5fe5829b3f",
      "git_blob": "30413b97d09f5d18ca7a86bc55f5f3b8bbbd3ace"
    },
    "ELF32": {
      "bytes": 2905668,
      "sha256": "6e26e75307d304adfb1fa1ccc77b311d82573c32cf9d82828d5aeb4efcb5d95f",
      "git_blob": "750b24c8416ca2116d97efe2a7638fe3a70af9a4"
    },
    "assembly": {
      "bytes": 164624,
      "sha256": "f0334ad2a07331ca5c47bf0589d3471ccf12f2e36f2974f526af79d04ce528e3",
      "git_blob": "29658ecf631401e90487b731f48a8ed80841b5bb"
    }
  }
}
RAW_FILE_COUNT = 175
MAX_ALL_BYTES = 128 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
SOURCE_COMMIT = "4939a0371fe7395458fe2385d8fee8f73277adbd"
RUN_ID = "50274393089"
ENCLOSER = {
    "path": "tools/review_vm_account_saved_callers_elf32.py.in",
    "bytes": 28906,
    "sha256": "b4b89aff90cc38b5ef8ae59552ffefcc9b80cf06a47df5451400a60bc2643132",
    "git_blob": "d09a4a21502c005aa8ce45a4f49c2447081094ea"
}
BUILDER = {
    "bytes": 72608,
    "sha256": "1ce46b35a11c20464b3517d7e2d4379a588d56b2aba5c93d349fe311eb8bee4e",
    "git_blob": "5630b29ce974f55c9e47aec190d76a3517dbc115"
}
WORKFLOW = {
    "bytes": 11735,
    "sha256": "4c894b014364e396a6b7f004f3b9b84c40690d5a306bc0d79282949d390a18ba",
    "git_blob": "72bc590bfcd90172dae4703ebb16e4d387b53e39"
}

def need(value, detail):
    if not value:
        raise ValueError(detail)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def constants(raw,names):
    """Only literal constants are parsed; the original builder is never loaded."""
    out={}
    for node in ast.parse(raw).body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            name=node.targets[0].id
            if name in names:
                need(name not in out,"unique exact source constant")
                out[name]=ast.literal_eval(node.value)
    need(set(out)==set(names),"complete requested source constants")
    return out

def loader(source_root,tool_snapshot):
    source_root=Path(source_root).resolve(strict=True)
    path=source_root/ENCLOSER["path"]
    need(path.resolve(strict=True)==path and path.is_file(),"canonical whole source loader")
    raw=path.read_bytes()
    need(identity(raw)=={k:ENCLOSER[k] for k in ("bytes","sha256","git_blob")},"exact reviewed source loader")
    namespace={"__name__":"_saved_boot101_data_loader","__file__":str(path),"__package__":None}
    exec(compile(raw,str(path),"exec",dont_inherit=True),namespace)
    loaded=namespace["load_sources"](source_root,tool_snapshot)
    loaded["encloser_item"]=namespace["saved_file"](path)
    need(loaded["encloser_item"]["raw"]==raw,"whole loader remains unchanged")
    need(loaded["context_template"]["ACTUAL_BINDING"] is None
         and loaded["core"]["ACTUAL_BINDING"] is None,"original gates remain unbound")
    contract,helpers=loaded["context_template"]["load_helper_contract"](loaded["helpers"])
    return namespace,loaded,contract,helpers

def admit_saved_files(savedfiles, context):
    # Exact original admission body follows; the original context namespace is never mutated.
    read_saved=context["read_saved"]
    relative_name=context["relative_name"]
    exact_id=context["exact_id"]
    replacement_graph_view=context["replacement_graph_view"]
    ACTUAL_ROLES=context["ACTUAL_ROLES"]
    ORIGIN_INPUTS=context["ORIGIN_INPUTS"]
    HELPER_SOURCES=context["HELPER_SOURCES"]
    COMPONENT_REPORT=context["COMPONENT_REPORT"]
    COMPONENT_REVIEW=context["COMPONENT_REVIEW"]
    GRAPH_REPORT=context["GRAPH_REPORT"]
    GRAPH_REVIEW=context["GRAPH_REVIEW"]
    REPLACEMENT_INPUTS=context["REPLACEMENT_INPUTS"]
    need(type(ACTUAL_BINDING) is dict
         and ACTUAL_BINDING.get("schema") == "heptakernel.vm-account-boot101-caller-context-actual-inputs.v1"
         and set(ACTUAL_BINDING) == {"schema", "files"}
         and type(ACTUAL_BINDING["files"]) is dict
         and set(ACTUAL_BINDING["files"]) == set(ACTUAL_ROLES),
         "actual seven-file binding is absent or has not been independently frozen")
    need(type(savedfiles) is dict and len(savedfiles) == RAW_FILE_COUNT,
         "complete175-file saved run, with parent and no substituted checkout tree")
    for name, item in savedfiles.items():
        relative_name(name)
        need(type(item) is dict and type(item.get("raw")) is bytes,
             "each saved entry contains original complete bytes")
    total = sum(len(item["raw"]) for item in savedfiles.values())
    need(total <= MAX_ALL_BYTES, "one complete saved-byte input cap, not a per-group cap")
    for role, name in ACTUAL_ROLES.items():
        raw, _, _ = read_saved(savedfiles, name)
        need(identity(raw) == exact_id(ACTUAL_BINDING["files"][role]),
             "actual full original bytes: " + role)
    report = json.loads(savedfiles[ACTUAL_ROLES["parent_report"]]["raw"])
    need(type(report) is dict
         and report["schema"] == "heptakernel.vm-account-boot101-build.v1"
         and report["status"] == "BOOT101_ASSEMBLY_LINK_AND_WHOLE_BYTES_PREPARED",
         "original successful prepared build report, not a source or export receipt")
    expected = report["original_files_excluding_parent"]
    need(type(expected) is dict and len(expected) == RAW_FILE_COUNT - 1,
         "all174 original pre-parent file identities")
    wanted = {"run/" + relative_name(name) for name in expected} | {"run/report.json"}
    need(set(savedfiles) == wanted, "exact original175-file logical saved run")
    raws, paths, inventory, actual_paths = {}, {}, {}, set()
    for name in sorted(savedfiles):
        raw, path, mode = read_saved(savedfiles, name)
        need(str(path) not in actual_paths, "each logical run file has one distinct local path")
        actual_paths.add(str(path))
        value = identity(raw)
        if name == "run/report.json":
            need(mode == 0o600, "original parent mode0600")
        else:
            original = expected[name[len("run/"):]]
            need(set(original) == {"bytes", "sha256", "git_blob", "mode"}
                 and type(original["mode"]) is int
                 and mode == original["mode"] and value == exact_id(original),
                 "full original file identity and mode: " + name)
        raws[name], paths[name] = raw, path
        inventory[name] = {**value, "mode": mode}
    source_inputs = report["source_inputs"]
    need(type(source_inputs) is dict and len(source_inputs) == 31,
         "complete31 original source/input roles")
    for name, value in source_inputs.items():
        name = relative_name(name)
        need(identity(raws["run/inputs/" + name]) == exact_id(value),
             "original source-input snapshot: " + name)
    for name, value in ORIGIN_INPUTS.items():
        need(identity(raws["run/inputs/" + name]) == exact_id(value),
             "original frozen99 or seed evidence: " + name)
    for role in ("runtime", "native"):
        pin = HELPER_SOURCES[role]
        need(identity(raws["run/inputs/" + pin["path"]]) == exact_id(pin),
             "saved exact runtime/native byte helper")
    expected_gate_paths = {"component_stack_report": COMPONENT_REPORT,
                           "component_stack_review": COMPONENT_REVIEW}
    need(set(report["actual_prerequisites"]) == set(expected_gate_paths),
         "same exact two actual component qualification roles")
    for role, path in expected_gate_paths.items():
        row = report["actual_prerequisites"][role]
        need(row["path"] == path and exact_id(row) == identity(raws["run/inputs/" + path]),
             "whole actual report and independent review snapshots")
    view = replacement_graph_view(raws["run/inputs/" + GRAPH_REPORT],
        raws["run/inputs/" + GRAPH_REVIEW], raws["run/inputs/" + COMPONENT_REPORT],
        raws["run/inputs/" + COMPONENT_REVIEW])
    need(report["component_graph_report"] == identity(raws["run/inputs/" + COMPONENT_REPORT])
         and report["component_graph_review"] == identity(raws["run/inputs/" + COMPONENT_REVIEW])
         and report["component_graph_projection"] == view["replacement_provenance"]
         and report["materialized_native_graph"] == {"historical_retained": 91, "actual_replacements": 8},
         "full parent report retains exact new and historical provenance")
    current = {row["label"]: row for row in view["candidate_objects"]}
    for label, path in REPLACEMENT_INPUTS.items():
        name = "run/inputs/" + path
        need(identity(raws[name]) == current[label]["identity"]
             and inventory[name]["mode"] == 0o600,
             "whole actual replacement snapshot and mode")
    build = report["build"]
    for role, key in (("ELF64", "linked"), ("ELF32", "image"), ("assembly", "assembly"),
                      ("whole_link_binding", "whole_link_binding"),
                      ("runtime_bindings", "runtime_byte_bindings")):
        need(identity(raws[ACTUAL_ROLES[role]]) == exact_id(build[key]),
             "original build report binds actual product: " + role)
    need(report["runtime_activation"] is False
         and report["full_integrated_stack_proved"] is False
         and report["actual_external_caller_stack"] is None
         and report["actual_IRQ_or_NMI_stack"] is None
         and report["actual_guest_prefix_results"] is None
         and report["guest_entries"] == report["native_subject_entries"]
             == report["original_HIA_compiler_calls"] == 0,
         "prepared builder is not external-stack, native-subject or guest qualification")
    need(report["original_parent_CI_conclusion"] == "failure"
         and report["successful_original99_ld_rerun"] is False,
         "original99 parent failure and successful child are not relabeled")
    need(raws["run/environment/before.json"] == raws["run/environment/after.json"]
         and identity(raws["run/environment/before.json"]) == exact_id(report["whole_environment_before"])
         and identity(raws["run/environment/after.json"]) == exact_id(report["whole_environment_after"])
         and report["all_environment_bytes_equal"] is True, "original environment byte equality")
    return report, raws, paths, inventory, total


def source_checks(report,raws,context):
    need(report["repository"]=="TrillionniumFoundation/HeptaKernel"
         and report["source_commit"]==SOURCE_COMMIT and str(report["CI_run_id"])==RUN_ID
         and str(report["CI_run_attempt"])=="1","exact activated original workflow")
    active=raws["run/inputs/tools/build_disk_init_vm_account_boot.py"]
    need(identity(active)==BUILDER
         and active==raws["run/inputs/tools/build_disk_init_vm_account_boot_bound.py.in"]
         and identity(raws["run/inputs/.github/workflows/disk-init-vm-stat-account-boot-build.yml"])==WORKFLOW,
         "whole exact activated builder, alias and unchanged workflow")
    values=constants(active,{"FIXED_INPUTS","ACTUAL_BINDING","TOOLS","PACKAGE_VERSIONS","SETUP_FILES",
                            "ENTRY","BOUND_TEMPLATE","WORKFLOW","BOOT_SOURCE","LINKER_SOURCE"})
    expected=dict(values["FIXED_INPUTS"])
    need(len(expected)==18,"all18 original fixed inputs")
    for row in values["ACTUAL_BINDING"].values():
        expected[row["path"]]={k:row[k] for k in ("bytes","sha256","git_blob")}
    graph=context["replacement_graph_view"](raws["run/inputs/"+context["GRAPH_REPORT"]],
        raws["run/inputs/"+context["GRAPH_REVIEW"]],raws["run/inputs/"+context["COMPONENT_REPORT"]],
        raws["run/inputs/"+context["COMPONENT_REVIEW"]])
    current={row["label"]:row for row in graph["candidate_objects"]}
    for label,path in context["REPLACEMENT_INPUTS"].items():
        expected[path]=current[label]["identity"]
    expected.update({values["ENTRY"]:BUILDER,values["BOUND_TEMPLATE"]:BUILDER,values["WORKFLOW"]:WORKFLOW})
    need(len(expected)==31 and report["source_inputs"]==expected
         and report["actual_prerequisites"]==values["ACTUAL_BINDING"],"entire exact31 source/actual map")
    for path,row in expected.items():
        need(identity(raws["run/inputs/"+path])==row,"full frozen or actual source "+path)
    need(raws["run/inputs/runtime-assembly/boot.S"]==raws["run/inputs/"+values["BOOT_SOURCE"]],
         "original whole assembly input")
    need(report["full_linux_acceptance"]=="HOLD","unchanged scope boundary")
    return values

def command_checks(context,helpers,report,raws,values):
    indexed,old_paths=context["check_original_commands"](report,raws)
    before=json.loads(raws["run/environment/before.json"])
    measured=json.loads(raws["run/environment/measured-toolchain.json"])
    need(measured["schema"]=="heptakernel.vm-account-boot101-measured-toolchain.v1"
         and measured["status"]=="MEASURED_BEFORE_BOOT_BUILD"
         and measured["whole_environment_before"]==identity(raws["run/environment/before.json"])
         and measured["dpkg_status"]==identity(raws["run/environment/dpkg-status.raw"])
         and measured["selected_tools"]==before["selected_tools"]
         and measured["all_installed_packages"]==before["all_installed_packages"],
         "whole original measured environment")
    expected=["apt-get","install","-y","--no-install-recommends"]
    expected.extend(name+"="+version for name,version in values["PACKAGE_VERSIONS"].items())
    need(raws["run/setup/step.exit"]==b"0\n"
         and raws["run/setup/update.argv.txt"]==b"apt-get update\n"
         and raws["run/setup/install.argv.txt"]==("\n".join(expected)+"\n").encode(),
         "whole exact original setup")
    tools={"gcc-version":"gcc","gcc-target":"gcc","ld-version":"ld","nm-version":"nm",
        "objcopy-version":"objcopy","objdump-version":"objdump","assemble":"gcc",
        "assembly-disassembly":"objdump","assembly-undefined":"nm","boot-link":"ld",
        "boot-undefined":"nm","boot-convert":"objcopy"}
    product=PurePosixPath(old_paths["ELF64"]).parent;run=product.parent
    for label,receipt in indexed.items():
        command=receipt["command"];key=tools[label]
        limit=10 if label.endswith("-version") or label=="gcc-target" else 90 if label=="assemble" else 60
        need(command["argv"][0]==values["TOOLS"][key]
             and command["executable"]==before["selected_tools"][key]
             and command["timeout_seconds"]==limit and 0<command["effective_timeout_seconds"]<=limit
             and command["address_space_bytes"]==2*1024*1024*1024
             and command["per_file_bytes"]==MAX_FILE_BYTES and command["start_new_session"] is True,
             "whole actual tool and original bounded command "+label)
        need(command["environment"]=={"PATH":"/usr/bin:/bin","LC_ALL":"C","LANG":"C","TZ":"UTC","TMPDIR":str(run/"scratch")}
             and raws["run/streams/"+label+".stderr"]==b"","original environment and complete stderr "+label)
        if label!="boot-link":
            need(command["inherited_sealed_descriptors"]==[],"only linker receives sealed FDs")
    for label,key,option in (("gcc-version","gcc","--version"),("gcc-target","gcc","-dumpmachine"),
                            ("ld-version","ld","--version"),("nm-version","nm","--version"),
                            ("objcopy-version","objcopy","--version"),("objdump-version","objdump","--version")):
        receipt=indexed[label];raw=raws["run/streams/"+label+".stdout"];text=raw.decode()
        need(receipt["command"]["argv"]==[values["TOOLS"][key],option],"exact metadata argv")
        need((re.fullmatch(r"x86_64-(?:(?:pc|unknown)-)?linux-gnu\n",text) is not None) if label=="gcc-target"
             else (re.search(r"\b14\.2\.0\b" if key=="gcc" else r"\b2\.44\b",text) is not None),
             "recorded exact tool version or target")
        need(measured["metadata_commands"][label]=={"stdout":identity(raw),"stderr":identity(b""),"text":text,
             "command":receipt["command"],"exit_code":0},"complete original metadata command")
    assembly=str(product/"runtime.o")
    need(indexed["assemble"]["command"]["argv"]==[values["TOOLS"]["gcc"],"-m64","-c","-nostdlib","-fno-pie",
        str(run/"inputs/runtime-assembly/boot.S"),"-o",assembly],"exact assemble command")
    need(indexed["assembly-disassembly"]["command"]["argv"]==[values["TOOLS"]["objdump"],"-dr",assembly]
         and indexed["assembly-undefined"]["command"]["argv"]==[values["TOOLS"]["nm"],"-u",assembly]
         and indexed["boot-undefined"]["command"]["argv"]==[values["TOOLS"]["nm"],"-u",old_paths["ELF64"]],
         "exact inspection commands")
    command=indexed["boot-link"]["command"];fds=command["inherited_sealed_descriptors"]
    prefix=[values["TOOLS"]["ld"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000",
            "-T",str(run/"inputs"/values["LINKER_SOURCE"]),"-o",old_paths["ELF64"]]
    need(len(fds)==len(set(fds))==101 and all(type(fd) is int and fd>=3 for fd in fds)
         and command["argv"]==prefix+["/proc/self/fd/"+str(fd) for fd in fds],"exact101 sealed linker inputs")
    need(indexed["boot-convert"]["command"]["argv"]==[values["TOOLS"]["objcopy"],"-O","elf32-i386",
         old_paths["ELF64"],old_paths["ELF32"]],"exact ELF32 conversion")
    for label in ("assemble","boot-link","boot-undefined","boot-convert"):
        need(raws["run/streams/"+label+".stdout"]==b"","whole original build stdout empty")
    dis=raws["run/streams/assembly-disassembly.stdout"].decode()
    helpers["runtime"]["check_assembly_disassembly"](dis,Path(assembly))
    for target in helpers["runtime"]["CALLS"].values():
        need(len(re.findall(r"\bR_X86_64_PLT32\s+"+re.escape(target)+r"-",dis))==1,
             "exact original assembly direct-call relocation")
    wanted=set(helpers["runtime"]["CALLS"].values())|{"native_syscall_capture","native_disk_init_irq_user",
        "native_disk_init_timer_irq","__kernel_start","__kernel_end"}
    need({line.split()[-1].decode("ascii") for line in raws["run/streams/assembly-undefined.stdout"].splitlines()}==wanted,
         "complete original undefined assembly set")
    return indexed,old_paths

def review(source_root,saved_root,tool_snapshot):
    module,loaded,contract,helpers=loader(source_root,tool_snapshot)
    context=loaded["context_template"]
    saved=module["load_original_run"](saved_root)
    report,raws,paths,inventory,total=admit_saved_files(saved,context)
    snapshot=module["input_snapshot"](loaded,saved,
        [loaded["encloser_item"],module["saved_file"](Path(__file__).resolve(strict=True))])
    need(sum(row["bytes"] for row in snapshot.values())<=MAX_ALL_BYTES,"one saved input aggregate bound")
    values=source_checks(report,raws,context)
    commands,old_paths=command_checks(context,helpers,report,raws,values)
    admitted,planned,whole,runtime,parsed,symbols,path_moves=context["repeat_original_byte_bindings"](
        contract,helpers,report,raws,paths,old_paths)
    sealed=report["build"]["sealed_input_receipt"]
    need(sealed["native_objects"]==100 and sealed["total_link_objects"]==101
         and sealed["original_paths_reread"] is True
         and sealed["all_native_sha256"]==[row["identity"]["sha256"] for row in planned],
         "complete100 native payload order in seal receipt")
    need(report["build"]["runtime_qualified"] is False
         and report["build"]["external_caller_stack_proof"] is None
         and report["build"]["actual_guest_results"] is None,"build result scope")
    module["reread_snapshot"](snapshot)
    need(context["ACTUAL_BINDING"] is None and loaded["core"]["ACTUAL_BINDING"] is None,
         "original templates unchanged after pure-byte checks")
    return {"schema":"heptakernel.vm-account-boot101-independent-saved-review.v1","status":"PASS","blocking_findings":[],
        "original_report":identity(raws["run/report.json"]),"source_checkpoint":SOURCE_COMMIT,
        "workflow_run_id":RUN_ID,"workflow_attempt":1,"reviewed_builder":BUILDER,"workflow":WORKFLOW,
        "contract":identity(loaded["helpers"]["output_contract"]),"actual_context_inputs":ACTUAL_BINDING,
        "original_raw_files":175,"original_raw_bytes":total,"original_inventory":inventory,
        "source_loading":loaded["receipt"],"complete_input_readback":snapshot,
        "twelve_original_commands":{name:{"command":r["command"],"exit_code":r["exit_code"],
            "stdout":r["stdout"],"stderr":r["stderr"]} for name,r in commands.items()},
        "whole_link_binding":identity(raws[context["ACTUAL_ROLES"]["whole_link_binding"]]),
        "runtime_bindings":identity(raws[context["ACTUAL_ROLES"]["runtime_bindings"]]),
        "object_admission":identity(raws[context["ACTUAL_ROLES"]["object_admission"]]),
        "images":{role:identity(raws[context["ACTUAL_ROLES"][role]]) for role in ("ELF64","ELF32","assembly")},
        "native_objects":100,"total_link_objects":101,"native_exports":112,"native_import_records":96,
        "native_CALL_relocations":136,"all_object_texts_metadata_symbols_relocations_reconstructed":True,
        "all_original_runtime_predicates_reconstructed":True,"full_saved_binding_JSON_equals_reconstruction":True,
        "runtime_path_relocations":path_moves,"physical_symbol_count":len(symbols),
        "packaging_scope":"Separate artifact custody; this checker reads all175 original run files.",
        "original_context_build_calls":0,"original_prove_calls":0,"Analyzer_calls":0,
        "compiler_linker_objdump_processes":0,"native_or_guest_entries":0,"actual_external_caller_stack":None,
        "actual_IRQ_or_NMI_stack":None,"actual_guest_prefix_results":None,"runtime_activation":False,"full_linux_acceptance":"HOLD"}

def main():
    need(ACTUAL_BINDING is not None,"pending real seven original boot input pins")
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("source-root","saved-root","tool-snapshot","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    need(args.output.is_absolute() and args.output.parent.resolve(strict=True)==args.output.parent
         and not args.output.exists(),"fresh independent review directory")
    args.output.mkdir(mode=0o700)
    try:
        result=review(args.source_root,args.saved_root,args.tool_snapshot)
        name="report.json"
    except BaseException as error:
        result={"schema":"heptakernel.vm-account-boot101-saved-review-failure.v1","status":"FAIL",
            "type":type(error).__name__,"message":str(error),"original_inputs_preserved":True,
            "new_subject_processes":0}
        raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
        path=args.output/"failure.json"
        with path.open("xb") as stream:
            os.chmod(path,0o600);stream.write(raw);stream.flush();os.fsync(stream.fileno())
        raise
    raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    need(len(raw)<=MAX_FILE_BYTES and len(raw)+sum(row["bytes"] for row in result["complete_input_readback"].values())<=MAX_ALL_BYTES,
         "complete saved inputs and independent report within unchanged data bounds")
    with (args.output/name).open("xb") as stream:
        os.chmod(args.output/name,0o600);stream.write(raw);stream.flush();os.fsync(stream.fileno())
    print(json.dumps({"status":result["status"],"report":identity(raw),"new_subject_processes":0},sort_keys=True))

if __name__=="__main__":
    main()
