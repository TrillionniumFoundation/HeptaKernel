#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Review saved original new99 Inspector data. Never start examined code."""
from pathlib import Path, PurePosixPath
import ast
import hashlib
import io
import json
import re
import stat
import struct
import zipfile
import zlib

BASE = Path("/tmp/heptakernel-8180-new99-inspector-recovery")
PREFIX = "__w/_temp/heptakernel-vm-account-new99-inspector/"
ORIGINAL = "/__w/_temp/heptakernel-vm-account-new99-inspector/run"
HEAD = "ea73c1dae9cf8bf65319a91b67ed73a29460afac"
ZIP_SIZE = 14156777
ZIP_SHA = "4fe0b98ff75758c6323cf2c9f8a1c3d9a6912552e0afad04f0ee66d877b3d988"
CAP = 134217728
FIXED_PACKAGES = {
    "binutils":"2.44-3", "binutils-common":"2.44-3",
    "binutils-x86-64-linux-gnu":"2.44-3", "libbinutils":"2.44-3",
    "libctf0":"2.44-3", "libctf-nobfd0":"2.44-3", "libsframe1":"2.44-3",
    "libjansson4":"2.14-2+b3", "python3":"3.13.5-1",
    "git":"1:2.47.3-0+deb13u1", "libc6":"2.41-12+deb13u6",
    "ca-certificates":"20250419+deb13u1",
}
def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def exact_id(row):
    return {k:row[k] for k in ("bytes","sha256","git_blob")}

def exact_json(raw):
    def pairs(items):
        out = {}
        for key,value in items:
            need(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    def reject(value):
        raise ValueError("nonfinite JSON: "+value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)

def safe_name(name):
    need(type(name) is str and name and "\\" not in name and "\0" not in name,
         "plain relative member")
    p = PurePosixPath(name)
    need(not p.is_absolute() and str(p)==name and
         all(v not in ("",".","..") for v in p.parts), "canonical member")
    return name

def save(relative, raw):
    p = BASE / safe_name(relative)
    p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    need(not p.is_symlink(), "inert regular destination")
    if p.exists():
        need(p.is_file() and p.read_bytes()==raw, "preserve existing exact saved data")
    else:
        with p.open("xb") as f:
            f.write(raw)
    p.chmod(0o600)
    need(p.read_bytes()==raw, "saved full bytes")
    return identity(raw)

def unpack_ustar(raw):
    need(len(raw)%512==0 and len(raw)<=CAP,"bounded aligned complete TAR")
    pos, out, rows = 0, {}, {}
    def octal(value):
        value=value.rstrip(b"\0 ").lstrip(b" ")
        need(not value or re.fullmatch(rb"[0-7]+",value), "octal TAR field")
        return int(value or b"0",8)
    def namefield(value):
        first, sep, tail=value.partition(b"\0")
        need(not sep or not any(tail),"zero padded TAR name")
        return first.decode("utf-8")
    while pos+512<=len(raw):
        h=raw[pos:pos+512]
        if not any(h):
            need(len(raw)-pos>=1024 and not any(raw[pos:]),"two zero end blocks and all tail")
            return out,rows
        need(h[257:265]==b"ustar\00000" and h[156:157]==b"0",
             "only regular USTAR entries")
        need(octal(h[148:156])==sum(h[:148])+8*32+sum(h[156:]),
             "complete TAR header checksum")
        name=namefield(h[:100]); prefix=namefield(h[345:500])
        name=safe_name((prefix+"/" if prefix else "")+name)
        need(name not in out,"unique TAR name")
        mode,size=octal(h[100:108]),octal(h[124:136])
        need(mode==0o600 and octal(h[108:116])==octal(h[116:124])==octal(h[136:148])==0,
             "original inert mode, zero owner/time")
        need(not any(h[157:257]) and not any(h[265:329]) and not any(h[500:]),
             "no links/owners/header padding")
        need(0<=size<=64*1024*1024 and pos+512+size<=len(raw),"bounded complete member")
        body=raw[pos+512:pos+512+size]
        nextpos=pos+512+((size+511)//512)*512
        need(not any(raw[pos+512+size:nextpos]),"zero member padding")
        out[name]=body;rows[name]={**identity(body),"mode":mode}
        need(len(out)<=96,"unchanged member cap")
        pos=nextpos
    raise ValueError("missing full TAR termination")

def text_section(raw):
    need(len(raw)>=64,"full ELF64 header")
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    need(h[0][:7]==b"\x7fELF\x02\x01\x01" and h[1]==3 and h[2]==62 and h[3]==1,
         "actual new99 x86-64 ET_DYN image")
    need(h[8]==64 and h[11]==64 and 0<h[12]<=4096 and 0<h[13]<h[12],
         "ELF64 section table shape")
    need(h[6]+h[11]*h[12]<=len(raw),"complete ELF section table")
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,h[6]+i*64) for i in range(h[12])]
    sn=sections[h[13]]
    need(sn[1]==3 and sn[4]+sn[5]<=len(raw),"whole section names")
    strings=raw[sn[4]:sn[4]+sn[5]]
    names=[]
    for s in sections:
        need(s[0]<len(strings),"section string index")
        end=strings.find(b"\0",s[0]);need(end>=s[0],"terminated section name")
        names.append(strings[s[0]:end].decode("ascii"))
    need(names.count(".text")==1,"one text section")
    s=sections[names.index(".text")]
    need(s[1]==1 and s[2]&6==6 and s[4]+s[5]<=len(raw),"file-backed executable text")
    return s[3],raw[s[4]:s[4]+s[5]]

def main():
    rawzip=(BASE/"original-artifact.zip").read_bytes()
    need(len(rawzip)==ZIP_SIZE and hashlib.sha256(rawzip).hexdigest()==ZIP_SHA,"entire original API artifact ZIP")
    api={n:exact_json((BASE/("original-api-"+n+".json")).read_bytes()) for n in ("run","jobs","artifacts")}
    run=api["run"]
    need(run["id"]==50198039402 and run["head_sha"]==HEAD and run["run_attempt"]==1
         and run["status"]=="completed" and run["conclusion"]=="success","one actual original successful run")
    jobs=api["jobs"]
    need(jobs["total_count"]==1 and len(jobs["jobs"])==1,"complete single-job API")
    job=jobs["jobs"][0]
    need(job["id"]==154812008921 and job["run_attempt"]==1 and job["head_sha"]==HEAD
         and job["status"]=="completed" and job["conclusion"]=="success","one actual original successful job")
    need(len(job["steps"])==11 and all(x["status"]=="completed" and x["conclusion"]=="success"
                                     for x in job["steps"]),"all original eleven steps succeed")
    arts=api["artifacts"]
    need(arts["total_count"]==1 and len(arts["artifacts"])==1,"complete single artifact API")
    art=arts["artifacts"][0]
    need(art["id"]==17185631934 and art["size_in_bytes"]==ZIP_SIZE
         and art["digest"]=="sha256:"+ZIP_SHA and art["expired"] is False,"API complete artifact identity")
    payload,ziprows={},{}
    with zipfile.ZipFile(io.BytesIO(rawzip)) as z:
        need(not z.comment and len(z.infolist())==58,"exact original 58 ZIP entries")
        for member in z.infolist():
            need(member.filename.startswith(PREFIX) and not member.is_dir() and
                 not member.flag_bits&1 and member.compress_type==zipfile.ZIP_DEFLATED,
                 "ordinary unencrypted original ZIP file")
            name=safe_name(member.filename[len(PREFIX):])
            need(name not in payload and member.file_size<=64*1024*1024,"unique bounded member")
            mode=(member.external_attr>>16)&0xffff
            need(stat.S_ISREG(mode) and stat.S_IMODE(mode)==0o600,"ZIP original regular inert mode")
            data=z.read(member)
            need(len(data)==member.file_size and zlib.crc32(data)&0xffffffff==member.CRC,
                 "whole original ZIP member and CRC")
            payload[name]=data
            ziprows[name]={**identity(data),"mode":stat.S_IMODE(mode),"zip_crc32":member.CRC}
    need(sum(len(v) for v in payload.values())==56665694,"complete physical payload")
    need(set(payload)=={"archive-manifest.json","evidence.tar.gz"}|
         {"run/"+n for n in exact_json(payload["archive-manifest.json"])["members"]},
         "exact whole physical member names")
    manifest=exact_json(payload["archive-manifest.json"])
    need(manifest["schema"]=="heptakernel.vm-stat-account-new99-inspector-ci-archive.v1"
         and manifest["all_regular_members_whole_byte_readback"] is True,"original archive manifest schema")
    packed=payload["evidence.tar.gz"]
    need(identity(packed)==manifest["archive"],"whole original gzip identity")
    need(packed[:4]==b"\x1f\x8b\x08\0" and packed[4:8]==b"\0"*4,"original ordinary zero-time gzip")
    gz=zlib.decompressobj(31)
    tar=gz.decompress(packed,CAP+1)
    need(len(tar)<=CAP and gz.eof and not gz.unconsumed_tail and not gz.unused_data,
         "one complete gzip member, CRC/ISIZE, no suffix")
    files,rows=unpack_ustar(tar)
    need(len(files)==56 and rows==manifest["members"],"all 56 TAR original bytes and modes")
    need(all(payload["run/"+name]==data for name,data in files.items()),"ZIP/TAR entire raw equality")
    sources=exact_json((BASE/"expected-sources.json").read_bytes())
    need(len(sources)==18 and sum(x["bytes"] for x in sources.values())==4258604,"all eighteen frozen activation-tree inputs")
    need({k[7:]:identity(v) for k,v in files.items() if k.startswith("inputs/")}==sources,
         "all whole original sources match independent immutable activation tree")
    parent=exact_json(files["report.json"])
    child=exact_json(files["inspection/report.json"])
    env=exact_json(files["environment/observation.json"])
    need(parent["schema"]=="heptakernel.vm-stat-account-new99-inspector-ci.v1"
         and parent["status"]=="PASS" and parent["source_commit"]==HEAD
         and parent["source_ref"]=="refs/heads/codex/hia-shared-vm-8180","original parent source/result")
    need(parent["inputs"]==sources and parent["source_input_count"]==18
         and parent["artifacts_excluding_ci_report"]=={k:v for k,v in rows.items() if k!="report.json"},
         "parent exact complete 55 original raw files")
    childrows={k[11:]:v for k,v in rows.items() if k.startswith("inspection/")}
    envrows={k[12:]:v for k,v in rows.items() if k.startswith("environment/")}
    need(len(childrows)==8 and len(envrows)==25 and parent["original_inspection_files"]==childrows
         and parent["environment_artifacts"]==envrows,"complete child/environment inventories")
    need(parent["original_inspection_report"]==identity(files["inspection/report.json"])
         and parent["original_environment_observation"]==identity(files["environment/observation.json"]),
         "original parent nested receipt identities")
    need(child["schema"]=="heptakernel.vm-stat-account-objdump-observation.v1"
         and child["status"]=="PASS" and child["complete_observation_readback"] is True
         and type(child["readonly_objdump_process_starts"]) is int
         and child["readonly_objdump_process_starts"]==1,"actual original one-child result")
    for key in ("compiler_invocations","linker_invocations","subject_entries","native_libraries_loaded",
                "source_interpreter_entries","provider_entries","prelink_entries","guest_executions"):
        need(type(child[key]) is int and child[key]==0,"original child limited scope: "+key)
    pfx="validation/vm-stat-account-new99-inspector-bound-8180/"
    snap={
        "image":(pfx+"inputs/analysis.elf","inputs/analysis.elf","image"),
        "graph":(pfx+"inputs/graph-report.json","inputs/graph-report.json","graph"),
        "graph_review":(pfx+"inputs/graph-independent-review.json","inputs/graph-independent-review.json","independent_graph_review"),
        "observer":("tools/inspect_disk_init_vm_stat_account_text_bound.py.in","inputs/observer.py","observer"),
        "tool":("validation/combined-outline-original98-inspector-bound-8180/original-tool/objdump","inputs/objdump","objdump"),
    }
    need(set(child["snapshots"])==set(snap),"all five snapshots")
    for key,(source,dest,field) in snap.items():
        need(files["inputs/"+source]==files["inspection/"+dest]
             and child["snapshots"][key]==sources[source]==child[field],
             "complete exact child snapshot: "+key)
    binding=exact_json(files["inputs/"+pfx+"actual-binding.json"])
    need(sum(child["snapshots"][k]["bytes"] for k in snap)==binding["five_fixed_input_payload_bytes"]==3858658,
         "five original snapshots complete total")
    need(child["vm_account_objects"]==binding["binding"]["VM_ACCOUNT_OBJECT_IDS"],
         "original component object identities")
    argv=["/usr/bin/x86_64-linux-gnu-objdump","-d","-z","-w","-M","intel","--insn-width=16",
          "--section=.text",ORIGINAL+"/inspection/inputs/analysis.elf"]
    need(child["command"]=={"argv":argv,"environment":{"PATH":"","LC_ALL":"C"},
                           "timeout_seconds":60,"exit_code":0},"one unchanged original objdump command")
    for stream in ("stdout","stderr"):
        need(identity(files["inspection/objdump."+stream])==child[stream]==parent["original_objdump_"+stream],
             "complete original child stream")
    need(files["inspection/objdump.stderr"]==b"" and files["invocations/inspect.stderr"]==b"","empty actual stderr")
    need(exact_json(files["invocations/inspect.stdout"])==
         {"status":"PASS","report":identity(files["inspection/report.json"]),
          "readonly_objdump_process_starts":1,"subject_entries":0},"original parent stdout receipt")
    start=exact_json(files["invocations/inspect.start.json"])
    result=exact_json(files["invocations/inspect.result.json"])
    need(set(parent["phases"])=={"inspect"},"one original phase")
    phase=parent["phases"]["inspect"]
    cmd={"argv":["/usr/bin/python3","-I","-S","-B",
        ORIGINAL+"/inputs/tools/inspect_disk_init_vm_stat_account_text_bound.py.in",
        "--image",ORIGINAL+"/inputs/"+pfx+"inputs/analysis.elf",
        "--link-report",ORIGINAL+"/inputs/"+pfx+"inputs/graph-report.json",
        "--link-review",ORIGINAL+"/inputs/"+pfx+"inputs/graph-independent-review.json",
        "--output",ORIGINAL+"/inspection"],
        "cwd":"/__w/HeptaKernel/HeptaKernel",
        "environment":{"PATH":"","LC_ALL":"C","PYTHONHASHSEED":"0"},
        "start_new_session":True,"timeout_seconds":600}
    need(start["command"]==result["command"]==cmd and start["source"]==phase["source"]==child["observer"],
         "full original invocation command/source")
    need(start["phase"]==result["phase"]==phase["phase"]=="inspect"
         and start["process_start_not_yet_observed"] is True
         and result["exit_code"]==0 and result["cleanup_errors"]==[]
         and result["process_starts"]==result["spawn_attempts"]==phase["process_starts"]==phase["spawn_attempts"]==1,
         "actual one original outer child exit0")
    need(phase["command"]=={**cmd,"exit_code":result["exit_code"],"elapsed_seconds":result["elapsed_seconds"]},
         "parent exact phase elapsed/exit")
    for label,name in (("invocation_start","inspect.start.json"),("invocation_result","inspect.result.json"),
                       ("stdout","inspect.stdout"),("stderr","inspect.stderr")):
        need(phase[label]==identity(files["invocations/"+name]),"parent original phase reference")
    for stream in ("stdout","stderr"):
        need(result[stream]==phase[stream],"original invocation result stream binding")
    need(env["schema"]=="heptakernel.vm-stat-account-new99-inspector-environment-observation.v1"
         and env["status"]=="EXACT_TOOL_AND_DEPENDENCY_BYTES_OBSERVED_INSPECTOR_NOT_RUN",
         "original preflight-only environment")
    need(env["actual_original_tool"]==child["objdump"] and env["fixed_package_versions"]==FIXED_PACKAGES,
         "original tool and twelve exact package versions")
    inputs=env["inputs"];canonical=env["canonical_files"]
    need(len(inputs)==31 and len(canonical)==17,"all original environment aliases/canonical files")
    need(set(envrows)=={"observation.json"}|{"raw/"+r["identity"]["sha256"] for r in canonical.values()}|
         {"setup/"+n for n in env["all_seven_setup_original_files"]},"all exact environment saved paths")
    seen={}
    for path,row in inputs.items():
        need(row["requested_path"]==path and identity(files["environment/"+row["saved_relative_path"]])==row["identity"],
             "entire raw requested environment input")
        value={k:row[k] for k in ("identity","original_mode","saved_relative_path")}
        need(canonical[row["resolved_path"]]==value,"original canonical identity/mode mapping")
        need(row["resolved_path"] not in seen or seen[row["resolved_path"]]==value,"consistent alias")
        seen[row["resolved_path"]]=value
    need(seen==canonical,"complete original canonical environment set")
    setup=env["all_seven_setup_original_files"]
    need(len(setup)==7 and all(identity(files["environment/setup/"+n])==v for n,v in setup.items()),
         "all seven whole setup originals")
    need(files["environment/setup/step.exit"]==b"0\n","original setup success")
    # Only selected pure data definitions from the exact original collector are
    # compiled as Python. No main, imports, Reads, subprocess, dlopen or subject
    # entry is selected or invoked.
    collector=files["inputs/tools/check_disk_init_vm_stat_account_inspector_ci.py"]
    need(identity(collector)==sources["tools/check_disk_init_vm_stat_account_inspector_ci.py"],
         "whole frozen original collector before data-only definition selection")
    module=ast.parse(collector)
    selected={"need","identity","elf_info","package_inventory","dependency_closure"}
    defs=[n for n in module.body if isinstance(n,ast.FunctionDef) and n.name in selected]
    need({n.name for n in defs}==selected and len(defs)==5,"exact five pure data definitions")
    globals_={"Path":PurePosixPath,"hashlib":hashlib,"struct":struct,"re":re,"PACKAGE_VERSIONS":FIXED_PACKAGES}
    constants={"TOOL_PATH","TOOL_ID","INTERPRETER","DIRECT_NEEDED","LIBRARY_DIRS","MAX_ELF_NODES"}
    for n in module.body:
        if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id in constants:
            globals_[n.targets[0].id]=ast.literal_eval(n.value)
    need(constants<=set(globals_),"all fixed dependency data constants")
    exec(compile(ast.Module(body=defs,type_ignores=[]),"<original-pure-byte-parsers>","exec"),globals_)
    class RecordedReads:
        def __init__(self):
            self.captures=set();self.probes=set()
        def capture(self,path,role):
            path=str(path);need(path in inputs,"only recorded original input")
            row=inputs[path];need(role in row["roles"],"original capture role")
            self.captures.add(path)
            return files["environment/"+row["saved_relative_path"]],row
        def probe(self,path):
            path=str(path);need(path in env["dependency_path_probes"],"only original recorded probe")
            self.probes.add(path)
            return env["dependency_path_probes"][path]
    reads=RecordedReads()
    replay=globals_["dependency_closure"](reads)
    need(replay==env["candidate_ELF_closure"],"whole exact saved ELF metadata, required versions and dependency closure")
    need(reads.probes==set(env["dependency_path_probes"]) and len(reads.probes)==256,"all recorded dependency path probes consumed")
    packages=globals_["package_inventory"](files["environment/"+inputs["/var/lib/dpkg/status"]["saved_relative_path"]])
    need(packages==env["installed_packages"],"whole installed package status independently parsed")
    need(replay["actual_dynamic_loader_resolution_observed"] is False
         and replay["symbol_binding_relocation_or_execution_tested"] is False
         and env["native_symbol_bindings_observed"] is False,"retain original candidate-resolution scope")
    base,textbytes=text_section(files["inspection/inputs/analysis.elf"])
    need(len(textbytes)==2529793,"complete original actual99 text extent")
    offset,count=0,0
    pattern=re.compile(rb"^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$")
    for line in files["inspection/objdump.stdout"].splitlines():
        m=pattern.fullmatch(line)
        if not m:
            need(not re.match(rb"^\s*[0-9a-f]+:",line),"unparsed disassembly byte line")
            continue
        addr=int(m[1],16);raw=bytes.fromhex(m[2].decode("ascii").strip())
        need(1<=len(raw)<=16 and addr==base+offset,"contiguous unique original decoded byte span")
        need(textbytes[offset:offset+len(raw)]==raw,"all original decoded bytes match whole linked text")
        offset+=len(raw);count+=1
    need(offset==len(textbytes),"whole original text covered, no omitted bytes")
    additional=sum(r["identity"]["bytes"] for r in inputs.values())-sum(r["identity"]["bytes"] for r in canonical.values())
    setupbytes=sum(v["bytes"] for v in setup.values());sourcebytes=sum(v["bytes"] for v in sources.values())
    extra=additional+setupbytes+sourcebytes
    need(additional==7508456 and setupbytes==27595,"independent original alias/setup budget")
    def budget(rawcount):
        return {"additional_checkout_original_source_bytes":sourcebytes,
                "additional_complete_old_tar_charge_bytes":0,
                "additional_environment_alias_charge_bytes":additional,
                "additional_original_setup_file_charge_bytes":setupbytes,
                "charged_total_bytes":rawcount+extra,"global_cap_bytes":CAP,
                "logical_or_physical_file_payload_bytes":rawcount,"unused_bytes":CAP-rawcount-extra}
    before=sum(v["bytes"] for k,v in rows.items() if k.startswith(("inputs/","environment/")))
    prereceipt=sum(v["bytes"] for k,v in rows.items() if k!="report.json")
    need(parent["before_child_payload_budget"]==budget(before)
         and parent["pre_receipt_raw_payload_budget"]==budget(prereceipt),"original phase budget arithmetic")
    finalbudget=budget(sum(len(v) for v in payload.values()))
    need(finalbudget["charged_total_bytes"]==68460349<=CAP,"complete final physical original budget")
    named=["evidence.tar.gz","archive-manifest.json","run/report.json","run/inspection/report.json","run/environment/observation.json"]
    base64chars=sum(4*((len(payload[n])+2)//3) for n in named)
    need(base64chars<=24*1024*1024,"original aggregate complete export encoding below unchanged cap")
    # Preserve original bytes, including parent remote_artifact_custody_complete
    # false. Independent results belong only in this distinct review.
    for name,raw in payload.items():
        save("original/"+name,raw)
    for name in ("run","jobs","artifacts"):
        need(exact_json((BASE/("original-api-"+name+".json")).read_bytes())==api[name],"saved original API stable")
    review={
        "schema":"heptakernel.vm-stat-account-new99-inspector-artifact-custody.v1",
        "status":"COMPLETE_ORIGINAL_ARTIFACT_AND_DECODED_TEXT_VERIFIED",
        "scope":"Saved original Inspector outputs; no Analyzer, compiler, linker, native or guest execution in this review.",
        "method":identity(Path(__file__).read_bytes()),
        "repository":"TrillionniumFoundation/HeptaKernel","source_commit":HEAD,
        "workflow_run_id":run["id"],"workflow_job_id":job["id"],"run_attempt":1,"artifact_id":art["id"],
        "official_API_originals":{n:identity((BASE/("original-api-"+n+".json")).read_bytes()) for n in api},
        "actual_original_run_and_job_success":True,"actual_all_eleven_steps_success":True,
        "original_API_log_fetch":{"status":"TOOL_TRANSPORT_CLOSED","full_raw_log_independently_read":False,
             "successful_export_observation":"Original fixed collector requires complete log export/readback before exit0; original job and all steps report success. Full export data independently recovered from the complete artifact."},
        "original_ZIP":identity(rawzip),"ZIP_prefix":PREFIX,"ZIP_file_count":58,"ZIP_payload_bytes":56665694,
        "ZIP_members":ziprows,"original_archive":identity(packed),"original_uncompressed_TAR":identity(tar),
        "original_archive_manifest":identity(payload["archive-manifest.json"]),"original_raw_files":rows,
        "all_58_ZIP_files_full_bytes_CRC_and_modes_verified":True,
        "single_complete_gzip_CRC_ISIZE_no_suffix":True,"all_56_USTAR_files_bytes_modes_padding_checksum_verified":True,
        "complete_ZIP_TAR_raw_equality":True,"whole_source_inputs_match_activation_tree":sources,
        "original_parent_report":identity(files["report.json"]),"original_inspection_report":identity(files["inspection/report.json"]),
        "original_inspection_directory":ORIGINAL+"/inspection","original_inspection_files":childrows,
        "original_stdout":child["stdout"],"original_stderr":child["stderr"],"original_child_command":child["command"],
        "original_outer_phase":phase,"original_environment":identity(files["environment/observation.json"]),
        "environment_review":{"canonical_raw_files":17,"requested_aliases":31,"all_raw_bytes_and_mode_records_verified":True,
            "ELF_nodes":len(replay["nodes"]),"dependency_edges":len(replay["edges"]),"probes":256,
            "whole_saved_metadata_closure_and_required_versions_recomputed":True,"installed_packages":len(packages),
            "fixed_package_versions":FIXED_PACKAGES,"actual_dynamic_loader_resolution_observed":False,
            "native_symbol_bindings_observed":False,"current_libopcodes_is_not_historical_library_restoration":True},
        "whole_decoded_text":{"base":base,**identity(textbytes),"instruction_byte_spans":count,
            "complete_contiguous_saved_stdout_byte_coverage":True,"instruction_semantics_or_stack_not_evaluated":True},
        "complete_final_physical_payload_budget":finalbudget,"complete_original_log_base64_chars_recomputed":base64chars,
        "independent_complete_artifact_custody":True,"all_original_reports_unchanged":True,
        "actual_original_objdump_process_starts":1,"new_objdump_process_starts_in_review":0,
        "new_Analyzer_invocations_in_review":0,"compiler_invocations_in_review":0,"linker_invocations_in_review":0,
        "native_subject_entries_in_review":0,"guest_entries_in_review":0,
        "data_only_Python_definition_load":{"source":identity(collector),"functions":sorted(selected),
             "original_tool_main_or_Reads_executed":False},
        "actual_thirteen_root_stack_result":None,"actual_boot101_image":None,"guest_acceptance":False,
        "full_linux_acceptance":"HOLD",
    }
    report=json.dumps(review,indent=2,sort_keys=True).encode()+b"\n"
    save("independent-artifact-custody.json",report)
    print(json.dumps({"status":review["status"],"review":identity(report),"original_inspection":identity(files["inspection/report.json"]),
                      "text_bytes":len(textbytes),"instruction_byte_spans":count,"charged_bytes":finalbudget["charged_total_bytes"]},sort_keys=True))

if __name__=="__main__":
    main()
