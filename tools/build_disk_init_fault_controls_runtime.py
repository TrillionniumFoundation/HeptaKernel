#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and verify an additive 102-object HIA fault-controls runtime.

The original verifier runs only on its original 101-object baseline. This
candidate binds every native object, relocation, export, metadata block and
loaded byte independently. It keeps the original writable arena and linker.
Actual exception execution belongs to the separate guest campaign.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"tests")]
import build_disk_init_device_prepare_string_v1_runtime as common

SCHEMA = "heptakernel.disk-init-fault-controls-runtime.v1"
EXPORT = "native_disk_init_fault_controls"
HELPER = ROOT/"src/disk_init_fault_controls.hepta"
BOOT = ROOT/"arch/x86_64/disk_init_fault_controls_candidate_boot.S"
ABI = ROOT/"compatibility/disk-init-fault-controls-source-candidate-v1.json"
CHECKER = ROOT/"tools/check_disk_init_fault_controls_stack.py"
FROZEN = {
    "helper": "952c33c43fbdc99d8f5c613faa352d8e4e7403893442b831f13d37536931a2e8",
    "assembly": "71a4ee3e3101c829bd54d4ffd3494f5b361561f7e2d4549ef678d84856bd0d07",
    "default_boot_parent": "06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8",
}
require, sha, identity = common.require, common.sha, common.identity
read_receipt, write_json, command = common.read_receipt, common.write_json, common.command
save_inputs, section_bytes = common.save_inputs, common.section_bytes
observer_binding = common.observer_binding


def configure(path):
    global runtime, native, snapshots, BASELINE_ROOT
    base = common.configure(path)
    runtime, native, snapshots = common.runtime, common.native, common.snapshots
    BASELINE_ROOT = common.BASELINE_ROOT
    return base


def baseline_binding(path, *, execute_verifier=True):
    configure(path)
    return common.baseline_binding(path, execute_verifier=execute_verifier)


def module_from_path(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_sources(root=ROOT, baseline_root=None):
    root = Path(root)
    parent = (root if baseline_root is None else Path(baseline_root))/"arch/x86_64/disk_init_callback_dispatch_boot.S"
    paths = dict(helper=root/"src/disk_init_fault_controls.hepta",
                 assembly=root/"arch/x86_64/disk_init_fault_controls_candidate_boot.S",
                 default_boot_parent=parent)
    abi_path = root/"compatibility/disk-init-fault-controls-source-candidate-v1.json"
    abi = json.loads(abi_path.read_bytes())
    require(abi["schema"] == "heptakernel.disk-init-fault-controls-source-candidate-v1",
            "Frozen ABI schema changed")
    for name, path in paths.items():
        raw = path.read_bytes()
        require(sha(raw) == FROZEN[name] == abi["source"][name]["sha256"] and
                len(raw) == abi["source"][name]["bytes"], "Frozen source changed: "+name)
    require(abi["entry"]["required_future_symbol_alias"] == {"f0": EXPORT}
            and abi["entry"]["physical_parameter_words"] == 3,
            "Frozen scalar call contract changed")
    return dict(frozen_abi=identity(abi_path), sources={n:identity(p) for n,p in paths.items()},
        caller_edit="replace original CR read/push prefix with returned HIA helper",
        original176B_frame_preserved=True, new_control_prefix_bytes=32,
        unchanged_publisher_argument_words=6, new_helper_argument_words=3)


def qualification(directory, base):
    module = module_from_path("_fault_controls_kernel_bootstrap", ROOT/"tools/bootstrap_hia_kernel.py")
    result = module.validate_compiler(Path(directory))
    compiler = identity(Path(directory)/"compiler-rebuilt-2")
    expected = base["native"]["compiler_identities"]["kernel"]
    require(all(compiler[k] == expected[k] for k in ("bytes", "sha256")),
            "New helper uses another kernel compiler")
    return dict(directory=str(Path(directory).resolve()), compiler=compiler, qualification=result)


def compile_helper(output, directory, base, tools, journal):
    before = qualification(directory, base)
    source = HELPER.read_bytes()
    records = []
    for index in (1, 2):
        label = "compile-controls-"+str(index)
        started = time.monotonic()
        process = subprocess.run([before["compiler"]["path"]], input=source,
            capture_output=True, env={"PATH":""}, cwd=output, timeout=60)
        stdout, stderr = output/(label+".o"), output/(label+".stderr")
        stdout.write_bytes(process.stdout); stderr.write_bytes(process.stderr)
        row = dict(label=label, command=[before["compiler"]["path"]], cwd=str(output),
            returncode=process.returncode, timeout_seconds=60,
            elapsed_seconds=time.monotonic()-started, inherited_descriptors=[],
            empty_path=True, input_sha256=sha(source), stdout=identity(stdout), stderr=identity(stderr))
        journal.append(row); write_json(output/"commands.json",journal)
        require(process.returncode == 0 and not process.stderr, "Native helper compilation failed")
        records.append(identity(stdout))
    require(read_receipt(records[0]) == read_receipt(records[1]), "Native helper compilations differ")
    obj = output/"fault-controls.o"
    command(output,"alias-controls",[tools["objcopy"]["path"],"--redefine-sym",
        "f0="+EXPORT,records[0]["path"],obj],journal)
    result = dict(compiler=before, source=identity(HELPER),
        compilations=records, object=identity(obj), alias={"f0":EXPORT})
    verify_helper(result, base)
    return result


def verify_helper(part, base):
    require(part["alias"] == {"f0":EXPORT} and part["source"] == identity(HELPER),
            "Native helper source/alias identity changed")
    require(qualification(part["compiler"]["directory"],base) == part["compiler"],
            "Native compiler qualification changed")
    require(len(part["compilations"]) == 2, "Expected two real helper compilations")
    raw = [read_receipt(row) for row in part["compilations"]]
    require(raw[0] == raw[1], "Repeated native object differs")
    before = native.object_elf(raw[0]); final = native.object_elf(read_receipt(part["object"]))
    for parsed, name in ((before,"f0"),(final,EXPORT)):
        text = parsed["sections"][".text"]
        public = {n:r for n,r in parsed["symbols"].items() if r["info"]==18 and r["section"]==text["index"]}
        require(set(public) == {name}, "Helper export inventory changed")
        require(not any(r["size"] for r in parsed["sections"].values() if r["type"] in (4,9)),
                "Helper contains unexpected relocations")
        require(not any(n.startswith(".hia.") for n in parsed["sections"]), "Helper metadata is unexpected")
        require(all(not r["size"] for n,r in parsed["sections"].items() if r["flags"]&2 and n!=".text"),
                "Helper has extra allocated state")
        require(not any(r["name"] and r["section"]==0 for r in parsed["records"]),
                "Helper contains undefined imports")
    require(before["sections"][".text"]["data"] == final["sections"][".text"]["data"] and
            all(before["symbols"]["f0"][k] == final["symbols"][EXPORT][k]
                for k in ("value","size","info","other","section")),
            "Alias changed the actual native body or exported ABI wrapper")
    return part


def selected_objects(base, part):
    paths = [*base["native"]["object_paths"],part["object"]["path"]]
    hashes = [*base["native"]["object_sha256"],part["object"]["sha256"]]
    require(len(paths) == len(set(paths)) == len(hashes) == 102, "Candidate object paths collide")
    return paths,hashes


def source_inputs(base):
    result = {row["path"]:row for row in base["source_inputs"].values()}
    files = {Path(__file__).resolve(), HELPER, BOOT, ABI, CHECKER,
        ROOT/"tools/bootstrap_hia_kernel.py", ROOT/"compatibility/hia-kernel-toolchain-lock.json",
        Path(common.__file__).resolve(),
        Path(common.author.__file__).resolve(),
        ROOT/"tools/build_disk_init_workspace_claim_runtime.py",
        ROOT/"tests/test_disk_init_fault_controls_runtime.py",
        ROOT/"tools/disk_init_fault_controls_runtime.mk"}
    checker = module_from_path("_fault_controls_checker_inventory",CHECKER)
    for path in checker.source_paths():
        if path.is_relative_to(BASELINE_ROOT):
            path = ROOT/path.relative_to(BASELINE_ROOT)
        files.add(path)
    result.update({str(p.resolve()):identity(p) for p in files})
    return dict(sorted(result.items()))

def native_image_binding(paths,hashes,linked,image):
    images=[runtime.elf(Path(p).read_bytes()) for p in (linked,image)]
    require([i['bits'] for i in images]==[64,32],'Actual image formats differ')
    rows=[];metadata={};exports={}
    for index,(path,digest) in enumerate(zip(paths,hashes,strict=True)):
        raw=Path(path).read_bytes();require(sha(raw)==digest and struct.unpack_from('<HHI',raw,16)==(1,62,1),'Native object differs')
        parsed=native.object_elf(raw);text=parsed['sections']['.text']
        public={n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}
        require(public and not set(public)&set(exports),'Native exports collide or vanish')
        bases={images[0]['symbols'][n]['value']-r['value'] for n,r in public.items()}
        require(len(bases)==1,'Whole native text placement differs');base=bases.pop();wanted=bytearray(text['data'])
        rel=parsed['sections'].get('.rela.text',dict(size=0,data=b''));calls=[];touched=set()
        require(all(not r['size'] or n=='.rela.text' for n,r in parsed['sections'].items() if r['type'] in (4,9)),
                'Native object has unmodeled relocation sections')
        for at in range(0,rel['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',rel['data'],at)
            require(info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted) and
                    wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4),'Unmodeled native call relocation')
            require(not touched&set(range(offset,offset+4)),'Overlapping native relocations');touched.update(range(offset,offset+4))
            symbol=parsed['records'][info>>32];require(symbol['section']==0,'External call has a local target')
            name=symbol['name'];dest=images[0]['symbols'][name]
            require(dest['info']==18 and dest['section']==images[0]['sections']['.text']['index'],'Native import is not an executable native export')
            address=dest['value'];delta=address+addend-base-offset;require(-(1<<31)<=delta<1<<31,'Native rel32 overflow')
            struct.pack_into('<i',wanted,offset,delta);calls.append(dict(offset=offset,target=name,address=address,displacement=delta))
        for final in images:
            require(section_bytes(final,base,len(wanted))==wanted,'Complete loaded native text differs')
            for name,row in public.items():
                actual=final['symbols'][name]
                require(actual['value']==base+row['value'] and actual['section']==final['sections']['.text']['index'] and
                        all(actual[k]==row[k] for k in ('info','other','size')),'Native export symbol differs')
        row=dict(path=str(Path(path).resolve()),object_sha256=digest,text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(wanted),
            exports={n:base+r['value'] for n,r in public.items()},relocations=calls,metadata_blocks=[])
        exports.update(row['exports'])
        for name,section in parsed['sections'].items():
            if name.startswith('.hia.'):
                require(index < 101, 'New scalar helper has unexpected metadata')
                target=name
                require((section['type'],section['flags'],section['alignment'])==(1,0,8) and section['size']%8==0,'Metadata geometry differs')
                data=metadata.setdefault(target,bytearray())
                row['metadata_blocks'].append(dict(section=target,source_section=name,offset=len(data),bytes=section['size'],sha256=sha(section['data'])))
                data.extend(section['data'])
            elif section['flags']&2 and name!='.text':require(section['size']==0,'Native object has unmodeled allocated storage')
        rows.append(row)
    require(len(rows)==102 and sum(len(r['relocations']) for r in rows[:101])==130 and
            not rows[101]['relocations'],
            'Full original/new object-call inventory differs')
    require(all(a['text_base']+a['text_bytes']<=b['text_base'] for a,b in zip(rows,rows[1:])),'Whole native text overlaps or reordered')
    meta={};bound=[]
    for final in images:
        actual={n:r['value'] for n,r in final['symbols'].items() if r['info']==18 and r['section']==final['sections']['.text']['index']}
        require(actual==exports,'Final native export universe differs')
        require({n for n in final['sections'] if n.startswith('.hia.')}==set(metadata),'Metadata section universe differs')
        for name,data in metadata.items():
            s=final['sections'][name]
            require((s['type'],s['flags'],s['alignment'],s['address'])==(1,0,8,0) and s['data']==data,'Complete metadata differs: '+name)
            meta[name]=dict(bytes=len(data),sha256=sha(data),alignment=8)
        loads=[{k:s[k] for k in ('type','flags','address','physical','file_bytes','memory_bytes','alignment')}
               for s in final['segments'] if s['type']==1]
        bound.append(dict(bits=final['bits'],native=rows,load_segments=loads))
    expected_allocated = {'.multiboot': (1, 2), '.text': (1, 6), '.rodata': (1, 2),
                          '.data': (1, 3), '.bss': (8, 3)}
    allocated = []
    for final in images:
        selected = {name: section for name, section in final['sections'].items() if section['flags'] & 2}
        require(set(selected) == set(expected_allocated), 'Final allocated section universe differs')
        require([segment['type'] for segment in final['segments']] == [1, 1] and
                [segment['flags'] for segment in final['segments']] == [5, 6],
                'Final program-header universe differs')
        layout = {}
        for name, section in sorted(selected.items()):
            require((section['type'], section['flags']) == expected_allocated[name] and section['size'] > 0,
                    'Final allocated section kind or permissions differ: ' + name)
            layout[name] = {key: section[key] for key in ('type', 'flags', 'address', 'size', 'alignment')}
            layout[name]['sha256'] = sha(section['data'])
        allocated.append(layout)
    require(allocated[0] == allocated[1] and bound[0]['load_segments'] == bound[1]['load_segments'],
            'ELF32 altered allocated bytes or PT_LOAD geometry')
    return dict(images=bound,all_native_text_bytes_bound=True,allocated_sections_identical=True,
        complete_allocated_section_binding=allocated[0],exact_allocated_section_universe=True,
        whole_native_metadata=meta,native_objects=102,native_external_call_sites=130,
        original_whole_objects_retained=101,appended_whole_objects=1,
        original_metadata_aggregates_preserved=True,unified_mixed_profile_gate_claimed=False)

def physical_transport(executable, physical, base):
    s, previous = physical["symbols"],base["physical_binding"]["symbols"]
    roots = [row for row in physical["resident_roots"] if row["kind"]!="readonly"]
    prior = [row for row in base["physical_binding"]["resident_roots"] if row["kind"]!="readonly"]
    require(roots==prior, "Original writable roots changed")
    require(s["__writable_start"]==previous["__writable_start"]==0x400000 and
            s["__kernel_end"]==previous["__kernel_end"]==0x4d2000,
            "Fixed writable arena changed")
    images = [runtime.elf(read_receipt(executable[k])) for k in ("linked","image")]
    original = runtime.elf(read_receipt(base["executable"]["linked"]))
    for name in (".data",".bss"):
        old = original["sections"][name]
        require(all(all(image["sections"][name][k]==old[k] for k in
            ("type","flags","address","size","data")) for image in images),
            "Initial writable storage changed: "+name)
    for image in images:
        text = image["sections"][".text"]
        require(text["address"]+text["size"]<s["__writable_start"],"New text overlaps writable arena")
    targets = dict(runtime.CALLS, fault_controls=EXPORT)
    require(len(targets)==26, "Expected original 25 assembly calls plus controls")
    calls = {}
    for name,target in targets.items():
        site,returned=s[name+"_call_site"],s[name+"_call_return"]
        require(site+5==returned,"Direct call geometry changed: "+name)
        code=b"\xe8"+struct.pack("<i",s[target]-returned)
        require(all(section_bytes(image,site,5)==code for image in images),
                "Actual assembly call differs: "+name)
        calls[name]=dict(site=site,returned=returned,target=target,bytes_hex=code.hex())
    unchanged = ("fault_publish","exit_publish","callback_observe","callback_dispatch",
        "exec_start","paging","paging_start","stop_report","activation_start",
        "paging_activate","descriptor_start","import_prepare","syscall_start",
        "boot_policy","stack","context_start","pages_start","pages_start_alias",
        "timer","memory_admit","memory_start","pmm","user_memory_claim",
        "loader_alias_retire","anonymous","anon_start","device_prepare","pic")
    bindings={name:getattr(runtime,name+"_binding")(
        executable["linked"]["path"],executable["image"]["path"],s) for name in unchanged}
    publisher=bindings["fault_publish"]
    require(publisher["architecture_capture_and_control_reads_remain_in_assembly"] is True,
            "Original publisher contract changed")
    publisher["architecture_capture_and_control_reads_remain_in_assembly"]=False
    publisher["architecture_frame_capture_remains_in_assembly"]=True
    publisher["control_register_capture_owned_by_hia"]=True
    checker=module_from_path("_fault_controls_prefix_checker",CHECKER)
    prefix=checker.bind_capture_prefix(images,s,"hia-fault-controls-v1")
    bindings["fault_controls"]=prefix
    return dict(all_actual_direct_calls=calls,direct_assembly_call_sites=26,
        original_assembly_call_sites=25,appended_call_target=EXPORT,
        complete_physical_and_transport_bindings=bindings,
        original_writable_roots=roots,initial_writable_storage_unchanged=True,
        original_kernel_end=s["__kernel_end"],new_physical_storage_bytes=0,
        new_elf_resident_roots=0,capture_root_bytes=208,
        helper_argument_words=3,unchanged_publisher_argument_words=6,
        original_architectural_frame_bytes=176,default_profile_changed=False)


def candidate_fault_proof(executable, physical):
    # The additive checker binds both absolute source roots. Do not mutate the
    # cached predecessor modules or weaken the original baseline verifier.
    checker = module_from_path("_fault_controls_stack_proof",CHECKER)
    before = identity(CHECKER)
    result = checker.prove(executable,physical)
    require(identity(CHECKER)==before,"Candidate fault checker changed")
    return result


def stack_proofs(executable, physical):
    result=dict(
        boot=runtime.boot_stack.prove(executable,physical["symbols"]),
        fault=candidate_fault_proof(executable,physical),
        syscall=runtime.syscall_exit_stack.prove(executable,physical,
            expected_exit_kind="hia-exit-publish-v1",
            expected_callback_kind="hia-callback-observe-v1",callback_kind="native-dispatch"),
        callback=runtime.callback_finish_stack.prove(executable,physical))
    require(all(row["status"]=="PASS" for row in result.values()),"Complete stack proof failed")
    require(result["fault"]["native_regions"]==result["syscall"]["native_regions"]==
            result["callback"]["native_regions"]==102,"Stack proof omitted native objects")
    return result



def build(output, baseline_report, compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_qualified=False,
        guest_executions=0, privileged_host_calls=0, actual_new_compiler_executions=0,
        default_profile_changed=False, full_linux_acceptance="HOLD")
    try:
        base, binding = baseline_binding(baseline_report)
        journal = []
        result.update(baseline=binding, commands=journal,
            source_derivation=check_sources(baseline_root=BASELINE_ROOT),
            source_inputs=source_inputs(base))
        result["input_snapshots"] = save_inputs(output,result["source_inputs"])
        result["tools"] = {name:base["tools"][name] for name in ("cc","ld","nm","objcopy","objdump")}
        result["tools"]["python"] = identity(sys.executable)
        part = compile_helper(output,compiler_dir,base,result["tools"],journal)
        result.update(component=part, actual_new_compiler_executions=2)
        paths,hashes = selected_objects(base,part)
        source = output/"runtime.S"
        source.write_bytes(BOOT.read_bytes())
        objects = []
        for index in range(2):
            obj = output/("runtime-%d.o"%index)
            command(output,"assemble-%d"%index,
                [result["tools"]["cc"]["path"],"-m64","-c","-nostdlib","-fno-pie",source,"-o",obj],journal)
            objects.append(obj)
        require(objects[0].read_bytes()==objects[1].read_bytes(),"Repeated bootstrap assembly differs")
        observer=objects[0]
        dis = command(output,"disassembly",[result["tools"]["objdump"]["path"],"-dr",observer],journal).decode()
        runtime.check_assembly_disassembly(dis,observer)
        undefined=command(output,"observer-undefined",[result["tools"]["nm"]["path"],"-u",observer],journal)
        wanted=set(runtime.CALLS.values())|{
            EXPORT,"native_syscall_capture","native_disk_init_irq_user","native_disk_init_timer_irq",
            "__kernel_start","__kernel_end"}
        require({line.split()[-1].decode() for line in undefined.splitlines()}==wanted,
                "Candidate bootstrap import inventory changed")
        linked,image,linker=output/"guest.elf",output/"guest32.elf",output/"runtime.ld"
        linker.write_bytes(read_receipt(base["executable"]["linker"]))
        with snapshots.sealed_objects([observer],[sha(observer.read_bytes())]) as boot, \
                snapshots.sealed_objects(paths,hashes) as native_inputs, \
                snapshots.sealed_objects([linker],[sha(linker.read_bytes())]) as script:
            command(output,"link",[result["tools"]["ld"]["path"],"-nostdlib","-z","noexecstack",
                "-z","max-page-size=0x1000","-T",script["paths"][0],"-o",linked,
                *boot["paths"],*native_inputs["paths"]],journal,
                pass_fds=boot["descriptors"]+native_inputs["descriptors"]+script["descriptors"])
            snapshots.verify_originals([observer],boot["payloads"])
            snapshots.verify_originals(paths,native_inputs["payloads"])
            snapshots.verify_originals([linker],script["payloads"])
            result["sealed_inputs"]=dict(objects=102,object_sha256=native_inputs["sha256"],
                native_seals=native_inputs["seals"],observer_seals=boot["seals"],linker_seals=script["seals"])
        require(not command(output,"undefined",[result["tools"]["nm"]["path"],"-u",linked],journal).strip(),
                "Unresolved candidate image symbols")
        command(output,"convert",[result["tools"]["objcopy"]["path"],"-O","elf32-i386",linked,image],journal)
        executable=dict(linked=identity(linked),image=identity(image),observer=identity(observer),
            linker=identity(linker),executable_binding=native_image_binding(paths,hashes,linked,image))
        physical=runtime.physical_binding(linked)
        result.update(executable=executable,physical_binding=physical,
            observer_binding=observer_binding(observer,linked,image),
            physical_transport=physical_transport(executable,physical,base))
        write_json(output/"report.json",result)
        result["stack_proofs"]=stack_proofs(executable,physical)
        result.update(status="BUILT",original_native_objects=101,new_whole_native_objects=1,
            native_linked_object_count=102,external_native_call_sites=130,
            original101_verifier_completed=True,image_frozen_monotonic_ns=time.monotonic_ns())
        verify(result,rerun_stack=False,rerun_baseline=False)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        raise
    finally:
        write_json(output/"report.json",result)
    return result


def verify(result, *, rerun_stack=True, rerun_baseline=True):
    if isinstance(result,(str,Path)):
        result=json.loads(Path(result).read_bytes())
    require(result["schema"]==SCHEMA and result["status"]=="BUILT","Expected a built 102-object candidate")
    require(result["runtime_qualified"] is False and result["default_profile_changed"] is False and
        result["guest_executions"]==result["privileged_host_calls"]==0 and
        result["actual_new_compiler_executions"]==2 and result["full_linux_acceptance"]=="HOLD" and
        result["original101_verifier_completed"] is True,"Unsupported candidate scope claim")
    base,binding=baseline_binding(result["baseline"]["report"]["path"],execute_verifier=rerun_baseline)
    require(binding==result["baseline"],"Original baseline binding changed")
    verify_helper(result["component"],base)
    paths,hashes=selected_objects(base,result["component"])
    require(check_sources(baseline_root=BASELINE_ROOT)==result["source_derivation"],
            "Frozen source derivation changed")
    require(result["source_inputs"]==source_inputs(base) and
        set(result["input_snapshots"])==set(result["source_inputs"]),"Source inventory changed")
    for name,row in result["source_inputs"].items():
        require(read_receipt(row)==read_receipt(result["input_snapshots"][name]),"Source snapshot differs")
    require(set(result["tools"])=={"cc","ld","nm","objcopy","objdump","python"} and
        all(result["tools"][k]==base["tools"][k] for k in ("cc","ld","nm","objcopy","objdump")),
        "Build tool inventory changed")
    for row in result["tools"].values(): read_receipt(row)
    output,executable,seals=Path(result["output"]),result["executable"],result["sealed_inputs"]
    require((output/"runtime.S").read_bytes()==BOOT.read_bytes() and
        (output/"runtime-0.o").read_bytes()==(output/"runtime-1.o").read_bytes()==
        read_receipt(executable["observer"]),"Assembled source or repeated object changed")
    require(seals["objects"]==102 and seals["object_sha256"]==hashes and
        seals["native_seals"]==seals["observer_seals"]==seals["linker_seals"]==snapshots.ALL_SEALS,
        "Sealed input identities changed")
    require(read_receipt(executable["linker"])==read_receipt(base["executable"]["linker"]),
            "Original linker changed")
    for key in ("linked","image"): read_receipt(executable[key])
    require(executable["executable_binding"]==native_image_binding(paths,hashes,
        executable["linked"]["path"],executable["image"]["path"]),"Complete native image binding changed")
    physical=runtime.physical_binding(executable["linked"]["path"])
    require(physical==result["physical_binding"] and
        physical_transport(executable,physical,base)==result["physical_transport"],
        "Complete physical or transport binding changed")
    require(observer_binding(executable["observer"]["path"],executable["linked"]["path"],
        executable["image"]["path"])==result["observer_binding"],"Complete bootstrap binding changed")
    require(set(result["stack_proofs"])=={"boot","fault","syscall","callback"} and
        all(p["status"]=="PASS" for p in result["stack_proofs"].values()),"Missing stack proof")
    if rerun_stack:
        require(stack_proofs(executable,physical)==result["stack_proofs"],"Complete stack bounds changed")
    require((result["original_native_objects"],result["new_whole_native_objects"],
        result["native_linked_object_count"],result["external_native_call_sites"])==(101,1,102,130),
        "Candidate graph counts changed")
    journal=json.loads((output/"commands.json").read_bytes())
    require(journal==result["commands"],"Command journal changed")
    expected_labels=["compile-controls-1","compile-controls-2","alias-controls","assemble-0",
        "assemble-1","disassembly","observer-undefined","link","undefined","convert"]
    require([row["label"] for row in journal]==expected_labels,"Build command inventory changed")
    for index,row in enumerate(journal[:2]):
        require(row["command"]==[result["component"]["compiler"]["compiler"]["path"]] and
            row["empty_path"] is True and row["input_sha256"]==result["component"]["source"]["sha256"] and
            row["stdout"]==result["component"]["compilations"][index] and
            not read_receipt(row["stderr"]),"Recorded native compile differs")
    for row in journal:
        require(row["returncode"]==0 and row["cwd"]==str(output),"Build command failed or moved")
        read_receipt(row["stdout"]);read_receipt(row["stderr"])
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-report",type=Path)
    names=("baseline-report","compiler-dir","output")
    for name in names: parser.add_argument("--"+name,type=Path)
    args=parser.parse_args(argv)
    if args.verify_report:
        require(not any(getattr(args,n.replace("-","_")) for n in names),"Build and readback arguments conflict")
        report=verify(args.verify_report)
    else:
        require(all(getattr(args,n.replace("-","_")) for n in names),"Missing explicit build argument")
        report=build(args.output,args.baseline_report,args.compiler_dir)
    print(json.dumps(dict(status=report["status"],native_objects=102,original_objects=101,
        assembly_calls=26,external_native_calls=130,image=report["executable"]["image"],
        stack_statuses={k:v["status"] for k,v in report["stack_proofs"].items()},
        guest_executions=0,default_profile_changed=False)))


if __name__=="__main__":
    main()
