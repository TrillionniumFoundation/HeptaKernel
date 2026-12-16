#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Conditional stack analysis of one exact already-compiled original seed.

Only verified Python analysis and retained read-only objdump output are used.
No compiler, linker, native loader, HIA entry, prelink entry or guest is run.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit('Static analysis requires assertions')

CORE = {'bytes':43635, 'sha256':'f462d99ca20f42ec04ebc25ac215df024a8d4fbd81b54ff6aba0cc1444586d07', 'git_blob':'6e9e75f1a4e3293e481e36c28636c350fd8a39bc'}
COMPILE_REPORT = {'bytes':97144, 'sha256':'e8077a409b3412e7642a5c89f4a8abdb2cdd1587828c1d97755b0ed33bf3f7bc', 'git_blob':'a5c5b8da15f241dc1630867ca167406e8121072a'}
DISCOVERY_REPORT = {'bytes':14309, 'sha256':'709d088c787157f7f87bbc16c3f1a91d3c0470b1ba7ac40a7c831545cd61756c', 'git_blob':'82103fa589b7b24fc40ebceddcde6cfce87d6516'}
OBJECT = {'bytes':39536, 'sha256':'6f628d64649250aa43feb1786d860dceaeb33649d8edfe471a9eddf85e94a2d5', 'git_blob':'13ceceffa442680fb84aed0a0da7feb6cdc942f9'}
OBJDUMP = {'bytes':396336, 'sha256':'96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f', 'git_blob':'adf9d6cfa9d6d590a505ed5f842327a0b0a90209'}
SOURCE = {'bytes':54706, 'sha256':'386827d27d1348e06662ff5b9ba66661fe0471d503868f9e34a78b8aaee56e8b', 'git_blob':'55575752a972bad512dfb0aec52dc80260ca6d60'}
PROFILE = {
    'export':'native_disk_init_shared_vm_seed', 'parameters':[6,7,1],
    'entry':38340, 'text_bytes':38431,
    'text_sha256':'4905f4d2cf11afeef0eac519510665c3a8aa10c016190ba783ee40ea71401348',
    'metadata_sha256':'4a6a9cdaec9307244de318b4357cc84656bacb8b8433e435f535ec9378c1c143',
    'function_starts':[0,4994,5988,14224,15390,16355,16762,16999,17545,33090,33401,33752,34103,36524,37489,38340],
    'source_function_names':['native_disk_init_shared_vm_seed','seed_zero_range','seed_v1_config','seed_owner_layout','seed_context_read','ac_numeric','ac_disjoint','elf_accounting_header_profile','elf_accounting_admit','read16','read32','read64','layout_policy','layout_read','elf_accounting_store64'],
    'instructions':5987, 'local_source_call_sites':114, 'trap_sites':32,
}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def content_identity(raw):
    return {'bytes':len(raw), 'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}


def content_fields(row):
    return {k:row[k] for k in ('bytes','sha256','git_blob')}


def safe_relative(name):
    path = PurePosixPath(name)
    require(isinstance(name,str) and path.as_posix()==name and path.parts
            and not path.is_absolute() and '..' not in path.parts and '.' not in path.parts
            and '\\' not in name, 'unsafe retained relative filename')
    return path


def load_analysis_core(path):
    require(path.is_file() and not path.is_symlink(), 'regular fixed core required')
    raw = path.read_bytes()
    require(content_identity(raw)==CORE, 'unchanged component analysis core')
    name = '_verified_seed_component_stack_utilities_6e9e75f1'
    require(name not in sys.modules, 'analysis namespace already in use')
    module = types.ModuleType(name)
    module.__file__ = str(path.resolve())
    sys.modules[name] = module
    try:
        # Only the same verified Python utility bytes are compiled here.
        # HIA source, ELF bytes and disassembly are never passed to exec/eval.
        exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),module.__dict__)
    finally:
        del sys.modules[name]
    require(path.read_bytes()==raw, 'analysis utility source changed while loading')
    return module,raw


def source_graph(raw, abi, proof):
    require(content_identity(raw)==SOURCE, 'exact original seed source')
    text = raw.decode('ascii')
    require(text.endswith('\n') and '\r' not in text and all(s.strip() for s in text.splitlines()),
            'canonical original source')
    names,calls,graph = [],[],{}
    current = None
    for number,line in enumerate(text.splitlines(),1):
        match = re.match(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\(',line)
        if match:
            require(current is None and match[1] not in graph,'unique complete source function')
            current = match[1]
            names.append(current)
            graph[current] = []
        elif line=='end':
            require(current is not None,'source function end')
            current = None
        match = re.search(r' = call\([^\n]*\) (\{[^\n]*\})$',line)
        if match:
            attr = json.loads(match[1])
            require(current is not None and set(attr)=={'function'} and isinstance(attr['function'],str),
                    'exact local source call attribute')
            graph[current].append(attr['function'])
            calls.append({'caller':current,'callee':attr['function'],'source_line':number,'source_statement':line})
    require(current is None and names==PROFILE['source_function_names']
            and len(calls)==PROFILE['local_source_call_sites'],'exact source order and call count')
    require(all(c['callee'] in graph for c in calls) and not re.search(r'^import ',text,re.M),
            'closed original source')
    require(abi['source_sha256']==SOURCE['sha256'] and proof['source_sha256']==SOURCE['sha256'],
            'source/ABI/conditional proof identities')
    return {'function_names':names,'calls':calls,'call_graph':graph,
            'source_entries_executed':0,'source_to_machine_values_proved':False}


def verify_compile_receipt(path, helper, ledger):
    raw = helper.read_bound(path,ledger)
    require(content_identity(raw)==COMPILE_REPORT,'exact original compile receipt')
    report = json.loads(raw)
    require(report['schema']=='heptakernel.disk-init-shared-vm-seed-compile.v1'
            and report['status']=='PASS' and report['subject_entries_executed']==0
            and report['native_libraries_loaded']==0 and report['guest_executions']==0,
            'compile-only receipt scope')
    require(report['actual_tool_process_starts']=={'original_compiler':2,'static_linker':1},
            'recorded process count')
    root = path.resolve().parent
    require(report['artifact_inventory_excludes']==['report.json'],'complete artifact exclusion')
    for relative,expected in report['artifact_inventory'].items():
        item = root.joinpath(*safe_relative(relative).parts)
        require(item.is_file() and not item.is_symlink() and item.resolve().is_relative_to(root),
                'regular retained artifact '+relative)
        data = helper.read_bound(item,ledger)
        require(content_identity(data)==content_fields(expected)
                and stat.S_IMODE(item.stat().st_mode)==expected['mode'],
                'complete retained artifact '+relative)
    require(not any(p.is_symlink() for p in root.rglob('*')),'retained tree contains symlink')
    names = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    require(names==set(report['artifact_inventory'])|{'report.json'},'complete retained directory')
    require(len(report['source_inputs'])==23 and len(report['compiler_inputs'])==43
            and len(report['artifact_inventory'])==77,'exact compile inventory counts')
    for group,relative in (('source_inputs','inputs/source'),('compiler_inputs','inputs/views-compiler')):
        for name,expected in report[group].items():
            data = helper.read_bound(root/relative/safe_relative(name),ledger)
            require(content_identity(data)==content_fields(expected),'retained input '+name)
    obj = helper.read_bound(root/'original.o',ledger)
    require(content_identity(obj)==OBJECT and content_fields(report['original_object'])==OBJECT,
            'exact original unmodified object')
    for n in (1,2):
        require(helper.read_bound(root/f'compile-{n}.stdout',ledger)==obj
                and helper.read_bound(root/f'compile-{n}.stderr',ledger)==b'',
                'two complete identical compiler outputs')
    require(all(c['exit_code']==0 for c in report['commands']) and len(report['commands'])==3,
            'actual historical process exits')
    require(report['compiler_qualification']['compiler_sha256']==helper.COMPILER_SHA256,
            'original locked compiler')
    source = helper.read_bound(root/'inputs/source/src/disk_init_shared_vm_seed.hepta',ledger)
    abi = json.loads(helper.read_bound(root/'inputs/source/compatibility/disk-init-shared-vm-seed-abi.json',ledger))
    proof = json.loads(helper.read_bound(root/'inputs/source/compatibility/disk-init-shared-vm-seed-static-proof.json',ledger))
    graph = source_graph(source,abi,proof)
    return obj,graph,{'report':helper.identity(path,raw),'original_object':report['original_object'],
        'source_input_count':23,'compiler_input_count':43,'artifact_count':77,
        'two_compiler_invocations_and_one_link_are_historical':True,
        'new_compiler_or_linker_invocations':0,'CI_attestation':False},names


def decode_retained(path, text, model, helper, ledger, output, objdump):
    raw = helper.read_bound(path,ledger)
    require(content_identity(raw)==DISCOVERY_REPORT,'exact retained static discovery receipt')
    report = json.loads(raw)
    require(report['schema']=='heptakernel.shared-vm-seed-static-object-discovery.v1'
            and report['status']=='PASS' and report['original_object']==OBJECT
            and report['source']==SOURCE and report['objdump']==OBJDUMP,
            'retained source/object/tool binding')
    require(content_identity(helper.read_bound(objdump,ledger))==OBJDUMP,'same original objdump bytes')
    require(report['instructions']==PROFILE['instructions']
            and report['function_starts']==PROFILE['function_starts']
            and report['source_function_names']==PROFILE['source_function_names']
            and len(report['trap_sites'])==PROFILE['trap_sites']
            and report['subject_entries']==0 and report['read_only_objdump_invocations']==2,
            'fixed static discovery profile')
    commands = report['commands']
    require(len(commands)==2 and commands[0]['argv'][1:]==['--version']
            and commands[1]['argv'][1:-1]==['-d','-z','-w','-M','intel','--insn-width=16'],
            'fixed read-only disassembly commands')
    root = path.resolve().parent
    for command,label in zip(commands,('objdump-version','objdump-text')):
        require(Path(command['argv'][0]).resolve()==objdump.resolve()
                and command['environment']=={'PATH':'','LC_ALL':'C'} and command['exit_code']==0,
                'retained successful read-only command')
        for stream in ('stdout','stderr'):
            data = helper.read_bound(root/(label+'.'+stream),ledger)
            require(content_identity(data)==content_fields(command[stream]),'whole retained command stream')
            if stream=='stderr':
                require(data==b'','objdump diagnostic')
    source = helper.read_bound(root/'objdump-text.stdout',ledger).decode('ascii')
    cursor,decoded,records = 0,{},[]
    for line in source.splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
        if match is None:
            continue
        address,encoded = int(match[1],16),bytes.fromhex(match[2])
        parts = match[3].split('#',1)[0].strip().split(None,1)
        require(address==cursor and 0<len(encoded)<=15 and text[address:address+len(encoded)]==encoded
                and parts,'complete original text disassembly byte span')
        op,args = parts[0],parts[1] if len(parts)==2 else ''
        decoded[address] = model['Instruction'](address,encoded,op,args)
        records.append({'address':address,'raw_hex':encoded.hex(),'operation':op,'operands':args})
        cursor += len(encoded)
    require(cursor==len(text) and len(decoded)==PROFILE['instructions'],'complete instruction set')
    decoded_raw = (json.dumps(records,indent=2,sort_keys=True)+'\n').encode()
    decoded_id = helper.saved_bytes(output/'decoded-instructions.json',decoded_raw,ledger)
    return decoded,{'retained_discovery_report':helper.identity(path,raw),'commands':commands,
        'decoded_instruction_count':len(decoded),'complete_original_text_bytes':cursor,
        'decoded_instructions':decoded_id,'retained_objdump_invocations':2,
        'new_objdump_invocations':0,'recorded_objdump_mnemonics_and_operands_remain_trusted':True,
        'original_direct_control_bytes_revalidated_by_unchanged_Analyzer':True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compile-report',type=Path,required=True)
    parser.add_argument('--discovery-report',type=Path,required=True)
    parser.add_argument('--analysis-core',type=Path,required=True)
    parser.add_argument('--analyzer',type=Path,required=True)
    parser.add_argument('--policy',type=Path,required=True)
    parser.add_argument('--objdump',type=Path,default=Path('/usr/bin/x86_64-linux-gnu-objdump'))
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    created = False
    try:
        require(sys.flags.isolated==1 and sys.flags.no_site==1 and sys.dont_write_bytecode,
                'run isolated Python -I -S -B')
        require(not output.exists(),'fresh output required')
        protected = [args.compile_report.resolve().parent,args.discovery_report.resolve().parent,
                     args.analysis_core.resolve(),args.analyzer.resolve(),args.policy.resolve(),
                     args.objdump.resolve(),Path(__file__).resolve()]
        require(all(not output.is_relative_to(p) and not p.is_relative_to(output) for p in protected),
                'output overlaps original inputs')
        helper,core_raw = load_analysis_core(args.analysis_core)
        ledger = {}
        for path in (Path(__file__).resolve(),args.analysis_core.resolve(),Path(sys.executable).resolve()):
            helper.read_bound(path,ledger)
        obj,graph,receipt,retained_names = verify_compile_receipt(args.compile_report,helper,ledger)
        text,binding = helper.parse_object(obj,PROFILE)
        model,loading = helper.load_analyzer(args.analyzer.resolve(),ledger)
        policy_raw = helper.read_bound(args.policy.resolve(),ledger)
        require(helper.git_blob(policy_raw)==helper.POLICY_BLOB,'unchanged original stack policy')
        policy = json.loads(policy_raw)
        require(policy['schema']=='heptakernel.disk-init-boot-stack-abi.v1'
                and policy['minimum_capacity_multiple']==3 and policy['additional_reserve_bytes']==4096
                and policy['separate_stack_bytes']=={'fault':16384,'syscall':262144,'irq':262144}
                and policy['synchronous_only'] is True,'original policy and separate capacities')
        output.mkdir(parents=True)
        created = True
        decoded,disassembly = decode_retained(args.discovery_report,text,model,helper,ledger,output,args.objdump)
        stack = helper.analyze(decoded,text,PROFILE,graph,model,policy)
        ordered = []
        for function in graph['function_names']:
            actual = [call['target_name'] for call in stack['calls'] if call['caller_name']==function]
            require(actual==graph['call_graph'][function],'ordered source/object calls '+function)
            ordered.append({'function':function,'source_and_object_order':actual})
        require([t['address'] for t in stack['trap_boundaries']]==json.loads(args.discovery_report.read_bytes())['trap_sites'],
                'all original UD2 boundaries retained')
        require(args.analysis_core.read_bytes()==core_raw,'verified analysis bytes changed')
        for name,expected in sorted(ledger.items()):
            require(helper.identity(name,Path(name).read_bytes())==expected,'final full input/output readback '+name)
        retained = args.compile_report.resolve().parent
        require(not any(p.is_symlink() for p in retained.rglob('*'))
                and {p.relative_to(retained).as_posix() for p in retained.rglob('*') if p.is_file()}==retained_names,
                'retained object directory changed')
        require({p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file()}
                =={'decoded-instructions.json'},'complete new output inventory')
        fits = all(row['component_only_policy_fits'] for row in stack['capacities'])
        report = {'schema':'heptakernel.shared-vm-seed-component-stack.v1','status':'PASS',
          'capacity_reference_status':'PASS' if fits else 'HOLD',
          'scope':'Conditional allocation bound for one exact original seed object; one real local compile receipt, no CI or full-runtime qualification.',
          'checker':ledger[str(Path(__file__).resolve())],
          'verified_analysis_core':ledger[str(args.analysis_core.resolve())],
          'analyzer_loading':loading,'original_policy':ledger[str(args.policy.resolve())],
          'compile_receipt':receipt,'object_binding':binding,'source_graph':graph,
          'complete_original_text_hex':text.hex(),'disassembly':disassembly,'stack':stack,
          'ordered_source_object_call_correspondence':ordered,
          'input_tool_output_inventory':list(ledger.values()),
          'all_inputs_and_saved_outputs_reread_unchanged':True,
          'preconditions':[
            'Exact immutable x86-64 long-mode text and supported SysV entry with incoming RSP8 modulo16 and a valid return address.',
            'Canonical nonwrapping sufficiently backed and exclusively owned stack, stable complete view roots disjoint from the active stack, and mutable/readonly alias requirements of the original seed ABI.',
            'Synchronous execution only; each bound ends at ordinary RET or explicit UD2 before exception entry. IRQ/NMI/signal/concurrent mutation and architectural recovery frames are not included.',
            'Any actual enclosing caller must separately add its own live allocation and architectural entry/return debt before applying the unchanged policy.'],
          'limitations':[
            'The unchanged narrow Analyzer AST, Python/standard libraries and recorded fixed objdump rendering remain trusted.',
            'This is a conservative syntactic-CFG stack allocation bound, not a proof of source-to-machine values, concrete path feasibility, loop termination, memory safety or full CPU semantics.',
            'The local raw compile receipt is genuinely bound; this checker does not assign a CI label to a second generic report.',
            'No seed invocation, v2 owner initialization, current-task/MM authority, physical publication or default runtime activation is observed.'],
          'subject_entries_executed':0,'native_prelink_entries_executed':0,'native_libraries_loaded':0,
          'compiler_invocations':0,'linker_invocations':0,'guest_executions':0,'privileged_subject_executions':0,
          'new_objdump_invocations':0,'retained_read_only_objdump_invocations':2,
          'python_analysis_source_loads':1,'python_analysis_AST_compilations':1,
          'subject_object_mutations':0,'execution_semantics_qualified':False,
          'actual_v2_owner_initialization_qualified':False,'current_task_MM_authority_established':False,
          'runtime_activation':False,'full_runtime_stack_qualified':False,
          'full_linux_acceptance':'HOLD','full_hia_rewrite_complete':False}
        raw = (json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
        with (output/'report.json').open('xb') as f:
            f.write(raw)
        require((output/'report.json').read_bytes()==raw,'complete final report byte self-read')
        print(json.dumps({'status':'PASS','capacity_reference_status':report['capacity_reference_status'],
             'report':{'path':str(output/'report.json'),**content_identity(raw)},
             'component_bound_bytes':stack['component_bound_bytes'],
             'incoming_call_inclusive_bytes':stack['incoming_call_inclusive_bytes'],
             'required_standalone_capacity_bytes':stack['required_standalone_capacity_bytes'],
             'capacities':stack['capacities'],'files_reread':len(ledger),'subject_entries':0}))
        return 0
    except Exception as exc:
        cleanup = None
        if created:
            try:
                (output/'report.json').unlink(missing_ok=True)
            except Exception as error:
                cleanup = repr(error)
        print(json.dumps({'status':'FAILED','error':type(exc).__name__+': '+str(exc),
                          'own_failed_report_cleanup_error':cleanup,'subject_entries':0}))
        return 1


if __name__=='__main__':
    raise SystemExit(main())
