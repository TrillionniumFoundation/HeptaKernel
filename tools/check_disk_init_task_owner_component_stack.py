#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only conditional stack analysis of two exact original owner images.

Each invocation rereads one fixed original objdump observation and runs the unchanged Analyzer.
Existing objects/ELFs are never compiled, linked, mapped or entered.
"""
from __future__ import annotations
import argparse
import ast
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import types

sys.dont_write_bytecode=True
if not sys.flags.isolated or not sys.flags.no_site or sys.flags.optimize or not __debug__:
    raise SystemExit('use Python -I -S -B with assertions')
GRAPH_HELPER_BLOB='b66980f4b1bb4f395c7cb7974b82f6153a49b807'
GRAPH_HELPER_SHA='7eac9bc236048c5f2636d5b0ca71968630c05358153e8c487fc75a9fc5fafa10'
OBJDUMP=Path('/usr/bin/x86_64-linux-gnu-objdump')
OBJDUMP_SHA='96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f'
PROFILES={
    'owner-start':dict(
        report_sha256='45bd1ef7effa7bbea5fa257e6b1485a9461240fede73231ca951507c435ea269',
        image_sha256='7cc64de53bb3debcee52c1ddc419b474397a8b04380eac038263f4d801d583c6',
        schema='heptakernel.task-owner-start-original-objects.v1',
        object_blobs=dict(start='d2017f80f9f95ecec9bb5503c098a1605fba37df',
            owner='96b013b213fa6025342fc13e812d2dcedb22699e',
            context='6746820562719529ab8335b80861421a2d3c2f0a',
            user_context='baab198a02b216c2f1fb54749b44e02cc10b0e77'),
        roots=['native_disk_init_task_owner_start','native_disk_init_task_owner_preflight',
               'native_disk_init_task_owner_publish','native_disk_init_task_owner_retire'],
        public_exports=6,external_calls=4,complete_linked_abi_bytes=3328),
    'guard':dict(
        report_sha256='2991adc7a041de1c40c3d92e5407d0eefb548ac98372fed7cc8eb7f65ef1cd37',
        image_sha256='4362231acc4745e43f6238e914b7ad5a194ff93345e3090a351d91970720ff2b',
        schema='heptakernel.disk-init-task-owner-guard-compile.v1',
        object_blobs=dict(guard='2cee50a887dcf37e83dac3a68aa93701742ee292'),
        roots=['native_disk_init_task_owner_guard'],public_exports=1,external_calls=0,
        complete_linked_abi_bytes=352),
}
NO_EXECUTION=dict(compiler_invocations=0,linker_invocations=0,source_interpreter_entries=0,
    subject_entries=0,provider_entries=0,native_prelink_entries=0,native_libraries_loaded=0,
    guest_executions=0,runtime_activation=False,current_task_authority_established=False,
    actual_owner_storage_bound=False,physical_effects_qualified=False,
    owner_publish_preconditions_established=False,whole_runtime_stack_qualified=False,
    assembly_caller_debt_included=False,full_linux_acceptance='HOLD')


def need(value,message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def read(path,ledger,*,sha=None,blob=None):
    path=Path(path);need(path.is_file() and not path.is_symlink(),'regular fixed input')
    raw=path.read_bytes();row=dict(path=str(path.resolve()),**identity(raw))
    need(sha is None or row['sha256']==sha,'fixed SHA256: '+str(path))
    need(blob is None or row['git_blob']==blob,'fixed Git blob: '+str(path))
    need(row['path'] not in ledger or ledger[row['path']]==row,'file changed: '+str(path))
    ledger[row['path']]=row
    return raw


def save(path,raw,ledger):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600);need(read(path,ledger)==raw,'saved complete bytes')
    return ledger[str(path.resolve())]


def load_tools(args,ledger):
    raw=read(args.graph_helper,ledger,sha=GRAPH_HELPER_SHA,blob=GRAPH_HELPER_BLOB)
    name='_owner_stack_verified_pure_byte_tools';need(name not in sys.modules,'unused tooling module')
    module=types.ModuleType(name);module.__file__=str(args.graph_helper.resolve());sys.modules[name]=module
    try:
        exec(compile(raw,str(args.graph_helper),'exec',dont_inherit=True,optimize=0),module.__dict__)
        model,provenance,policy=module.load_original_model(args,ledger)
    finally:
        del sys.modules[name]
    need(read(args.graph_helper,ledger)==raw,'same verified executed Python helper bytes')
    provenance['additional_pure_byte_helper']=ledger[str(args.graph_helper.resolve())]
    provenance['additional_helper_main_invoked']=False
    return module,model,provenance,policy


def verify_native(args,profile,tools,ledger):
    raw=read(args.native_directory/'report.json',ledger,sha=profile['report_sha256'])
    receipt=json.loads(raw)
    need(receipt['schema']==profile['schema'] and receipt['status']=='PASS','fixed original compile-only receipt')
    image_raw=read(args.native_directory/'analysis.elf',ledger,sha=profile['image_sha256'])
    image=tools.parse_elf(image_raw);sections=image['sections'];h=image['header']
    expected_image=receipt['analysis_image'] if args.component=='owner-start' else receipt['analysis_elf']
    need(identity(image_raw)=={k:expected_image[k] for k in ('bytes','sha256','git_blob')},'complete original image identity')
    need(h[1]==3 and h[4]==0 and set(image['symbols'])=={'.dynsym','.symtab'},'analysis-only linked ELF')
    need(h[9]==56 and h[10]>0 and h[5]<=len(image_raw) and h[10]<=(len(image_raw)-h[5])//56,'program headers')
    stacks=[]
    for i in range(h[10]):
        ph=struct.unpack_from('<IIQQQQQQ',image_raw,h[5]+56*i)
        need(ph[2]<=len(image_raw) and ph[5]<=len(image_raw)-ph[2] and ph[5]<=ph[6],'segment extents')
        if ph[0]==0x6474e551:
            stacks.append(ph);need(not ph[1]&1,'nonexecutable stack')
    need(len(stacks)==1,'one stack declaration')
    for name,section in sections.items():
        row=section['row'];need(not row[2]&4 or name=='.text','only original text executable')
        need(row[1] not in (4,9) or row[5]==0,'no linked runtime relocations')
        if row[1]==6:
            need(row[5]%16==0,'dynamic table size')
            for offset in range(0,row[5],16):
                tag,_=struct.unpack_from('<qQ',section['data'],offset)
                need(tag not in (1,12,13,25,26,32),'no dynamic hook/dependency')
    publics={}
    for table_name,rows in image['symbols'].items():
        result={}
        for i,row in enumerate(rows):
            need(i==0 or row['section']!=0,'no undefined symbol')
            if row['info']>>4:
                need(row['info']==18 and row['other']==0 and row['section']==sections['.text']['index']
                     and row['name'] not in result,'unique public text function')
                result[row['name']]=row
        publics[table_name]=result
    need(publics['.dynsym']==publics['.symtab'] and len(publics['.symtab'])==profile['public_exports'],
         'complete public symbol bindings in both tables')
    definitions=publics['.symtab'];text=sections['.text']['data'];base=sections['.text']['address']
    if args.component=='owner-start':
        need(receipt['actual_original_compiler_calls']==2 and receipt['actual_static_linker_calls']==1,
             'historical original tools only')
        need(receipt['source']['git_blob']=='b0731a039bda3c4bbcaae14934fcb1fccb514571'
             and receipt['source']['bytes']==1661,'unchanged separate owner coordinator source')
        for key in ('subject_entries','provider_entries','native_prelink_entries','native_library_loads','guest_executions'):
            need(receipt[key]==0,'historical no-entry scope')
        rows=receipt['objects'];need([r['label'] for r in rows]==list(profile['object_blobs']),'exact four original objects in order')
    else:
        need(receipt['actual_tool_process_starts']==dict(original_compiler=2,static_linker=1)
             and receipt['metadata']['parameters']==[6,1,1,1] and receipt['metadata']['effects']==10
             and receipt['metadata']['register_words']==5,'exact readonly guard signature')
        for key in ('subject_entries_executed','native_prelink_entries_executed','native_libraries_loaded','guest_executions'):
            need(receipt[key]==0,'historical no-entry scope')
        rows=[dict(label='guard',identity={k:receipt['original_object'][k] for k in ('bytes','sha256','git_blob')})]
    need(receipt['runtime_activation'] is False and receipt['actual_owner_storage_bound'] is False
         and receipt['actual_callsite_integrated'] is False and receipt['current_task_authority_established'] is False,
         'original inactive metadata/producer boundary')
    spans=[];rewrites=[];original_abis=[];all_exports=set()
    for row in rows:
        path=args.native_directory/('objects/'+row['label']+'.o' if args.component=='owner-start' else 'original.o')
        before_raw=read(path,ledger,blob=profile['object_blobs'][row['label']])
        need(identity(before_raw)==row['identity'],'whole original object')
        before=tools.parse_elf(before_raw);need(before['header'][1]==1,'original ET_REL')
        exports={s['name']:s for s in before['symbols']['.symtab'] if s['info']==18 and s['section']!=0}
        need(exports and not (set(exports)&all_exports),'unique original providers');all_exports.update(exports)
        if args.component=='owner-start':
            need(exports==row['exports'],'exact original export signatures/spans')
        locations={definitions[n]['value']-s['value'] for n,s in exports.items()}
        need(len(locations)==1,'all original exports bind same base');start=locations.pop()
        original_text=before['sections']['.text']['data'];patched=bytearray(original_text)
        relocations=tools.actual_relocations(before)
        if args.component=='owner-start':
            need(relocations==row['metadata']['relocations'],'actual original relocation records')
        else:
            need(not relocations,'closed original guard')
        for relocation in relocations:
            at,name=relocation['offset'],relocation['name'];target=definitions[name]['value']
            delta=target-(start+at+4);need(-(1<<31)<=delta<(1<<31),'signed rel32')
            patched[at:at+4]=struct.pack('<i',delta)
            rewrites.append(dict(caller=row['label'],name=name,operand_address=start+at,target=target,
                after_hex=patched[at:at+4].hex()))
        offset=start-base;need(0<=offset and text[offset:offset+len(patched)]==bytes(patched),
                              'complete original text except exact declared CALL operands')
        for name,s in exports.items():
            need(definitions[name]['value']==start+s['value'] and definitions[name]['size']==s['size'],
                 'original export size/offset')
        spans.append(dict(label=row['label'],base=start,end=start+len(patched),linked_text=identity(bytes(patched))))
        original_abis.append(before['sections']['.hia.abi']['data'])
    need(all_exports==set(definitions) and set(profile['roots'])<=all_exports,'exact graph exports and requested roots')
    spans.sort(key=lambda r:r['base'])
    need(spans[0]['base']==base and spans[-1]['end']==base+len(text)
         and all(a['end']<=b['base'] and b['base']-a['end']<16 for a,b in zip(spans,spans[1:])),
         'complete disjoint original text spans')
    need(len(rewrites)==profile['external_calls'],'all original external CALL count')
    if args.component=='owner-start':
        need(spans==receipt['bound_object_texts'] and rewrites==receipt['exact_CALL_relocations'],
             'independent full binding equals original report')
    need(sections['.hia.abi']['data']==b''.join(original_abis)
         and len(sections['.hia.abi']['data'])==profile['complete_linked_abi_bytes'],
         'entire original metadata concatenation preserved')
    command_streams=[]
    need(len(receipt['commands'])==3,'exact three historical compiler/link commands')
    for index,command in enumerate(receipt['commands']):
        need(command['started'] is True and command['exit_code']==0,'historical tool completed')
        for stream in ('stdout','stderr'):
            value=command.get(stream)
            need(isinstance(value,dict),'complete original tool stream identity')
            path=Path(value['path']) if 'path' in value else args.native_directory/((['compile-1','compile-2','link'][index])+'.'+stream)
            data=read(path,ledger)
            need(identity(data)=={k:value[k] for k in ('bytes','sha256','git_blob')},'recorded original tool stream')
            command_streams.append(dict(command=index,kind=stream,identity=identity(data)))
    return image,dict(compile_only_receipt=identity(raw),image=identity(image_raw),original_object_count=len(rows),
        bound_object_texts=spans,bound_CALL_relocations=rewrites,entry_addresses={n:definitions[n]['value'] for n in profile['roots']},
        original_metadata_bytes=len(sections['.hia.abi']['data']),original_tool_streams_reread=command_streams,
        complete_original_text_preserved_except_declared_CALL_operands=True,
        original_compile_and_link_steps_reexecuted=False,actual_owner_authority_qualified=False)


def analyze_roots(decoded,binding,model,policy):
    object_spans=binding['bound_object_texts'];spans=[(r['base'],r['end']) for r in object_spans]
    starts=[r['base'] for r in object_spans]
    def object_at(address):
        index=bisect_right(starts,address)-1
        return object_spans[index] if index>=0 and address<object_spans[index]['end'] else None
    direct_calls={};branches=[];padding=[];outside_controls=[]
    for address,instruction in sorted(decoded.items()):
        owner=object_at(address)
        if owner is None:
            padding.append(address)
            need(instruction.operation in ('nop','cs','xchg','data16'), 'non-padding decoded linker gap')
            continue
        need(instruction.following<=owner['end'],'instruction crosses original object text end')
        if instruction.operation in ('call','jmp',*model['CONDITIONAL']):
            try:
                target=model['direct_target'](instruction)
            except model['ProofError'] as error:
                # The complete retained graph contains the independent syscall
                # capture/architectural route. It is decoded and byte-bound, but
                # not one of this fixed profile's requested entry closures. Do not model
                # its indirect transfer: the unchanged Analyzer will refuse if
                # any requested root reaches it; the postcheck also enforces
                # that every such recorded address is outside those closures.
                outside_controls.append(dict(address=address,operation=instruction.operation,
                    operands=instruction.operands,raw_hex=instruction.raw.hex(),
                    object=owner['label'],unmodified_model_refusal=str(error)))
                continue
            need(target in decoded and object_at(target) is not None,'direct target in bound text at instruction boundary')
            row=dict(address=address,target=target,object=owner['label'],operation=instruction.operation,
                     raw_hex=instruction.raw.hex())
            if instruction.operation=='call':
                direct_calls[address]=row
            else:
                need(object_at(target)['label']==owner['label'],'branch leaves original object')
                branches.append(row)
        elif instruction.operation.startswith('j') or instruction.operation in ('loop','loope','loopne','callq'):
            outside_controls.append(dict(address=address,operation=instruction.operation,object=owner['label']))
    relocations=binding['bound_CALL_relocations']
    for row in relocations:
        actual=direct_calls.get(row['operand_address']-1)
        need(actual is not None and actual['target']==row['target'] and actual['object']==row['caller'],
             'all fixed linked external CALL encodings independently decoded')
    analyzer=model['Analyzer'](decoded,spans,{},None,262144)
    roots={}
    for name,address in binding['entry_addresses'].items():
        roots[name]=analyzer.function(address)
    need(not analyzer.handoff_sites and not analyzer.active,'no handoff or active recursion after all roots')
    functions={key[0]:row for key,row in analyzer.functions.items()}
    need(all(mode=='native' for _,mode in analyzer.functions),'only native conditional entry mode')
    # Reconstruct instruction ownership from direct CFG edges, without changing
    # or substituting any original Analyzer stack-state rule.
    footprints={};ownership={}
    for start,row in functions.items():
        todo=[start];seen=set();calls=[];return_sites=0;traps=[]
        while todo:
            address=todo.pop()
            if address in seen:
                continue
            need(address in decoded and object_at(address)==object_at(start),'function CFG remains in its original object')
            instruction=decoded[address];seen.add(address)
            need(address not in ownership or ownership[address]==start,'reachable function instruction overlap')
            ownership[address]=start
            op=instruction.operation
            if op=='ret':
                need(instruction.raw==b'\xc3','plain return opcode');return_sites+=1;continue
            if op=='ud2':
                need(instruction.raw==b'\x0f\x0b','trap opcode');traps.append(address);continue
            if op in ('call','jmp',*model['CONDITIONAL']):
                target=model['direct_target'](instruction)
                if op=='call':
                    need(target in functions,'original Analyzer analyzed every reached call target')
                    calls.append((address,target))
                else:
                    todo.append(target)
                    if op=='jmp':
                        continue
            todo.append(instruction.following)
        need(len(seen)==row['instructions'] and return_sites==row['return_sites'], 'full original function CFG count')
        need(sorted(calls)==sorted((c['address'],c['target']) for c in row['calls']), 'all reached callsites accounted')
        for call in row['calls']:
            child=functions[call['target']]
            need(call['bound']==call['caller_debt']+8+child['bytes'],'caller debt + CALL8 + original child bound')
        footprints[start]=seen
    need(set(ownership)==analyzer.decoded_reachable,'independent reachable CFG union equals original Analyzer')
    for row in outside_controls:
        need(row['address'] not in ownership,'unsupported reachable branch cannot be qualified')
    def label(address):
        exported=[name for name,at in binding['entry_addresses'].items() if at==address]
        owner=object_at(address)
        return dict(address=address,object=owner['label'],object_offset=address-owner['base'],
                    requested_export_names=exported)
    root_reports=[]
    for name,root in roots.items():
        todo=[root['start']];closure=set()
        while todo:
            start=todo.pop()
            if start in closure:
                continue
            closure.add(start);todo.extend(c['target'] for c in functions[start]['calls'])
        reached=set().union(*(footprints[start] for start in closure))
        inclusive=root['bytes']+8
        required=inclusive*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
        root_reports.append(dict(export=name,entry_address=root['start'],component_bound_bytes=root['bytes'],
            incoming_call_return_address_bytes=8,incoming_call_inclusive_bytes=inclusive,
            required_standalone_capacity_bytes=required,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
            reachable_functions=len(closure),reachable_instructions=len(reached),
            direct_call_sites=sum(len(functions[start]['calls']) for start in closure),
            trap_boundaries=sorted(reached & analyzer.trap_sites),function_entries=sorted(closure),
            longest_chain=[label(address) for address in root['chain']],
            capacities=[dict(name=kind,bytes=capacity,component_only_policy_fits=required<=capacity,
                             component_only_margin_bytes=capacity-required,full_runtime_qualified=False)
                        for kind,capacity in [('boot',65536),('syscall',262144)]],
            actual_external_caller_debt_included=False,exceptions_and_interrupts_included=False))
    annotated=[]
    for start,row in sorted(functions.items()):
        annotated.append(dict(**row,**{k:v for k,v in label(start).items() if k!='address'},
            cfg_addresses=sorted(footprints[start]),
            instruction_bytes=sum(len(decoded[a].raw) for a in footprints[start])))
    return dict(roots=root_reports,functions=annotated,
        decoded_instruction_count=len(decoded),analyzed_reachable_instructions=len(ownership),
        analyzed_reachable_functions=len(functions),analyzed_direct_call_sites=sum(len(f['calls']) for f in functions.values()),
        decoded_all_text_direct_call_sites=len(direct_calls),decoded_all_text_direct_branches=len(branches),
        linked_external_CALL_operands_bound=len(relocations),decoded_linker_padding_instructions=len(padding),
        decoded_but_unanalyzed_instructions=len(decoded)-len(ownership),
        decoded_other_control_operations_outside_analyzed_closure=outside_controls,
        trap_boundaries=[dict(address=a,raw_hex=decoded[a].raw.hex(),function=ownership[a],executed=False,
                             boundary='UD2 terminates synchronous analysis before exception entry')
                         for a in sorted(analyzer.trap_sites)],
        handoff_sites=[],analyzer_symbols={},analyzer_terminal=None,analyzer_limit=262144,
        original_instruction_subset_changed=False,original_stack_merge_rules_changed=False,
        component_stack_analysis_only=True,all_fixed_objects_byte_bound=True,bound_object_count=len(object_spans),
        all_image_instructions_decoded=True,all_image_instructions_stack_analyzed=(len(ownership)==len(decoded)),
        recursive_calls=0,unknown_reachable_stack_effects=0,inconsistent_stack_merges=0,
        assembly_caller_included=False,interrupt_nesting_included=False,
        broad_architectural_safety_qualified=False,whole_runtime_stack_qualified=False)


def decode_existing(args,image,model,ledger,report,output):
    expected={'owner-start':'3e5f44abbe14198f1666a7b3fb117d80779d31f95cf26b9e7ac72578b5310581',
              'guard':'4ed31d466b28ccbea587016f6c8f2c5f6dd4985a5b9a91d78563a1cd2c9a2372'}
    observation_raw=read(args.retained_observation_report,ledger,sha=expected[args.component])
    old=json.loads(observation_raw)
    observer=read(args.retained_observer_source,ledger,blob='559c2901dc037f5dd8747aebef6790f212d57f90')
    need(old['status']=='PASS' and old['component']==args.component and old['readonly_objdump_processes']==1,
         'exact retained original observation')
    old_source=[row for path,row in old['input_and_saved_output_identities'].items()
                if path.endswith('/tools/check_disk_init_task_owner_component_stack.py')]
    need(len(old_source)==1 and {k:old_source[0][k] for k in ('bytes','sha256','git_blob')}==identity(observer),
         'original executed Python observer identity')
    image_path=args.native_directory/'analysis.elf';image_raw=read(image_path,ledger)
    need(old['independent_original_image_binding']['image']==identity(image_raw), 'observed original image')
    command=old['objdump_command']
    need(command['argv']==[str(OBJDUMP),'-d','-z','-w','-M','intel','--insn-width=16','--section=.text',str(image_path.resolve())]
         and command['environment']==dict(PATH='',LC_ALL='C') and command['started'] is True
         and command['exit_code']==0, 'exact retained read-only command')
    read(OBJDUMP,ledger,sha=OBJDUMP_SHA)
    stdout=read(Path(command['stdout']['path']),ledger);stderr=read(Path(command['stderr']['path']),ledger)
    need(identity(stdout)=={k:command['stdout'][k] for k in ('bytes','sha256','git_blob')}
         and identity(stderr)=={k:command['stderr'][k] for k in ('bytes','sha256','git_blob')} and not stderr,
         'whole original objdump streams')
    report['retained_objdump_command']=command
    report['retained_readonly_objdump_processes']=1
    report['retained_observation_report']=identity(observation_raw)
    report['new_tool_processes']=0
    section=image['sections']['.text'];text,base=section['data'],section['address']
    cursor=base;decoded={};records=[];counts=Counter()
    for line in stdout.decode('ascii').splitlines():
        match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
        if not match:
            continue
        address,octets=int(match[1],16),bytes.fromhex(match[2]);parts=match[3].split('#',1)[0].strip().split(None,1)
        need(address==cursor and 0<len(octets)<=15 and parts
             and text[address-base:address-base+len(octets)]==octets,'complete original text instruction bytes')
        op,operands=parts[0],parts[1] if len(parts)==2 else ''
        decoded[address]=model['Instruction'](address,octets,op,operands)
        records.append(dict(address=address,raw_hex=octets.hex(),operation=op,operands=operands))
        counts[op]+=1;cursor+=len(octets)
    need(cursor==base+len(text),'full text decode coverage')
    saved=save(output/'decoded-instructions.json',(json.dumps(records,indent=2,sort_keys=True)+'\n').encode(),ledger)
    return decoded,dict(complete_text_bytes=len(text),text_base=base,decoded_instructions=len(decoded),
        decoded_transcript=saved,mnemonics=dict(sorted(counts.items())),
        full_original_text_byte_coverage=True,ordinary_mnemonics_trust_fixed_objdump=True,
        direct_control_targets_checked_from_bytes=True,full_machine_value_semantics_proved=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--component',choices=tuple(PROFILES),required=True)
    parser.add_argument('--retained-observation-report',type=Path,required=True)
    parser.add_argument('--retained-observer-source',type=Path,required=True)
    for name in ('native-directory','graph-helper','views-helper','analyzer','policy','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();profile=PROFILES[args.component];output=args.output.resolve()
    need(not output.exists(),'fresh output')
    inputs=[args.native_directory.resolve(),args.graph_helper.resolve(),args.views_helper.resolve(),args.analyzer.resolve(),args.policy.resolve()]
    need(all(not output.is_relative_to(p) and not p.is_relative_to(output) for p in inputs),'output distinct from all inputs')
    output.mkdir(parents=True);ledger={};receipt=output/'report.json';result_identity=None
    report=dict(schema='heptakernel.task-owner-component-stack.v1',component=args.component,
        status='STARTED',readonly_objdump_processes=0,**NO_EXECUTION)
    try:
        read(Path(__file__),ledger)
        tools,model,provenance,policy=load_tools(args,ledger)
        report['original_analyzer']=provenance
        image,binding=verify_native(args,profile,tools,ledger);report['independent_original_image_binding']=binding
        decoded,observation=decode_existing(args,image,model,ledger,report,output);report['disassembly']=observation
        report['stack']=analyze_roots(decoded,binding,model,policy)
        report['input_and_saved_output_identities']=dict(ledger)
        for path,row in list(ledger.items()):
            need(dict(path=path,**identity(Path(path).read_bytes()))==row,'final complete identity readback')
        report['files_reread']=len(ledger);report['all_files_reread']=True
        report['status']='PASS';raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
        save(receipt,raw,{})
        need(receipt.read_bytes()==raw,'whole final receipt bytes')
        result_identity=identity(raw)
    except BaseException as error:
        report.update(status='FAIL',error=dict(type=type(error).__name__,message=str(error)))
        cleanup=[]
        try:
            receipt.unlink(missing_ok=True)
        except BaseException as failure:
            cleanup.append('remove unverified receipt: '+repr(failure))
        report['input_and_saved_output_identities']=dict(ledger);report['secondary_failure_errors']=cleanup
        try:
            raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode();save(receipt,raw,{})
            result_identity=identity(raw)
        except BaseException as failure:
            cleanup.append('failed receipt write/readback: '+repr(failure))
            try:
                receipt.unlink(missing_ok=True)
            except BaseException as failure:
                cleanup.append('failed receipt cleanup: '+repr(failure))
    summary=dict(status=report['status'],component=args.component,report=result_identity,
        readonly_objdump_processes=report['readonly_objdump_processes'],retained_objdump_observations=report.get('retained_readonly_objdump_processes',0),compiler_invocations=0,
        linker_invocations=0,subject_entries=0)
    if report['status']=='PASS':
        summary['roots']=[{k:r[k] for k in ('export','incoming_call_inclusive_bytes','required_standalone_capacity_bytes')}
                          for r in report['stack']['roots']]
    else:
        summary['error']=report['error'];summary['secondary_failure_errors']=report['secondary_failure_errors']
    print(json.dumps(summary,sort_keys=True))
    return 0 if report['status']=='PASS' else 1


if __name__=='__main__':
    raise SystemExit(main())
