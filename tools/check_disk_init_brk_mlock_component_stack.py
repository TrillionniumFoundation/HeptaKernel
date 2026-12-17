#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind one existing 96-object image and analyze three conditional memory stack roots.

Only Python source/byte analysis and one fixed objdump read are permitted here.
No compiler, linker, HIA interpreter, provider, native entry, library or guest is
called. The original Analyzer, instruction subset and margin policy are fixed.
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

sys.dont_write_bytecode = True
if not sys.flags.isolated or not sys.flags.no_site or sys.flags.optimize or not __debug__:
    raise SystemExit('run this analysis tool with Python -I -S -B and assertions')

GRAPH_SHA = '22164a8242cddebe7f08091b8a33baa3b7ef4be4e065fbf1ef05318c083e001e'
LINK_REPORT_SHA = 'f1efe0450d0ff249ac4dfca9f58602a7a0938c73cfdcddbba8c654690895bf71'
IMAGE_SHA = 'bdcb3cbe6d3a70b6ef2ada494339e7909e4a52d576b17c5549ec383333625e4c'
LINK_DRIVER_BLOB = 'c490ff44ac3b597cdc7c50505bc92aeeba228325'
LINKER_SHA = 'd2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b'
SCALAR_SHA = 'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7'
HELPER_BLOB = '6e9e75f1a4e3293e481e36c28636c350fd8a39bc'
HELPER_SHA = 'f462d99ca20f42ec04ebc25ac215df024a8d4fbd81b54ff6aba0cc1444586d07'
ANALYZER_BLOB = '21dc285a6edaff200e0207a59ad6c95a097646c6'
POLICY_BLOB = '69d99ca24efd3b8eae23675a713657bfe5342869'
OBJDUMP_SHA = '96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f'
INSPECTOR_BLOB = '372a52ea7fe5568f79c6f4d257f400ff89feaa0c'
ROOTS = (
    'native_disk_init_brk_mlock_admission',
    'native_disk_init_brk_mlock_syscall',
    'native_linux_may_expand_vm',
)
NO_EXECUTION = dict(compiler_invocations=0, linker_invocations=0,
    source_interpreter_entries=0, subject_entries=0, provider_entries=0,
    native_prelink_entries=0, native_libraries_loaded=0, guest_executions=0,
    runtime_activation=False, actual_assembly_caller_debt_included=False,
    fault_entry_stack_included=False, irq_stack_qualified=False,
    whole_boot_stack_qualified=False, whole_syscall_stack_qualified=False,
    memory_safety_qualified=False, full_linux_acceptance='HOLD')


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def read(path, ledger, *, sha=None, blob=None):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), 'regular input: ' + str(path))
    path = path.resolve()
    raw = path.read_bytes(); row = dict(path=str(path), **identity(raw))
    need(sha is None or row['sha256'] == sha, 'SHA256 mismatch: ' + str(path))
    need(blob is None or row['git_blob'] == blob, 'Git blob mismatch: ' + str(path))
    need(str(path) not in ledger or ledger[str(path)] == row, 'changed file: ' + str(path))
    ledger[str(path)] = row
    return raw


def save(path, raw, ledger):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(read(path, ledger) == raw, 'saved raw bytes differ')
    return ledger[str(path.resolve())]


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def parse_elf(raw):
    """Independent bounded ELF64 byte reader; no image mapping or project import."""
    need(len(raw) >= 64, 'short ELF')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    need(header[0][:7] == b'\x7fELF\x02\x01\x01' and header[2] == 62
         and header[3] == 1 and header[8] == 64 and header[11] == 64,
         'ELF64 little-endian x86_64 header')
    count, at = header[12], header[6]
    need(count > 0 and at <= len(raw) and count <= (len(raw)-at)//64
         and header[13] < count, 'section table bounds')
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, at+64*i) for i in range(count)]
    def data(row):
        start, size = row[4:6]
        need(start <= len(raw) and (row[1] == 8 or size <= len(raw)-start), 'section file bounds')
        return b'' if row[1] == 8 else raw[start:start+size]
    strings = data(rows[header[13]])
    def string(table, offset):
        need(offset < len(table), 'string offset')
        end = table.find(b'\0', offset)
        need(end >= 0, 'unterminated string')
        return table[offset:end].decode('ascii')
    sections = {}
    for index, row in enumerate(rows):
        name = string(strings, row[0])
        need(name not in sections, 'duplicate section name')
        sections[name] = dict(index=index, row=row, data=data(row), address=row[3], size=row[5])
    symbols = {}
    for name, section in sections.items():
        row = section['row']
        if row[1] not in (2, 11):
            continue
        need(row[9] == 24 and row[5] % 24 == 0 and row[6] < count, 'symbol table fields')
        names = data(rows[row[6]])
        items = []
        for off in range(0, row[5], 24):
            n, info, other, index, value, size = struct.unpack_from('<IBBHQQ', section['data'], off)
            items.append(dict(name=string(names,n), info=info, other=other,
                              section=index, value=value, size=size))
        symbols[name] = items
    return dict(header=header, sections=sections, symbols=symbols)


def actual_relocations(obj):
    rows = []
    for section in obj['sections'].values():
        row = section['row']
        if row[1] not in (4, 9) or row[5] == 0:
            continue
        need(row[1] == 4 and row[9] == 24 and row[5] % 24 == 0,
             'only explicit RELA records admitted')
        symtab = next((s for s in obj['sections'].values() if s['index'] == row[6]), None)
        target = next((s for s in obj['sections'].values() if s['index'] == row[7]), None)
        need(symtab is not None and target is obj['sections']['.text'], 'text relocation table binding')
        table_name = next(n for n,s in obj['sections'].items() if s is symtab)
        syms = obj['symbols'][table_name]
        for off in range(0, row[5], 24):
            offset, info, addend = struct.unpack_from('<QQq', section['data'], off)
            index, kind = info >> 32, info & 0xffffffff
            need(kind == 4 and index < len(syms) and syms[index]['section'] == 0
                 and addend == -4, 'original direct PLT32 import relocation')
            text = target['data']
            need(1 <= offset and offset+4 <= len(text) and text[offset-1] == 0xe8
                 and text[offset:offset+4] == b'\0'*4, 'original external CALL operand')
            rows.append(dict(offset=offset, name=syms[index]['name'], addend=addend))
    return rows


def verify_link(args, ledger):
    """Recompute all 96 complete text bindings, metadata and declared CALLs."""
    report_raw=read(args.link_directory/'report.json',ledger,sha=LINK_REPORT_SHA)
    report=json.loads(report_raw)
    need(report['status']=='PASS' and report['schema']=='heptakernel.brk-mlock-analysis-graph.v1'
         and report['candidate_object_count']==96 and report['unique_exports']==107
         and report['import_record_count']==93 and not report['undefined_imports']
         and not report['duplicate_exports'],'fixed 96-object analysis receipt')
    parent_raw=read(args.link_directory/'inputs/base-graph-report.json',ledger,sha=GRAPH_SHA)
    compile_raw=read(args.link_directory/'inputs/original-compile-report.json',ledger,
        sha='48b984f104a7e90d94cee812db79401039d1c1783b226df808f229b9066cad1a')
    need(report['graph_parent']==identity(parent_raw) and report['compiler_receipt']==identity(compile_raw),
         'original parent graph and compile receipt snapshots')
    expand_raw=read(args.link_directory/'inputs/may-expand-vm-compile-report.json',ledger,
        sha='4ffe3b0de4d0e71cb49e16fe19abb0536d175079684dd2279d0590927cbb9ed1')
    need(report['may_expand_vm_compiler_receipt']==identity(expand_raw),
         'original may_expand_vm compile receipt snapshot')
    need(report['retained_prior_objects']==93 and len(report['retired_objects'])==1
         and report['retired_objects'][0]['label']=='brk-data-vm-frame', 'one replaced original VM object')
    driver=read(args.link_directory/'inputs/adapter.py',ledger,blob=LINK_DRIVER_BLOB)
    tree=ast.parse(driver)
    process_sites=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
        and isinstance(n.func.value,ast.Name) and n.func.value.id=='subprocess' and n.func.attr=='Popen']
    need(len(process_sites)==1,'one fixed historical static-link process site')
    read(args.link_directory/'inputs/scalar-reader.py',ledger,sha=SCALAR_SHA)
    read(args.link_directory/'inputs/graph-reader.py',ledger,blob='fdaff1b60ff138feb264bcb0cbd68e3f3998836c')
    read(args.link_directory/'inputs/linker',ledger,sha=LINKER_SHA)
    for path,expected in report['original_snapshots'].items():
        snapshot=args.link_directory/'inputs'/Path(path).name
        need(identity(read(snapshot,ledger))==expected,'complete original link-input snapshot')
    need(report['actual_static_linker_calls']==1 and len(report['commands'])==1,'one historical static link')
    command=report['commands'][0]
    prefix=['/usr/bin/x86_64-linux-gnu-ld.bfd','-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-e','0','-o']
    need(command['started'] is True and command['exit_code']==0
         and command['environment']==dict(PATH='',LC_ALL='C') and command['argv'][:9]==prefix
         and len(command['argv'])==106 and Path(command['argv'][9]).name=='analysis.elf',
         'one exact 96-object link command')
    for name in ('stdout','stderr'):
        raw=read(args.link_directory/('link.'+name),ledger)
        need(identity(raw)==command[name] and not raw,'whole original link streams')
    for key in ('compiler_calls','subject_entries','provider_entries','native_prelink_entries',
                'native_libraries_loaded','guest_executions'):
        need(report[key]==0,'original link-only execution scope')
    need(report['runtime_activation'] is False and report['assembly_object_included'] is False
         and report['whole_assembly_callsite_binding'] is False
         and report['full_integrated_stack_proved'] is False and report['full_linux_acceptance']=='HOLD',
         'component-only original boundary')
    image_raw=read(args.link_directory/'analysis.elf',ledger,sha=IMAGE_SHA)
    need(identity(image_raw)==report['image'],'whole original analysis ELF')
    image=parse_elf(image_raw);header,sections=image['header'],image['sections']
    need(header[1]==3 and header[4]==0 and '.text' in sections,'ET_DYN zero-entry analysis image')
    need(set(image['symbols'])=={'.dynsym','.symtab'},'both original linked symbol tables')
    for name,section in sections.items():
        row=section['row']
        need(not row[2]&4 or name=='.text','only bound text executable')
        need(row[1] not in (4,9) or row[5]==0,'no unresolved runtime relocations')
        if row[1]==6:
            need(row[5]%16==0,'dynamic-table stride')
            for off in range(0,row[5],16):
                tag,_=struct.unpack_from('<qQ',section['data'],off)
                need(tag not in (1,12,13,25,26,32),'no dependency or dynamic entry hook')
    need(header[9]==56 and header[10]>0 and header[5]<=len(image_raw)
         and header[10]<=(len(image_raw)-header[5])//56,'program-header bounds')
    stack_segments=[]
    for index in range(header[10]):
        ph=struct.unpack_from('<IIQQQQQQ',image_raw,header[5]+56*index)
        need(ph[2]<=len(image_raw) and ph[5]<=len(image_raw)-ph[2] and ph[5]<=ph[6],'segment extents')
        if ph[0]==0x6474e551:
            stack_segments.append(ph);need(not ph[1]&1,'nonexecutable GNU stack')
    need(len(stack_segments)==1,'one nonexecutable stack declaration')
    tables={}
    for name,rows in image['symbols'].items():
        public={}
        for index,row in enumerate(rows):
            need(index==0 or row['section']!=0,'no undefined linked symbol')
            if row['info']>>4:
                need(row['info']==18 and row['other']==0 and row['section']==sections['.text']['index']
                     and row['name'] not in public,'unique visible function')
                public[row['name']]=row
        tables[name]=public
    need(tables['.dynsym']==tables['.symtab'],'both public symbol tables agree')
    definitions=tables['.symtab'];all_export_names=set()
    whole_text=sections['.text']['data'];text_base=sections['.text']['address']
    need(identity(whole_text)==report['text'] and text_base==report['text_virtual_address'],
         'complete linked text identity')
    spans,rewrites,object_rows,metadata=[],[],[],{}
    need(len(report['candidate_objects'])==96,'complete candidate object inventory')
    for number,row in enumerate(report['candidate_objects']):
        path=args.link_directory/'objects'/(row['label']+'.o')
        need(Path(command['argv'][10+number]).name==path.name,'exact link object order')
        raw=read(path,ledger,sha=row['identity']['sha256'])
        need(identity(raw)==row['identity'],'whole original object identity')
        original=parse_elf(raw)
        need(original['header'][1]==1 and set(original['symbols'])=={'.symtab'},'original relocatable object')
        exports={s['name']:s for s in original['symbols']['.symtab'] if s['info']==18 and s['section']!=0}
        need(exports==row['exports'] and exports and not (set(exports)&all_export_names),'exact distinct exports')
        all_export_names.update(exports)
        relocations=actual_relocations(original)
        need(relocations==row['metadata']['relocations'],'all actual RELA records match fixed graph')
        starts={definitions[name]['value']-s['value'] for name,s in exports.items()}
        need(len(starts)==1,'each original export agrees on object base')
        base=starts.pop();text=original['sections']['.text']['data']
        need(identity(text)==row['text'],'whole original text identity')
        patched=bytearray(text);offsets=set()
        for relocation in relocations:
            offset,name=relocation['offset'],relocation['name']
            need(name in definitions and not (set(range(offset,offset+4))&offsets),'unique defined CALL operand')
            offsets.update(range(offset,offset+4))
            target=definitions[name]['value'];displacement=target-(base+offset+4)
            need(-(1<<31)<=displacement<(1<<31),'signed rel32 displacement')
            patched[offset:offset+4]=struct.pack('<i',displacement)
            rewrites.append(dict(caller=row['label'],name=name,operand_address=base+offset,target=target,
                before_hex=text[offset:offset+4].hex(),after_hex=patched[offset:offset+4].hex()))
        at=base-text_base
        need(0<=at and at+len(text)<=len(whole_text) and whole_text[at:at+len(text)]==bytes(patched),
             'whole original text preserved except exact declared CALL operands')
        for name,symbol in exports.items():
            actual=definitions[name]
            need(actual['value']==base+symbol['value'] and actual['size']==symbol['size'],'original export extent')
        for name,section in original['sections'].items():
            if name.startswith('.hia.'):
                metadata.setdefault(name,bytearray()).extend(section['data'])
        spans.append(dict(label=row['label'],base=base,end=base+len(text),
            original_text=identity(text),linked_text=identity(bytes(patched))))
        object_rows.append(dict(label=row['label'],identity=row['identity'],exports=list(exports),relocations=len(relocations)))
    spans.sort(key=lambda row:row['base'])
    need(all_export_names==set(definitions) and len(definitions)==107,'all 107 public linked symbols')
    need(spans==report['bound_object_texts'] and rewrites==report['bound_CALL_relocations']
         and len(rewrites)==report['actual_external_CALL_relocations']==130,'all 96 texts and 130 CALLs reproduced')
    need(spans[0]['base']==text_base and spans[-1]['end']==text_base+len(whole_text)
         and all(a['end']<=b['base'] and b['base']-a['end']<16 for a,b in zip(spans,spans[1:])),
         'complete disjoint text spans')
    gaps=[dict(start=a['end'],end=b['base'],hex=whole_text[a['end']-text_base:b['base']-text_base].hex())
        for a,b in zip(spans,spans[1:]) if a['end']!=b['base']]
    need(gaps==report['linker_alignment_gaps'],'all original linker gap bytes')
    bound_metadata={}
    for name,data in metadata.items():
        need(bytes(data)==sections[name]['data'],'complete ordered metadata concatenation')
        bound_metadata[name]=identity(bytes(data))
    need(bound_metadata==report['bound_metadata_sections'],'all linked metadata identities')
    need(set(ROOTS)<=set(definitions),'three requested fixed entry symbols')
    need(next(row for row in object_rows if row['label']=='brk-mlock-vm-frame')['identity']['git_blob']
         =='8266b3a44dd08f951439cd946f173add61cf01cd','fixed new VM object')
    need(next(row for row in object_rows if row['label']=='brk-mlock-admission')['identity']['git_blob']
         =='f26060c7d55175f8a62b058f0108c8ca0849ddf9','fixed new ordinary object')
    need(next(row for row in object_rows if row['label']=='linux-may-expand-vm')['identity']['git_blob']
         =='8045167630280be8937181c37ae669a9b28f1a77','fixed new may_expand_vm object')
    actual_files={p.relative_to(args.link_directory).as_posix() for p in args.link_directory.rglob('*') if p.is_file()}
    need(actual_files==set(report['artifacts'])|{'report.json'},'complete original analysis artifact inventory')
    for name,expected in report['artifacts'].items():
        artifact=read(args.link_directory/name,ledger)
        need(identity(artifact)=={k:expected[k] for k in ('bytes','sha256','git_blob')},'all original analysis artifacts reread')
    return image,dict(status='PASS',whole_image=identity(image_raw),whole_text=identity(whole_text),
        object_count=96,public_exports=107,import_record_count=93,actual_CALL_relocations=130,
        bound_object_texts=spans,bound_CALL_relocations=rewrites,bound_metadata_sections=bound_metadata,
        linker_gaps=gaps,original_objects=object_rows,entry_addresses={name:definitions[name]['value'] for name in ROOTS},
        link_adapter_source_review='One fixed historical ld process; this checker did not import or run its adapter.',
        historical_static_linker_calls=1,new_static_linker_calls=0)


def load_original_model(args, ledger):
    raw=read(args.views_helper,ledger,sha=HELPER_SHA,blob=HELPER_BLOB)
    module_name='_shared_frame_verified_views_stack_helper'
    need(module_name not in sys.modules,'fixed helper module namespace unused')
    module=types.ModuleType(module_name);module.__file__=str(args.views_helper.resolve())
    sys.modules[module_name]=module
    try:
        # The exact already-reviewed helper imports standard-library tooling only.
        # Its main and subprocess-using functions are never called here.
        exec(compile(raw,str(args.views_helper), 'exec',dont_inherit=True,optimize=0),module.__dict__)
        need(module.ANALYZER_BLOB==ANALYZER_BLOB and module.POLICY_BLOB==POLICY_BLOB,
             'original Analyzer and policy pins')
        model,provenance=module.load_analyzer(args.analyzer,ledger)
    finally:
        del sys.modules[module_name]
    need(read(args.views_helper,ledger)==raw,'same executed helper Python source bytes')
    policy_raw=read(args.policy,ledger,blob=POLICY_BLOB);policy=json.loads(policy_raw)
    need(policy['schema']=='heptakernel.disk-init-boot-stack-abi.v1'
         and policy['minimum_capacity_multiple']==3 and policy['additional_reserve_bytes']==4096
         and policy['separate_stack_bytes']==dict(fault=16384,irq=262144,syscall=262144)
         and policy['synchronous_only'] is True and policy['full_linux_acceptance']=='HOLD',
         'unchanged original synchronous policy')
    provenance.update(helper_source=ledger[str(args.views_helper.resolve())],
        helper_loaded_from_same_verified_raw_bytes=True,helper_main_invoked=False,
        helper_decode_function_invoked=False,helper_analysis_AST_compilations=1,
        instruction_allowlist_changed=False,analyzer_source_changed=False,
        policy_source=ledger[str(args.policy.resolve())])
    return model,provenance,policy


def read_disassembly(args,image,model,ledger,output):
    raw=read(args.inspection_directory/'report.json',ledger);receipt=json.loads(raw)
    need(receipt['schema']=='heptakernel.brk-mlock-objdump-observation.v1' and receipt['status']=='PASS'
         and receipt['readonly_objdump_process_starts']==1 and receipt['complete_observation_readback'] is True,
         'one complete immutable objdump observation')
    image_raw=read(args.inspection_directory/'inputs/analysis.elf',ledger,sha=IMAGE_SHA)
    tool_raw=read(args.inspection_directory/'inputs/objdump',ledger,sha=OBJDUMP_SHA)
    observer=read(args.inspection_directory/'inputs/observer.py',ledger,blob=INSPECTOR_BLOB)
    need(receipt['image']==receipt['snapshots']['image']==identity(image_raw)
         and receipt['objdump']==receipt['snapshots']['tool']==identity(tool_raw)
         and receipt['observer']==receipt['snapshots']['observer']==identity(observer),
         'complete observed input identities')
    need(receipt['command']['argv']==[
        '/usr/bin/x86_64-linux-gnu-objdump','-d','-z','-w','-M','intel','--insn-width=16',
        '--section=.text',str((args.inspection_directory/'inputs/analysis.elf').resolve())]
         and receipt['command']['environment']==dict(PATH='',LC_ALL='C')
         and receipt['command']['exit_code']==0,'fixed read-only command record')
    for key in ('compiler_invocations','linker_invocations','subject_entries','native_libraries_loaded',
                'source_interpreter_entries','provider_entries','prelink_entries','guest_executions'):
        need(receipt[key]==0,'observation no-entry boundary')
    stdout=read(args.inspection_directory/'objdump.stdout',ledger)
    stderr=read(args.inspection_directory/'objdump.stderr',ledger)
    need(identity(stdout)==receipt['stdout'] and identity(stderr)==receipt['stderr'] and not stderr,
         'full original disassembly streams')
    section=image['sections']['.text'];text,base=section['data'],section['address']
    need(parse_elf(image_raw)['sections']['.text']['data']==text,'observed complete text is bound image text')
    cursor=base;decoded={};mnemonics=Counter();record_hash=hashlib.sha256()
    destination=output/'decoded-instructions.jsonl'
    with destination.open('xb') as out:
        for line in stdout.decode('ascii').splitlines():
            match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
            if not match:
                continue
            address,octets=int(match[1],16),bytes.fromhex(match[2])
            rendered=match[3].split('#',1)[0].strip();parts=rendered.split(None,1)
            need(address==cursor and 0<len(octets)<=15 and parts
                 and text[address-base:address-base+len(octets)]==octets,
                 'complete instruction boundary/byte coverage')
            operation,operands=parts[0],parts[1] if len(parts)==2 else ''
            decoded[address]=model['Instruction'](address,octets,operation,operands)
            mnemonics[operation]+=1;cursor+=len(octets)
            row=json.dumps(dict(address=address,raw_hex=octets.hex(),operation=operation,operands=operands),
                           sort_keys=True,separators=(',',':')).encode()+b'\n'
            out.write(row);record_hash.update(row)
    destination.chmod(0o600)
    need(cursor==base+len(text),'complete original image text decoded')
    serialized=read(destination,ledger)
    need(hashlib.sha256(serialized).hexdigest()==record_hash.hexdigest(), 'full decoded transcript readback')
    return decoded,dict(observation_receipt=identity(raw),historical_readonly_objdump_processes=1,
        new_tool_processes_in_this_analysis=0,complete_text_bytes=len(text),text_base=base,
        decoded_instruction_count=len(decoded),decoded_mnemonics=dict(sorted(mnemonics.items())),
        complete_original_image_text_covered=True,decoded_transcript=ledger[str(destination.resolve())],
        ordinary_mnemonics_and_operands_trust_recorded_objdump=True,
        independent_full_machine_value_semantics_proved=False)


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
                # not one of these three requested entry closures. Do not model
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
             'all 130 linked external CALL encodings independently decoded')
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
        linked_external_CALL_operands_bound=130,decoded_linker_padding_instructions=len(padding),
        decoded_but_unanalyzed_instructions=len(decoded)-len(ownership),
        decoded_other_control_operations_outside_analyzed_closure=outside_controls,
        trap_boundaries=[dict(address=a,raw_hex=decoded[a].raw.hex(),function=ownership[a],executed=False,
                             boundary='UD2 terminates synchronous analysis before exception entry')
                         for a in sorted(analyzer.trap_sites)],
        handoff_sites=[],analyzer_symbols={},analyzer_terminal=None,analyzer_limit=262144,
        original_instruction_subset_changed=False,original_stack_merge_rules_changed=False,
        component_stack_analysis_only=True,all_96_objects_byte_bound=True,
        all_image_instructions_decoded=True,all_image_instructions_stack_analyzed=(len(ownership)==len(decoded)),
        recursive_calls=0,unknown_reachable_stack_effects=0,inconsistent_stack_merges=0,
        assembly_caller_included=False,interrupt_nesting_included=False,
        broad_architectural_safety_qualified=False,whole_runtime_stack_qualified=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('link-directory','views-helper','analyzer','policy','inspection-directory','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve()
    need(not output.exists(),'fresh output only')
    inputs=[args.link_directory.resolve(),args.inspection_directory.resolve(),
            args.views_helper.resolve(),args.analyzer.resolve(),args.policy.resolve()]
    need(all(not output.is_relative_to(p) and not p.is_relative_to(output) for p in inputs),'output separate from inputs')
    output.mkdir(parents=True);ledger={}
    report=dict(schema='heptakernel.brk-mlock-component-stack.v1',status='STARTED',**NO_EXECUTION)
    receipt=output/'report.json';receipt_identity=None
    try:
        read(Path(__file__),ledger)
        image,binding=verify_link(args,ledger);report['independent_link_readback']=binding
        model,provenance,policy=load_original_model(args,ledger);report['original_analyzer']=provenance
        decoded,observation=read_disassembly(args,image,model,ledger,output);report['disassembly']=observation
        report['stack']=analyze_roots(decoded,binding,model,policy)
        report['new_readonly_tool_processes']=0;report['retained_readonly_objdump_processes']=1
        report['input_and_saved_output_identities']=dict(ledger)
        for path,row in list(ledger.items()):
            need(dict(path=path,**identity(Path(path).read_bytes()))==row,'final complete file readback: '+path)
        report['all_files_reread']=True;report['files_reread']=len(ledger)
        report['status']='PASS';raw=json_bytes(report)
        save(receipt,raw,{})
        need(receipt.read_bytes()==raw,'full final receipt readback')
        receipt_identity=identity(raw)
    except BaseException as error:
        report['status']='FAIL';report['error']=dict(type=type(error).__name__,message=str(error))
        cleanup=[]
        try:
            receipt.unlink(missing_ok=True)
        except BaseException as failure:
            cleanup.append('unverified receipt cleanup: '+repr(failure))
        report['input_and_saved_output_identities']=dict(ledger)
        report['secondary_failure_errors']=cleanup
        try:
            raw=json_bytes(report);save(receipt,raw,{})
            receipt_identity=identity(raw)
        except BaseException as failure:
            cleanup.append('failed receipt write/readback: '+repr(failure))
            try:
                receipt.unlink(missing_ok=True)
            except BaseException as failure:
                cleanup.append('failed receipt cleanup: '+repr(failure))
    summary=dict(status=report['status'],report=receipt_identity,subject_entries=0,
                 compiler_invocations=0,linker_invocations=0,new_tool_processes=0)
    if report['status']=='PASS':
        summary['roots']=[{k:r[k] for k in ('export','incoming_call_inclusive_bytes','required_standalone_capacity_bytes')}
                          for r in report['stack']['roots']]
    else:
        summary['error']=report['error'];summary['secondary_failure_errors']=report['secondary_failure_errors']
    print(json.dumps(summary,sort_keys=True))
    return 0 if report['status']=='PASS' else 1


if __name__=='__main__':
    raise SystemExit(main())
