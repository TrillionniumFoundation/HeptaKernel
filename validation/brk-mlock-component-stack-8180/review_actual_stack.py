#!/usr/bin/env python3
"""Independent byte/receipt audit. No project imports, Analyzer or tool calls."""
from pathlib import Path
import ast
import bisect
from collections import Counter
import hashlib
import io
import json
import re
import stat
import struct
import symtable

WORK = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
TMP = Path('/tmp/heptakernel-8180-analysis')
OUT = Path(__file__).resolve().parent
STACK = TMP/'brk-mlock-component-stack-01'
OBS = TMP/'brk-mlock-stack-inspection-01'
GRAPH = WORK/'brk-mlock-analysis-01'
PINS = {
    STACK/'report.json': '3910fb0d304314ce1be14ae6a7492ad0ea32de63',
    OBS/'report.json': '1b1b98018fdee26fe3bfae15aff436d7cf9b9b9b',
    GRAPH/'report.json': '9e1dcc93f5f396a8a9dec3144058132987bd8074',
    GRAPH/'analysis.elf': '2c3ef2b9698541d911b101fbf70375021470ad4a',
    WORK/'brk-mlock-stack-work/tools/check_disk_init_brk_mlock_component_stack.py': '77f8f4b7359234c94e7aad50018cbb72c123d889',
    WORK/'brk-mlock-stack-work/tools/inspect_disk_init_brk_mlock_text.py': '372a52ea7fe5568f79c6f4d257f400ff89feaa0c',
    WORK/'brk-mlock-stack-independent-review/review.json': '5ad23d85cd5a3e385a242a4e0ee36e6e679d91d7',
    WORK/'brk-mlock-analysis-seal/independent-review.json': '6d857114f35d187bce1ac84c53fb9787ed4d31fb',
}
ROOT_EXPECTATIONS = {
    'native_disk_init_brk_mlock_admission': (9592, 9600, 32896, 20, 4419, 106),
    'native_disk_init_brk_mlock_syscall': (26104, 26112, 82432, 190, 61416, 1118),
    'native_linux_may_expand_vm': (2696, 2704, 12208, 3, 530, 9),
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def projection(row):
    return {key: row[key] for key in ('bytes','sha256','git_blob')}


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_json)


def elf(raw):
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    need(header[0] == b'\x7fELF\x02\x01\x01'+b'\0'*9 and header[2:4] == (62,1), 'ELF64 x86 version')
    need(header[8] == 64 and header[11] == 64, 'ELF structure sizes')
    section_offset, section_count, names_index = header[6], header[12], header[13]
    need(section_count > 0 and section_offset+section_count*64 == len(raw), 'whole ELF section table')
    sections = [struct.unpack_from('<IIQQQQIIQQ',raw,section_offset+64*i) for i in range(section_count)]
    need(0 < names_index < section_count, 'section-name table index')
    nr = sections[names_index]
    names = raw[nr[4]:nr[4]+nr[5]]
    result = {}
    for index, row in enumerate(sections):
        need(row[0] < len(names), 'section-name bounds')
        end = names.find(b'\0',row[0]); need(end >= row[0], 'terminated section name')
        name = names[row[0]:end].decode('ascii')
        need(name not in result, 'duplicate section name')
        need(row[1] == 8 or row[4]+row[5] <= len(raw), 'section data bounds')
        result[name] = dict(index=index,row=row,address=row[3],data=raw[row[4]:row[4]+row[5]])
    return header, result


def sym_exports(sections, name):
    row = sections[name]['row']; data=sections[name]['data']
    strings = next(v['data'] for v in sections.values() if v['index']==row[6])
    need(row[9] == 24 and len(data)%24 == 0, 'symbol record geometry')
    result={}
    for offset in range(0,len(data),24):
        n,info,other,section,value,size=struct.unpack_from('<IBBHQQ',data,offset)
        if info>>4 == 0:
            continue
        need(info>>4 == 1 and section != 0 and other == 0, 'defined global no weak/undefined')
        end=strings.find(b'\0',n);need(0<=n<=end<len(strings),'symbol string')
        text=strings[n:end].decode('ascii');need(text not in result,'duplicate export')
        result[text]=dict(info=info,other=other,section=section,value=value,size=size)
    return result


def raw_target(address, raw):
    if len(raw)==5 and raw[0] in (0xe8,0xe9):
        return address+5+int.from_bytes(raw[1:],'little',signed=True)
    if len(raw)==2 and (raw[0]==0xeb or 0x70<=raw[0]<=0x7f):
        return address+2+int.from_bytes(raw[1:],'little',signed=True)
    if len(raw)==6 and raw[0]==0x0f and 0x80<=raw[1]<=0x8f:
        return address+6+int.from_bytes(raw[2:],'little',signed=True)
    return None


def main():
    cache = {}
    def read(path, expected=None):
        path=Path(path).absolute()
        need(not path.is_symlink() and stat.S_ISREG(path.stat().st_mode), 'regular original input')
        raw=path.read_bytes()
        if path in cache: need(cache[path]==raw,'input changed during review')
        cache[path]=raw
        if expected is not None: need(identity(raw)==projection(expected),'full original identity: '+str(path))
        if path in PINS: need(identity(raw)['git_blob']==PINS[path],'fixed original pin: '+str(path))
        return raw
    report_raw=read(STACK/'report.json'); report=parse_json(report_raw)
    observation_raw=read(OBS/'report.json'); observation=parse_json(observation_raw)
    graph_raw=read(GRAPH/'report.json'); graph=parse_json(graph_raw)
    need(report['schema']=='heptakernel.brk-mlock-component-stack.v1' and report['status']=='PASS','original stack receipt')
    need(observation['status']=='PASS' and observation['readonly_objdump_process_starts']==1,'original observation')
    need(graph['status']=='PASS' and graph['candidate_object_count']==96 and graph['unique_exports']==107 and
         graph['import_record_count']==93 and graph['actual_external_CALL_relocations']==130,'original graph counts')
    ledger=report['input_and_saved_output_identities']
    need(len(ledger)==report['files_reread']==121 and report['all_files_reread'] is True,'original complete ledger')
    for name, row in ledger.items():
        need(row['path']==name,'ledger path'); read(name,row)
    for path in PINS: read(path)
    need(set(p.relative_to(STACK).as_posix() for p in STACK.rglob('*') if p.is_file()) ==
         {'report.json','decoded-instructions.jsonl'}, 'exact stack output inventory')
    need(set(p.relative_to(OBS).as_posix() for p in OBS.rglob('*') if p.is_file()) ==
         {'report.json','objdump.stdout','objdump.stderr','inputs/analysis.elf','inputs/observer.py','inputs/objdump'},
         'exact observation output inventory')
    source_review=parse_json(cache[WORK/'brk-mlock-stack-independent-review/review.json'])
    need(source_review['status']=='STATIC_SOURCE_REVIEW_PASS','fixed earlier source review')
    image_raw=read(GRAPH/'analysis.elf', graph['image'])
    need(read(OBS/'inputs/analysis.elf')==image_raw,'exact observed analysis image')
    header, image=elf(image_raw)
    need(header[1]==3 and header[4]==0,'static ET_DYN entry zero')
    text=image['.text']['data']; base=image['.text']['address']
    need(base==8192 and len(text)==2489227,'original complete text')
    binding=report['independent_link_readback']
    need(binding['whole_image']==identity(image_raw) and binding['whole_text']==identity(text),'full image/text receipt')
    for field in ('bound_object_texts','bound_CALL_relocations','bound_metadata_sections'):
        need(binding[field]==graph[field],'original link receipt field '+field)
    spans=binding['bound_object_texts']; need(len(spans)==96,'object text intervals')
    starts=[r['base'] for r in spans]
    need(starts==sorted(set(starts)),'ordered disjoint text intervals')
    def owner(address):
        i=bisect.bisect_right(starts,address)-1
        return spans[i] if i>=0 and address<spans[i]['end'] else None
    object_rows={r['label']:r for r in graph['candidate_objects']}
    need(len(object_rows)==96,'unique object labels')
    metadata={key:bytearray() for key in binding['bound_metadata_sections']}
    export_addresses={}; actual_relocs=[]
    for span in spans:
        label=span['label']; row=object_rows[label]
        raw=read(GRAPH/'objects'/(label+'.o'),row['identity']); objhead,obj=elf(raw)
        need(objhead[1]==1 and objhead[4]==0,'original ET_REL object')
        old=obj['.text']['data']; new=bytearray(old)
        need(identity(old)==span['original_text']==row['text'],'complete original object text')
        for rel in row['metadata']['relocations']:
            offset=rel['offset']; need(offset>=1 and old[offset-1]==0xe8 and rel['addend']==-4,'CALL relocation source bytes')
            matching=[x for x in binding['bound_CALL_relocations'] if x['caller']==label and x['operand_address']==span['base']+offset]
            need(len(matching)==1,'unique original relocation binding'); edge=matching[0]
            need(edge['name']==rel['name'] and edge['before_hex']==old[offset:offset+4].hex(),'original relocation identity')
            new[offset:offset+4]=(edge['target']-(edge['operand_address']+4)).to_bytes(4,'little',signed=True)
            need(edge['after_hex']==new[offset:offset+4].hex(),'complete resolved displacement')
            actual_relocs.append(edge)
        linked=text[span['base']-base:span['end']-base]
        need(span['end']-span['base']==len(old) and bytes(new)==linked and identity(linked)==span['linked_text'],
             'whole linked text except exact declared CALL operands')
        section=row['metadata']['section']
        if section is None:
            need(not any(name.startswith('.hia.') for name in obj), 'no metadata section on original unannotated terminal')
        else:
            metadata[section]+=obj[section]['data']
        for name, symbol in row['exports'].items():
            need(name not in export_addresses,'unique original export')
            export_addresses[name]=(span['base']+symbol['value'],symbol['size'])
    need(len(actual_relocs)==130 and len(export_addresses)==107,'all original typed export and relocation bindings')
    for name, content in metadata.items():
        need(bytes(content)==image[name]['data'] and identity(content)==binding['bound_metadata_sections'][name],
             'whole metadata concatenation '+name)
    for table in ('.symtab','.dynsym'):
        exports=sym_exports(image,table)
        need(set(exports)==set(export_addresses),'complete linked symbol inventory')
        for name,(address,size) in export_addresses.items():
            sym=exports[name];need(sym['value']==address and sym['size']==size and sym['info']==18 and
                 sym['section']==image['.text']['index'],'both linked symbol tables exact')
    need(binding['entry_addresses']=={name:export_addresses[name][0] for name in ROOT_EXPECTATIONS},'all three original roots')
    for field,key,path in [('image','image',OBS/'inputs/analysis.elf'),('objdump','tool',OBS/'inputs/objdump'),
                           ('observer','observer',OBS/'inputs/observer.py')]:
        need(identity(read(path))==observation[field]==observation['snapshots'][key],'observation input '+field)
    need(read(OBS/'inputs/observer.py')==read(WORK/'brk-mlock-stack-work/tools/inspect_disk_init_brk_mlock_text.py'), 'original observer snapshot')
    expected_argv=['/usr/bin/x86_64-linux-gnu-objdump','-d','-z','-w','-M','intel','--insn-width=16','--section=.text',str(OBS/'inputs/analysis.elf')]
    need(observation['command']==dict(argv=expected_argv,environment={'LC_ALL':'C','PATH':''},exit_code=0,timeout_seconds=60),
         'one retained fixed command')
    stdout=read(OBS/'objdump.stdout',observation['stdout']); need(not read(OBS/'objdump.stderr',observation['stderr']),'original empty stderr')
    stack=report['stack']; functions={r['start']:r for r in stack['functions']}
    need(len(functions)==213 and len(stack['roots'])==3,'actual function and root count')
    union=set(); expected_owner={}
    for f in functions.values():
        need(f['mode']=='native' and f['cfg_addresses']==sorted(set(f['cfg_addresses'])),'native CFG receipt')
        for a in f['cfg_addresses']:
            need(a not in expected_owner,'nonoverlapping function CFGs'); expected_owner[a]=f['start']
        union.update(f['cfg_addresses'])
    need(len(union)==66365,'all analyzed instruction identities')
    selected={}; addresses=set(); calls={}; branches={}; outside=[]; padding=[]; counts=Counter()
    transcript=read(STACK/'decoded-instructions.jsonl',report['disassembly']['decoded_transcript'])
    transcript_lines=io.BytesIO(transcript)
    cursor=base
    for line in io.BytesIO(stdout):
        columns=line.rstrip(b'\n').split(b'\t')
        if len(columns)<3 or not re.fullmatch(rb'\s*[0-9a-f]+:',columns[0]):
            continue
        address=int(columns[0].strip()[:-1],16); octets=bytes.fromhex(columns[1].decode('ascii'))
        rendered=b'\t'.join(columns[2:]).split(b'#',1)[0].strip().decode('ascii'); words=rendered.split(None,1)
        need(words and 0<len(octets)<=15 and address==cursor and text[address-base:address-base+len(octets)]==octets,'whole disassembly bytes')
        operation=words[0]; operands=words[1] if len(words)>1 else ''
        row=dict(address=address,operands=operands,operation=operation,raw_hex=octets.hex())
        encoded=(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode()
        need(transcript_lines.readline()==encoded,'complete saved decoded record equals original observed row')
        cursor+=len(octets);addresses.add(address);counts[operation]+=1
        parent=owner(address)
        if parent is None:
            need(operation in ('nop','cs','xchg','data16'),'linker padding');padding.append(address)
        else:
            need(cursor<=parent['end'],'instruction stays within original text')
            if operation=='call' or operation.startswith('j'):
                target=raw_target(address,octets)
                if target is None:
                    outside.append(address)
                else:
                    need(int(operands.split(None,1)[0],16)==target,'raw relative target matches saved rendering')
                    (calls if operation=='call' else branches)[address]=target
        if address in union:
            selected[address]=(octets,operation,operands,cursor)
    need(not transcript_lines.read() and cursor==base+len(text),'complete transcript and image text endpoint')
    need(len(addresses)==387558 and dict(sorted(counts.items()))==report['disassembly']['decoded_mnemonics'], 'all decoded records and mnemonic counts')
    need(len(calls)==7406 and len(branches)==13276 and len(padding)==116 and len(outside)==2,'all image control and padding inventory')
    for address,target in {**calls,**branches}.items():
        need(target in addresses and owner(target) is not None,'direct target points to original instruction')
        if address in branches: need(owner(address)==owner(target),'branch remains within original object')
    need(set(outside)=={x['address'] for x in stack['decoded_other_control_operations_outside_analyzed_closure']} and not (set(outside)&union),
         'unsupported architectural indirect calls outside all roots')
    for rel in binding['bound_CALL_relocations']:
        need(calls[rel['operand_address']-1]==rel['target'],'all 130 external CALL encodings')
    frame_sizes={}; call_count=0; trap_addresses=set(); local_rows=[]
    for start,f in functions.items():
        first,second,third=(selected[start],selected[start+1],selected[start+4])
        need(first[:3]==(b'\x55','push','rbp') and second[:3]==(b'\x48\x89\xe5','mov','rbp,rsp'),'canonical function frame entry')
        allocation=0; prologue_subtractions={}; cursor=start+4
        while cursor in selected:
            raw,op,args,following=selected[cursor]
            if op!='sub' or not args.startswith('rsp,'):
                break
            need(raw[:3]==b'\x48\x81\xec' and len(raw)==7, 'original immediate local frame chunk')
            chunk=int.from_bytes(raw[3:],'little',signed=True)
            need(0<=chunk<=4096 and args=='rsp,'+hex(chunk),'raw local frame chunk bytes')
            prologue_subtractions[cursor]=chunk;allocation+=chunk
            # The original producer splits larger frames into page chunks. Its
            # intervening load is bound as bytes; no memory-safety claim follows.
            probe=selected.get(following)
            if probe is not None and probe[:3]==(b'\x48\x8b\x04\x24','mov','rax,QWORD PTR [rsp]'):
                cursor=probe[3]
            else:
                cursor=following
        need(prologue_subtractions and allocation<=262144,'complete straight-line original local frame')
        frame_sizes[start]=allocation+8
        todo=[(start,0,None)]; seen=set(); states={}; actual_calls=[]; returns=0; traps=[]; maximum_local=0
        calls_by_address={c['address']:c for c in f['calls']}
        need(len(calls_by_address)==len(f['calls']),'unique call receipt sites')
        while todo:
            address,debt,bp=todo.pop()
            if address in seen:
                need(states[address]==(debt,bp),'saved CFG has consistent arithmetic stack merge')
                continue
            need(address in selected and expected_owner[address]==start and owner(address)==owner(start),'complete direct CFG ownership')
            seen.add(address);states[address]=(debt,bp); raw,op,args,following=selected[address]
            if op=='ret':
                need(raw==b'\xc3' and debt==0 and bp is None,'plain balanced RET');returns+=1;continue
            if op=='ud2':
                need(raw==b'\x0f\x0b','UD2 terminal');traps.append(address);continue
            if op=='call':
                need(address in calls and calls[address] in functions,'every reached direct callee')
                actual_calls.append((address,calls[address]))
                need(calls_by_address[address]['caller_debt']==debt and (8-debt)%16==0,
                     'saved caller debt equals propagated integer debt and is call aligned')
            elif op.startswith('j'):
                need(address in branches,'supported relative branch')
                todo.append((branches[address],debt,bp))
                if op=='jmp': continue
            if op in ('push','pop'):
                low=0x50 if op=='push' else 0x58
                need((len(raw)==1 and low<=raw[0]<low+8) or
                     (len(raw)==2 and raw[0]==0x41 and low<=raw[1]<low+8),'raw 64-bit register stack operation')
                if args=='rbp':need(op=='push' and address==start and bp is None,'only original saved frame pointer')
                need(args!='r12','no unmodeled native r12 stack operation')
                debt+=8 if op=='push' else -8
            elif op=='pushf':
                need(raw==b'\x9c','raw 64-bit flags push');debt+=8
            elif op=='popf':
                raise ValueError('unadmitted flags restore')
            elif op=='leave':
                need(raw==b'\xc9' and bp==8,'canonical frame release');debt=0;bp=None
            destination=args.split(',',1)[0]
            if op not in ('cmp','test','out','lidt','ltr','nop'):
                if destination in ('rsp','esp','sp','spl'):
                    need(address in prologue_subtractions and op=='sub','no RSP writes outside original frame chunks')
                    debt+=prologue_subtractions[address]
                if destination in ('rbp','ebp','bp','bpl') and op!='push':
                    need(address==start+1 and raw==b'\x48\x89\xe5','no additional RBP writes')
                    need(debt==8 and bp is None,'original frame pointer arithmetic');bp=8
            need(0<=debt<=262144 and (bp is None or debt>=bp),'bounded nonnegative saved stack arithmetic')
            maximum_local=max(maximum_local,debt)
            todo.append((following,debt,bp))
        need(seen==set(f['cfg_addresses']) and len(seen)==f['instructions'] and returns==f['return_sites'],'full function CFG and returns')
        need(sum(len(selected[a][0]) for a in seen)==f['instruction_bytes'],'function instruction bytes')
        need(sorted(actual_calls)==sorted((c['address'],c['target']) for c in f['calls']),'all function calls exact')
        for c in f['calls']:
            need(c['caller_debt']==states[c['address']][0] and c['caller_debt']%16==8,'call debt equals original CFG arithmetic')
            need(c['bound']==c['caller_debt']+8+functions[c['target']]['bytes'],'all caller debt + CALL8 + child equations')
        expected_bound=max([maximum_local]+[c['bound'] for c in f['calls']])
        frame_sizes[start]=maximum_local
        need(f['bytes']==expected_bound,'transitive bound is exact maximum of frame and child calls')
        need(f['object']==owner(start)['label'] and f['object_offset']==start-owner(start)['base'],'original function address label')
        trap_addresses.update(traps);call_count+=len(actual_calls)
        local_rows.append(dict(start=start,frame_bytes=allocation,frame_debt=allocation+8,maximum_local_debt=maximum_local,bound=expected_bound,
            prologue_allocation_chunks=prologue_subtractions,calls=len(actual_calls),returns=returns))
    need(call_count==1233 and len(trap_addresses)==419,'full reached calls/traps')
    need(sorted(trap_addresses)==[x['address'] for x in stack['trap_boundaries']],'exact original UD2 receipt set')
    for row in stack['trap_boundaries']:
        need(row['function']==expected_owner[row['address']] and row['raw_hex']=='0f0b' and row['executed'] is False,'trap ownership before exception entry')
    def closure(start):
        seen=set();active=set()
        def visit(s):
            need(s not in active,'acyclic calls')
            if s in seen:return
            active.add(s)
            for c in functions[s]['calls']:visit(c['target'])
            active.remove(s);seen.add(s)
        visit(start);return seen
    roots=[]
    for r in stack['roots']:
        start=r['entry_address']; cf=closure(start); reached=set().union(*(set(functions[s]['cfg_addresses']) for s in cf))
        need(sorted(cf)==r['function_entries'] and len(cf)==r['reachable_functions'] and len(reached)==r['reachable_instructions'],'full root closure')
        count=sum(len(functions[s]['calls']) for s in cf);need(count==r['direct_call_sites'],'root calls')
        need(sorted(reached&trap_addresses)==r['trap_boundaries'],'root traps')
        bound=functions[start]['bytes'];inclusive=bound+8;required=3*inclusive+4096
        need((bound,inclusive,required,len(cf),len(reached),count)==ROOT_EXPECTATIONS[r['export']],'three exact root results')
        need(r['component_bound_bytes']==bound and r['incoming_call_return_address_bytes']==8 and
             r['incoming_call_inclusive_bytes']==inclusive and r['required_standalone_capacity_bytes']==required and
             r['minimum_capacity_multiple']==3 and r['additional_reserve_bytes']==4096,'original capacity arithmetic')
        chain=[x['address'] for x in r['longest_chain']];need(chain==functions[start]['chain'] and chain[0]==start,'original maximum chain')
        for a,b in zip(chain,chain[1:]):need(any(c['target']==b and c['bound']==functions[a]['bytes'] for c in functions[a]['calls']),'maximal chain edge')
        need(functions[chain[-1]]['bytes']==frame_sizes[chain[-1]],'chain ends at maximum local debt')
        for c in r['capacities']:
            need(c['bytes']=={'boot':65536,'syscall':262144}[c['name']] and
                 c['component_only_margin_bytes']==c['bytes']-required and
                 c['component_only_policy_fits']==(required<=c['bytes']) and c['full_runtime_qualified'] is False,'standalone capacity result')
        need(r['actual_external_caller_debt_included'] is False and r['exceptions_and_interrupts_included'] is False,'caller and exception boundary')
        roots.append({k:v for k,v in r.items() if k not in ('function_entries','trap_boundaries','longest_chain')})
    provenance=report['original_analyzer']; original_raw=read(provenance['original_source']['path'],provenance['original_source'])
    original_ast=ast.parse(original_raw); names=set(provenance['selected_definitions'])|set(provenance['selected_constants'])
    selected_ast=[]; records=[]
    for n in original_ast.body:
        name=None
        if isinstance(n,(ast.FunctionDef,ast.ClassDef)):name=n.name
        elif isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name):name=n.targets[0].id
        elif isinstance(n,ast.ImportFrom) and n.module=='__future__':name='__future__.annotations'
        if name not in names|{'__future__.annotations'}:continue
        selected_ast.append(n);records.append(dict(name=name,source_line=n.lineno,source_end_line=n.end_lineno,
            unchanged_AST_sha256=hashlib.sha256(ast.dump(n,include_attributes=False).encode()).hexdigest()))
    need(records==provenance['selected_nodes'] and len(records)==17,'all original 17 AST node identities')
    subset=ast.Module(body=selected_ast,type_ignores=[]); dump=ast.dump(subset,include_attributes=False)
    need(hashlib.sha256(dump.encode()).hexdigest()==provenance['complete_selected_AST_sha256'],'complete same-byte AST fingerprint')
    symbols=symtable.symtable(ast.unparse(subset),'<readonly-audit>','exec'); used=set()
    def symbols_visit(table):
        used.update(x.get_name() for x in table.get_symbols() if x.is_referenced() and x.is_global())
        for child in table.get_children():symbols_visit(child)
    symbols_visit(symbols)
    need(sorted(used)==provenance['referenced_globals'] and sorted(used-names)==provenance['external_globals'],'selected AST dependency closure')
    need(provenance['selected_future_directives']==['annotations'] and provenance['analysis_source_bytecode_cache_lookup'] is False and
         provenance['analyzer_source_changed'] is False and provenance['instruction_allowlist_changed'] is False,'original analysis source scope')
    for key in ('compiler_invocations','linker_invocations','subject_entries','provider_entries','native_libraries_loaded','guest_executions','source_interpreter_entries'):
        need(report[key]==0 and observation[key]==0,'original no-subject boundary')
    for key in ('whole_boot_stack_qualified','whole_syscall_stack_qualified','actual_assembly_caller_debt_included',
                'irq_stack_qualified','fault_entry_stack_included','memory_safety_qualified','runtime_activation'):
        need(report[key] is False,'original unqualified larger scope')
    need(report['full_linux_acceptance']=='HOLD','original full Linux HOLD')
    for path,raw in cache.items():need(path.read_bytes()==raw,'final complete byte readback: '+str(path))
    result=dict(schema='heptakernel.brk-mlock-stack-independent-actual-review.v1',status='PASS',blocking_findings=[],
        original_stack_receipt=identity(report_raw),original_objdump_receipt=identity(observation_raw),
        original_graph_receipt=identity(graph_raw),whole_image=identity(image_raw),whole_text=identity(text),
        full_original_readback_paths=len(cache),readback_inputs={str(p):identity(b) for p,b in sorted(cache.items())},
        complete_decoded_transcript_byte_projection_verified=True,decoded_instructions=387558,
        whole_text_bytes=2489227,original_objects=96,public_exports=107,typed_import_records=93,external_CALLs=130,
        analyzed_functions=213,analyzed_instructions=66365,reached_CALLs=1233,trap_boundaries=419,
        full_image_direct_CALLs=7406,full_image_direct_branches=13276,linker_padding_instructions=116,
        retained_indirect_controls_outside_three_roots=2,unanalysed_decoded_instructions=321193,
        every_reached_CALL_bound_equation_verified=True,all_declared_local_frames_checked_from_raw_prologues=True,
        every_reported_function_bound_recomputed=True,all_root_CFGs_and_call_closures_reconstructed=True,
        original_selected_AST_nodes_verified=17,original_AST_not_compiled_or_executed_by_this_review=True,
        component_results=roots,local_frames=local_rows,
        composed_boot_policy_fits=False,composed_boot_capacity_shortfall_bytes=16896,
        composed_syscall_component_margin_bytes=179712,
        reviewer_execution=dict(project_imports=0,Analyzer_calls=0,objdump_calls=0,compiler_calls=0,linker_calls=0,
            source_model_calls=0,subject_calls=0,provider_calls=0,library_loads=0,guest_calls=0,ref_updates=0),
        retained_execution=dict(objdump_calls=1,original_Analyzer_analysis_run=1),
        claims=dict(component_only=True,actual_assembly_caller_debt_included=False,interrupt_nesting_included=False,
            full_machine_value_semantics_proved=False,memory_safety_qualified=False,whole_boot_stack_qualified=False,
            whole_syscall_stack_qualified=False,runtime_activation=False,full_linux_acceptance='HOLD'),
        method='Read existing raw reports, ELF bytes and complete saved disassembly. Independently recompute original relative targets, bounded CFG sets, fixed local frame sizes, recorded-call sums and capacity arithmetic. Ordinary mnemonic rendering remains attributed to the single retained objdump. No original candidate, Analyzer or external tool was rerun.')
    raw=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode(); target=OUT/'independent-review.json'
    try:
        with target.open('xb') as handle:need(handle.write(raw)==len(raw),'complete audit receipt write')
        target.chmod(0o600);need(target.read_bytes()==raw,'complete audit receipt readback')
    except BaseException:
        target.unlink(missing_ok=True);raise
    print(json.dumps(dict(status='PASS',review=identity(raw),readback_paths=len(cache),roots=[
        dict(export=x['export'],incoming=x['incoming_call_inclusive_bytes'],required=x['required_standalone_capacity_bytes']) for x in roots],
        new_objdump_Analyzer_compiler_linker_subject_calls=0),sort_keys=True))


if __name__ == '__main__':
    main()
