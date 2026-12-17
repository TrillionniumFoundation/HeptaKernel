#!/usr/bin/env python3
"""Independent read-only AST/ELF data review; no candidate imports or child processes."""
from pathlib import Path
import ast
import hashlib
import json
import struct

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
HERE = ROOT / 'brk-mlock-analysis-seal'
READS = {}
PROFILES = {'.hia.abi': (b'HIALVW01', 1), '.hia.vabi': (b'HIAVMW01', 3), '.hia.uabi': (b'HIAUVW01', 4), '.hia.aabi': (b'HIAACW01', 5)}

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def read(path, sha256=None):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), 'regular source: ' + str(path))
    raw = path.read_bytes()
    need(sha256 is None or hashlib.sha256(raw).hexdigest() == sha256, 'source identity: ' + str(path))
    old = READS.setdefault(str(path), raw)
    need(old == raw, 'stable source bytes')
    return raw

def data_object(raw):
    need(raw[:16] == b'\x7fELF\x02\x01\x01' + bytes(9), 'ELF64 little endian')
    hdr = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    need(hdr[1:6] == (1, 62, 1, 0, 0) and hdr[7:12] == (0, 64, 0, 0, 64), 'relocatable object header')
    need(hdr[12] in (6, 8) and hdr[6] + hdr[12] * 64 == len(raw), 'complete section table')
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, hdr[6] + i * 64) for i in range(hdr[12])]
    strings = raw[rows[hdr[13]][4]:rows[hdr[13]][4] + rows[hdr[13]][5]]
    sections = {}
    for i, row in enumerate(rows):
        need(row[4] + row[5] <= len(raw), 'bounded section')
        name = strings[row[0]:].split(b'\0', 1)[0].decode('ascii')
        need(name not in sections, 'unique section name')
        sections[name] = (i, row, raw[row[4]:row[4] + row[5]])
    need(sections['.text'][1][2] == 6, 'original text flags')
    text = sections['.text'][2]
    sym = sections['.symtab']
    sr = rows[sym[1][6]]
    names = raw[sr[4]:sr[4] + sr[5]]
    records, symbols = [], {}
    need(sym[1][5] % 24 == 0 and sym[1][9] == 24, 'complete symbol table')
    for offset in range(0, len(sym[2]), 24):
        n, info, other, section, value, size = struct.unpack_from('<IBBHQQ', sym[2], offset)
        name = names[n:].split(b'\0', 1)[0].decode('ascii')
        row = dict(name=name, info=info, other=other, section=section, value=value, size=size)
        records.append(row)
        if name:
            need(name not in symbols, 'unique named symbol')
            symbols[name] = row
    exports = {name: row for name, row in symbols.items() if row['section'] != 0 and row['info'] >> 4 == 1}
    need(exports and all(s['section'] == 1 and s['info'] == 18 for s in exports.values()), 'global function definitions')
    rels = []
    for name, (index, row, content) in sections.items():
        if row[1] not in (4, 9):
            continue
        need(name == '.rela.text' and row[1] == 4 and row[9] == 24 and row[5] % 24 == 0, 'only complete RELA.text')
        need(row[6] == sections['.symtab'][0] and row[7] == sections['.text'][0], 'relocation tables')
        for at in range(0, len(content), 24):
            offset, info, addend = struct.unpack_from('<QQq', content, at)
            index, kind = info >> 32, info & 0xffffffff
            need(0 < index < len(records) and kind == 4 and addend == -4, 'PLT32 external CALL')
            symbol = records[index]
            need(symbol['section'] == symbol['value'] == symbol['size'] == 0 and symbol['info'] == 18, 'undefined imported function')
            need(0 < offset <= len(text) - 4 and text[offset - 1] == 232 and text[offset:offset + 4] == bytes(4), 'zero CALL operand')
            rels.append({'offset': offset, 'name': symbol['name'], 'addend': addend})
    need(len({x['offset'] for x in rels}) == len(rels), 'unique relocation operands')
    meta_names = [x for x in sections if x.startswith('.hia.')]
    need(len(meta_names) <= 1 and all(x in PROFILES for x in meta_names), 'fixed profiles')
    imported, exported = {}, {}
    if meta_names:
        name = meta_names[0]
        content = sections[name][2]
        magic, contract = PROFILES[name]
        need(content[:8] == magic and len(content) >= 32, 'fixed metadata magic')
        version, count, stride = struct.unpack_from('<3Q', content, 8)
        need(version == 1 and stride == 320 and len(content) == 32 + count * stride, 'complete metadata extent')
        for i in range(count):
            at = 32 + i * 320
            kind, length, arity, result, effects = struct.unpack_from('<5Q', content, at)
            params = list(struct.unpack_from('<16Q', content, at + 40))
            index, calls, tag = struct.unpack_from('<3Q', content, at + 296)
            need(kind in (1, 2) and 0 < length < 128 and arity <= 16 and tag == contract, 'metadata record shape')
            need(params[arity:] == [0] * (16 - arity) and set(params[:arity]) <= {1,6,7} and result in (1,3) and effects in (10,14,30), 'metadata types')
            need(sum(2 if p in (6,7) else 1 for p in params[:arity]) <= 6, 'six register words')
            symbol_name = content[at+168:at+168+length].decode('ascii')
            need(content[at+168+length:at+296] == bytes(128-length), 'metadata name padding')
            need(2 <= index < len(records), 'symbol index')
            symbol = records[index]
            need(symbol['name'] == symbol_name and symbol['info'] == 18 and symbol['other'] == 0, 'metadata symbol binding')
            need(symbol_name not in imported and symbol_name not in exported, 'unique metadata names')
            if kind == 1:
                need(symbol['section'] == symbol['value'] == symbol['size'] == 0 and calls == sum(x['name'] == symbol_name for x in rels), 'all imported calls')
            else:
                need(symbol['section'] == sections['.text'][0] and calls == 0 and 0 < symbol['size'] <= len(text)-symbol['value'], 'export extent')
            (imported if kind == 1 else exported)[symbol_name] = {'parameters':params[:arity], 'result':result, 'effects':effects, 'calls':calls, 'contract':tag, 'symbol':index}
        need(set(imported) == {k for k,v in symbols.items() if v['section'] == 0}, 'full undefined metadata set')
        need(set(exported) == set(exports), 'full export metadata set')
    else:
        need(not rels and not any(x['section'] == 0 for x in symbols.values()), 'terminal object has no imports')
    return {'identity':identity(raw), 'text':identity(text), 'exports':exports, 'metadata':{'section':meta_names[0] if meta_names else None,'imports':imported,'exports':exported,'relocations':rels}}


def linked_image(raw):
    h=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
    need(h[0]==b'\x7fELF\x02\x01\x01'+bytes(9) and h[1:5]==(3,62,1,0),'analysis ET_DYN entry zero')
    need(h[8]==64 and h[9]==56 and h[11]==64 and h[6]+h[12]*64==len(raw),'complete image tables')
    rows=[struct.unpack_from('<IIQQQQIIQQ',raw,h[6]+i*64) for i in range(h[12])]
    names=raw[rows[h[13]][4]:rows[h[13]][4]+rows[h[13]][5]]
    sections={}
    for index,row in enumerate(rows):
        need(row[4]+row[5]<=len(raw),'linked section bounds')
        name=names[row[0]:].split(b'\0',1)[0].decode('ascii')
        need(name not in sections,'unique linked section name')
        sections[name]={'index':index,'type':row[1],'flags':row[2],'address':row[3],'offset':row[4],'size':row[5],'link':row[6],'info':row[7],'alignment':row[8],'stride':row[9],'data':raw[row[4]:row[4]+row[5]]}
    tables={}
    for name in ('.symtab','.dynsym'):
        table=sections[name];stringrow=rows[table['link']]
        strings=raw[stringrow[4]:stringrow[4]+stringrow[5]]
        need(table['stride']==24 and table['size']%24==0,'complete linked symbol table')
        records={}
        for at in range(0,table['size'],24):
            n,info,other,section,value,size=struct.unpack_from('<IBBHQQ',table['data'],at)
            symbol=strings[n:].split(b'\0',1)[0].decode('ascii')
            if symbol:
                need(symbol not in records,'unique linked symbol')
                records[symbol]={'name':symbol,'info':info,'other':other,'section':section,'value':value,'size':size}
        tables[name]=records
    programs=[struct.unpack_from('<IIQQQQQQ',raw,h[5]+i*h[9]) for i in range(h[10])]
    need(all(p[2]+p[5]<=len(raw) for p in programs),'program file ranges')
    stacks=[p for p in programs if p[0]==0x6474e551]
    need(len(stacks)==1 and stacks[0][1]&1==0,'NX GNU stack')
    need(not any(p[0]==3 for p in programs),'no interpreter segment')
    need(not any(s['type'] in (4,9) and s['size'] for s in sections.values()),'no unresolved relocations')
    need(not any(s['type'] in (14,15,16) and s['size'] for s in sections.values()),'no initialization arrays')
    dynamic=[struct.unpack_from('<qQ',sections['.dynamic']['data'],i) for i in range(0,sections['.dynamic']['size'],16)]
    need(not any(tag in (1,7,8,9,12,13,17,18,19,23,25,26,27,28,32,33) and value for tag,value in dynamic),'no needed-library, relocation or entry hook dynamic tags')
    return h,sections,tables,programs,dynamic

def main():
    output=ROOT/'brk-mlock-analysis-01'
    raw_report=read(output/'report.json','f1efe0450d0ff249ac4dfca9f58602a7a0938c73cfdcddbba8c654690895bf71')
    report=json.loads(raw_report)
    need(report['status']=='PASS' and report['schema']=='heptakernel.brk-mlock-analysis-graph.v1','actual raw report status')
    need((report['candidate_object_count'],report['retained_prior_objects'],report['unique_exports'],report['import_record_count'],report['actual_external_CALL_relocations'],report['actual_static_linker_calls'])==(96,93,107,93,130,1),'actual graph receipt counts')
    for key in ('compiler_calls','subject_entries','provider_entries','native_prelink_entries','native_libraries_loaded','guest_executions'):
        need(report[key]==0,'zero execution scope '+key)
    for key in ('assembly_object_included','whole_assembly_callsite_binding','current_task_authority_qualified','physical_transactions_qualified','full_integrated_stack_proved','runtime_activation','original_profile_gates_changed','linker_padding_instruction_semantics_checked'):
        need(report[key] is False,'conditional scope '+key)
    need(report['full_linux_acceptance']=='HOLD','acceptance boundary')
    need(len(report['original_inputs'])==106 and len(report['original_snapshots'])==10 and len(report['artifacts'])==109,'complete original ledger sizes')
    for path,expected in report['original_inputs'].items():
        need(identity(read(path))==expected,'actual original input '+path)
    for path,expected in report['original_snapshots'].items():
        need(identity(read(path))==expected,'actual original snapshot '+path)
    found={p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file()}
    need(found==set(report['artifacts'])|{'report.json'},'complete current output directory')
    for name,expected in report['artifacts'].items():
        path=output/name
        need(identity(read(path))=={k:expected[k] for k in ('bytes','sha256','git_blob')},'artifact raw identity '+name)
        need(path.stat().st_mode&0o777==expected['mode']==0o600,'nonexecutable artifact mode '+name)
    need((output/'report.json').stat().st_mode&0o777==0o600,'original report mode')
    preflight=read(ROOT/'brk-mlock-analysis-independent-review/review.json','59f90a428deba13a5afb99817b960276b3ce9e59f7f0c69476e555b176a10a96')
    preflight_script=read(ROOT/'brk-mlock-analysis-independent-review/review_adapter.py','98a889be4c3788f3dba22ecadc97634159971dab5281da1cf83f2a9212445991')
    preflight_delivery=read(ROOT/'brk-mlock-analysis-independent-review/delivery.json','f69e7e4f176d9ca9ca6d1672bc15cebd696f02a0b730eb88df6acbef513c910f')
    preflight_obj=json.loads(preflight)
    need(preflight_obj['status']=='STATIC_SOURCE_AND_ORIGINAL_INPUT_GRAPH_PASS' and preflight_obj['blocking_findings']==[],'prior source review')
    need(identity(read(output/'inputs/adapter.py'))==preflight_obj['adapter'],'exact reviewed adapter was run')
    old=json.loads(read(output/'inputs/base-graph-report.json'))
    old_objects={r['label']:r for r in old['candidate_objects']}
    rows=report['candidate_objects'];objects={};raws={};parsed_sections={}
    need(len(rows)==96 and len({r['label'] for r in rows})==96,'complete object label set')
    def sections_only(raw):
        h=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
        sh=[struct.unpack_from('<IIQQQQIIQQ',raw,h[6]+i*64) for i in range(h[12])]
        ns=raw[sh[h[13]][4]:sh[h[13]][4]+sh[h[13]][5]]
        return {ns[x[0]:].split(b'\0',1)[0].decode():raw[x[4]:x[4]+x[5]] for x in sh}
    for row in rows:
        label=row['label'];raw=read(output/'objects'/(label+'.o'))
        independent=data_object(raw)
        need(all(independent[k]==row[k] for k in independent),'actual object graph row '+label)
        objects[label]=independent;raws[label]=raw;parsed_sections[label]=sections_only(raw)
        if label in old_objects:
            need(all(independent[k]==old_objects[label][k] for k in independent),'retained object exact '+label)
        else:
            need(independent==preflight_obj['new_objects'][label],'new object identical to reviewed original '+label)
    need(len(set(objects)&set(old_objects))==93 and set(old_objects)-set(objects)=={'brk-data-vm-frame'},'exact one retirement')
    retired=read(output/'inputs/retired-vm-object.o')
    need(identity(retired)==old_objects['brk-data-vm-frame']['identity']==report['retired_objects'][0]['identity'],'retired bytes retained')
    need(set(objects)-set(old_objects)=={'brk-mlock-vm-frame','brk-mlock-admission','linux-may-expand-vm'},'three selected new objects')
    need(len(report['commands'])==1,'one actual command')
    command=report['commands'][0]
    argv=['/usr/bin/x86_64-linux-gnu-ld.bfd','-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-e','0','-o',str(output/'analysis.elf')]+[str(output/'objects'/(r['label']+'.o')) for r in rows]
    need(command['argv']==argv and command['cwd']==str(output) and command['environment']=={'PATH':'','LC_ALL':'C'} and command['timeout_seconds']==60 and command['started'] is True and command['exit_code']==0,'exact original static-link command')
    for stream in ('stdout','stderr'):
        need(identity(read(output/('link.'+stream)))==command[stream] and command[stream]['bytes']==0,'original empty linker stream')
    image=read(output/'analysis.elf')
    need(identity(image)==report['image'] and report['image']['git_blob']=='2c3ef2b9698541d911b101fbf70375021470ad4a','exact original image')
    header,sections,tables,programs,dynamic=linked_image(image)
    linked=tables['.symtab'];text=sections['.text']
    expected_exports={name for obj in objects.values() for name in obj['exports']}
    need(len(expected_exports)==107,'unique exports')
    for table in tables.values():
        need(not any(s['section']==0 or s['info']>>4==2 for s in table.values()),'no undefined or weak named symbols')
        need({name for name,s in table.items() if s['info']==18}==expected_exports,'complete linked global functions in both symbol tables')
    spans=[];calls=[];metadata={name:b'' for name in PROFILES}
    for row in rows:
        label=row['label'];obj=objects[label]
        original=parsed_sections[label]['.text']
        bases={linked[name]['value']-entry['value'] for name,entry in obj['exports'].items()}
        need(len(bases)==1,'entry offsets establish one object base')
        base=bases.pop();expected=bytearray(original)
        for relocation in obj['metadata']['relocations']:
            offset,name=relocation['offset'],relocation['name']
            target=linked[name]['value'];disp=target+relocation['addend']-(base+offset)
            need(-(1<<31)<=disp<(1<<31),'signed CALL32 range')
            expected[offset:offset+4]=struct.pack('<i',disp)
            calls.append({'caller':label,'name':name,'operand_address':base+offset,'target':target,'before_hex':original[offset:offset+4].hex(),'after_hex':expected[offset:offset+4].hex()})
        at=base-text['address']
        need(at>=0 and text['data'][at:at+len(expected)]==expected,'entire object linked bytes outside exact declared operands')
        for name,entry in obj['exports'].items():
            for table in tables.values():
                current=table[name]
                need(current['value']==base+entry['value'] and current['size']==entry['size'] and current['section']==text['index'] and current['other']==0,'full export offset/extent/visibility')
        spans.append({'label':label,'base':base,'end':base+len(expected),'original_text':identity(original),'linked_text':identity(bytes(expected))})
        for name in metadata:
            metadata[name]+=parsed_sections[label].get(name,b'')
    spans.sort(key=lambda x:x['base'])
    need(spans[0]['base']==text['address'] and spans[-1]['end']==text['address']+text['size'],'complete linked text extent')
    need(all(a['end']<=b['base'] and b['base']-a['end']<16 for a,b in zip(spans,spans[1:])),'nonoverlapping text with bounded alignment gaps')
    gaps=[{'start':a['end'],'end':b['base'],'hex':text['data'][a['end']-text['address']:b['base']-text['address']].hex()} for a,b in zip(spans,spans[1:]) if a['end']!=b['base']]
    need(spans==report['bound_object_texts'] and calls==report['bound_CALL_relocations'] and len(calls)==130,'all independently recomputed text/CALL receipts')
    need(gaps==report['linker_alignment_gaps'] and identity(text['data'])==report['text'],'complete linked text and all raw gaps')
    observed_meta={}
    for name,content in metadata.items():
        need(sections[name]['data']==content,'complete exact ABI concatenation '+name)
        observed_meta[name]=identity(content)
    need(observed_meta==report['bound_metadata_sections'],'metadata receipt identities')
    need({n for n in sections if n.startswith('.hia.')}==set(metadata),'only exact profile metadata sections')
    definitions={name:label for label,obj in objects.items() for name in obj['exports']}
    bindings=[]
    sig=lambda x:(x['parameters'],x['result'],x['effects'])
    terminals={'native_disk_init_anon_publish':([6,7,6],1,30),'native_disk_init_anon_zero':([6,6,6],1,30),'native_disk_init_usercopy':([6,6,7],1,30)}
    for row in rows:
        label=row['label'];obj=objects[label]
        for name,im in obj['metadata']['imports'].items():
            need(name in definitions,'resolved import')
            provider=objects[definitions[name]]
            if name in terminals:
                terminal=report['terminal_byte_bindings'][name]
                need(sig(im)==terminals[name] and provider['identity']==terminal['identity'] and provider['text']==terminal['text'] and provider['exports'][name]['value']==terminal['entry_offset'],'exact original terminal')
                binding='fixed-original-terminal-bytes'
            else:
                need(sig(im)==sig(provider['metadata']['exports'][name]),'exact type/effect binding')
                binding='exact-typed-metadata'
            rels=[x for x in obj['metadata']['relocations'] if x['name']==name]
            need(len(rels)==im['calls'],'all import CALL counts')
            bindings.append({'caller':label,'name':name,'provider':definitions[name],'signature':im,'binding':binding,'CALL_relocations':rels})
    need(bindings==report['import_bindings'] and len(bindings)==93,'all actual import bindings')
    need(report['terminal_byte_bindings']==old['terminal_byte_bindings'],'unchanged terminal dictionary')
    read(ROOT/'shared-frame-graph-work/tools/seal_offline_component_evidence.py','1c6b51b25155ec17250c5a5f55eac16d7afada9366de9352bb84af15bf34700c')
    for name in ('source-delta.json','source-delta.patch'):
        read(ROOT/'brk-mlock-analysis-work'/name)
    read(Path(__file__))
    for path,raw in READS.items():
        need(Path(path).read_bytes()==raw,'final complete input readback')
    result={
        'schema':'heptakernel.brk-mlock-analysis-original-image-independent-review.v1',
        'status':'PASS','blocking_findings':[],'original_report':identity(raw_report),'original_adapter':identity(read(output/'inputs/adapter.py')),
        'preexecution_source_review':identity(preflight),'preexecution_source_review_script':identity(preflight_script),'preexecution_source_review_delivery':identity(preflight_delivery),
        'actual_original_linker_calls':1,'reviewer_new_linker_compiler_subject_provider_library_guest_calls':0,'reviewer_project_module_or_native_loads':0,
        'method':'Independent standard-library ELF64/symbol/ABI/RELA data parsing and complete raw-byte reconstruction of all object placements and external CALL operands. Original JSON bytes only read, never rewritten.',
        'candidate_objects':96,'retained_objects':93,'unique_exports':107,'typed_import_records':93,'external_CALL_relocations':130,
        'original_input_count':106,'original_snapshots':10,'original_artifacts_excluding_report':109,'original_output_files_including_report':110,
        'image':identity(image),'whole_text':identity(text['data']),'whole_metadata':observed_meta,
        'both_symbol_tables_complete_exports_bound':True,'nonexecutable_file_modes':True,'image_entry':header[4],'image_type':header[1],
        'program_headers':[list(x) for x in programs],'section_names':list(sections),'dynamic_tags':[list(x) for x in dynamic],
        'undefined_symbols':[],'weak_symbols':[],'unresolved_relocations':[],'dynamic_entry_hooks':[],'needed_libraries':[],
        'complete_text_spans':spans,'complete_CALL_bindings':calls,'complete_import_bindings':bindings,
        'alignment_gaps':gaps,'alignment_gap_bytes':sum(x['end']-x['start'] for x in gaps),'alignment_padding_instruction_semantics_checked':False,
        'exact_original_linker_command':command,'linker_streams_full_bytes_verified':True,
        'whole_original_inputs_and_outputs_reread':True,'final_readback_paths':len(READS),
        'input_files':{p:identity(b) for p,b in sorted(READS.items())},
        'scope':{'assembly_caller_bound':False,'machine_instruction_semantics_proved':False,'full_integrated_stack_proved':False,'current_task_authority_qualified':False,'physical_transactions_qualified':False,'runtime_activation':False,'full_linux_acceptance':'HOLD'},
        'limitations':['A statically linked analysis image is not an activated runtime or a successful execution of any emitted object.','Original terminal bytes are present as inert data; their physical effects were not invoked or qualified by this review.','The image contains ordinary ELF dynamic bookkeeping but no needed-library, initializer/finalizer, unresolved relocation or interpreter entry; it was never loaded.','Linker padding bytes are preserved and accounted for, without instruction-semantics proof.']
    }
    target=HERE/'independent-review.json';target.parent.mkdir(parents=True,exist_ok=True)
    raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    with target.open('xb') as stream:stream.write(raw)
    need(target.read_bytes()==raw,'review complete self-read')
    print(json.dumps({'status':'PASS','review':identity(raw),'original_report':identity(raw_report),'image':identity(image),'readback_paths':len(READS),'original_static_linker_calls':1,'reviewer_new_linker_calls':0},sort_keys=True))

if __name__=='__main__':
    main()
