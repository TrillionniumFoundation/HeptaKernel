#!/usr/bin/env python3
"""Independent read-only AST/ELF data review; no candidate imports or child processes."""
from pathlib import Path
import ast
import hashlib
import json
import struct

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
HERE = ROOT / 'brk-mlock-analysis-independent-review'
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

def main():
    candidate_path = ROOT / 'brk-mlock-analysis-work/tools/check_disk_init_brk_mlock_analysis.py'
    baseline_path = ROOT / 'brk-admission-analysis-work/tools/check_disk_init_brk_data_analysis.py'
    candidate = read(candidate_path, 'e5d61228b9c08ee5a1d6e38b78b1b122f98c8acc102cacd066997cca1ec5491e')
    baseline = read(baseline_path, '355a530ce53dbb9562ffeead304d84a8babcb94b4f15029dc57e9c0150f30191')
    ct, bt = ast.parse(candidate), ast.parse(baseline)
    old = {n.name:ast.get_source_segment(baseline.decode(),n) for n in bt.body if isinstance(n,ast.FunctionDef)}
    new = {n.name:ast.get_source_segment(candidate.decode(),n) for n in ct.body if isinstance(n,ast.FunctionDef)}
    need(set(new)==set(old), 'same ten top-level functions')
    unchanged = sorted(k for k in old if old[k]==new[k])
    need(unchanged==sorted(set(old)-{'main'}), 'nine helper bodies unchanged')
    constants = {n.targets[0].id:ast.literal_eval(n.value) for n in ct.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
    specifications = [
        ('brk-data-analysis-01/report.json','BASE_GRAPH_SHA'),
        ('brk-mlock-original-compile-01/report.json','COMPILE_REPORT_SHA'),
        ('vm-expand-original-compile-01/report.json','EXPAND_COMPILE_REPORT_SHA'),
        ('brk-mlock-compile-evidence-work/review-01/review.json','COMPILE_REVIEW_SHA'),
        ('vm-expand-compile-seal/independent-review.json','EXPAND_COMPILE_REVIEW_SHA'),
        ('shared-frame-graph-work/tools/check_disk_init_shared_frame_graph.py','GRAPH_READER_SHA'),
        ('restored-frame-toolchains-49924428696/retained/ext2-syscall-vm-views-compiler/inputs/tests/hia_link_scalar_support.py','SCALAR_SHA'),
    ]
    bound = {name:read(ROOT/name,constants[key]) for name,key in specifications}
    linker = read(Path('/usr/bin/x86_64-linux-gnu-ld.bfd'),constants['LINKER_SHA'])
    graph = json.loads(bound[specifications[0][0]])
    compilation = json.loads(bound[specifications[1][0]])
    expand = json.loads(bound[specifications[2][0]])
    cr = json.loads(bound[specifications[3][0]])
    er = json.loads(bound[specifications[4][0]])
    need(graph['status']=='PASS' and graph['candidate_object_count']==94 and graph['unique_exports']==104, 'prior actual graph')
    need(compilation['status']=='PASS' and compilation['actual_original_compiler_calls']==4 and cr['original_report']==identity(bound[specifications[1][0]]) and cr['confirmed_original_compiler_invocations']==4 and cr['status']=='PASS', 'actual mlock reports')
    need(expand['status']=='PASS' and expand['actual_original_compiler_calls']==2 and expand['complete_outputs_identical'] is True and er['original_report']==identity(bound[specifications[2][0]]) and er['original_compiler_invocations']==2 and er['status']=='STATIC_SOURCE_AND_ORIGINAL_OBJECT_REVIEW_PASS', 'actual expand reports')
    need(cr['blocking_findings']==er['blocking_findings']==[], 'independent reports')
    all_objects, retired = {}, {}
    for old_row in graph['candidate_objects']:
        path = ROOT/'brk-data-analysis-01/objects'/(old_row['label']+'.o')
        row = data_object(read(path,old_row['identity']['sha256']))
        need(all(row[k]==old_row[k] for k in row),'full original graph row: '+old_row['label'])
        (retired if old_row['label']=='brk-data-vm-frame' else all_objects)[old_row['label']]=row
    need(len(all_objects)==93 and len(retired)==1,'one retired object')
    new_objects = {}
    for key in ['vm','ordinary','expand']:
        label,digest=constants['OBJECTS'][key]
        path=ROOT/'vm-expand-original-compile-01/original.o' if key=='expand' else ROOT/'brk-mlock-original-compile-01'/key/'original.o'
        row=data_object(read(path,digest))
        if key=='expand':
            need(row['identity']==expand['object']==er['object'],'expand object with both reports')
        else:
            need(row['identity']==compilation['profiles'][key]['object']==cr['independently_checked_objects'][key]['object'],'mlock object with both reports')
            need(compilation['profiles'][key]['complete_outputs_identical'] is True,'two full outputs identical')
        need(label not in all_objects,'new unique object label')
        all_objects[label]=row;new_objects[label]=row
    definitions={}
    for label,row in all_objects.items():
        for symbol in row['exports']:
            need(symbol not in definitions,'unique exported name')
            definitions[symbol]=label
    bindings=[];calls=0
    sig=lambda x:(x['parameters'],x['result'],x['effects'])
    terminals={'native_disk_init_anon_publish':([6,7,6],1,30),'native_disk_init_anon_zero':([6,6,6],1,30),'native_disk_init_usercopy':([6,6,7],1,30)}
    for label,row in all_objects.items():
        calls+=len(row['metadata']['relocations'])
        for name,im in row['metadata']['imports'].items():
            need(name in definitions,'resolved import')
            target=all_objects[definitions[name]]
            if name in terminals:
                original=graph['terminal_byte_bindings'][name]
                need(sig(im)==terminals[name] and target['identity']==original['identity'] and target['text']==original['text'] and target['exports'][name]['value']==original['entry_offset'],'exact terminal binding')
            else:
                need(name in target['metadata']['exports'] and sig(im)==sig(target['metadata']['exports'][name]),'typed import binding')
            bindings.append({'caller':label,'name':name,'provider':definitions[name],'signature':im})
    need((len(all_objects),len(definitions),len(bindings),calls)==(96,107,93,130),'independent data graph count')
    old_vm=retired['brk-data-vm-frame'];new_vm=new_objects['brk-mlock-vm-frame']
    need(set(old_vm['exports']) < set(new_vm['exports']) and set(new_vm['exports'])-set(old_vm['exports'])=={'native_disk_init_brk_mlock_syscall'},'one VM public addition')
    need(set(old_vm['metadata']['imports'])==set(new_vm['metadata']['imports']),'unchanged VM import names')
    need(all({k:v for k,v in im.items() if k!='symbol'}=={k:v for k,v in new_vm['metadata']['imports'][name].items() if k!='symbol'} for name,im in old_vm['metadata']['imports'].items()),'VM imported types, effects, contract and call counts unchanged')
    for label in ['brk-mlock-admission','linux-may-expand-vm']:
        need(not all_objects[label]['metadata']['imports'] and not all_objects[label]['metadata']['relocations'],'new closed ordinary object')
    for p,b in READS.items():
        need(Path(p).read_bytes()==b,'final exact input readback')
    report={
        'schema':'heptakernel.brk-mlock-analysis-adapter-independent-static-review.v1',
        'status':'STATIC_SOURCE_AND_ORIGINAL_INPUT_GRAPH_PASS','blocking_findings':[],
        'adapter':identity(candidate),'baseline_adapter':identity(baseline),
        'unchanged_complete_helper_bodies':unchanged,'changed_top_level_function_bodies':['main'],
        'actual_candidate_adapter_executions':0,'actual_linker_compiler_subject_provider_library_guest_calls_by_reviewer':0,
        'project_python_or_extracted_AST_definitions_executed_by_reviewer':0,
        'method':'Read full candidate and baseline source; parse Python AST as data; independent standard-library binary ELF/symbol/metadata/relocation parser; compare all actual objects and fixed raw receipts. No candidate import, source evaluator or child process.',
        'independently_parsed_candidate_objects':96,'original_retained_objects':93,'retired_object':retired,
        'new_objects':new_objects,'unique_export_count':107,'typed_import_record_count':93,'direct_external_CALL_relocations':130,
        'all_imports_resolved':True,'duplicate_exports':[],'import_bindings':bindings,
        'prior_graph_report':identity(bound[specifications[0][0]]),'mlock_compiler_report':identity(bound[specifications[1][0]]),
        'expand_compiler_report':identity(bound[specifications[2][0]]),'mlock_independent_review':identity(bound[specifications[3][0]]),'expand_independent_review':identity(bound[specifications[4][0]]),
        'fixed_linker':identity(linker),'only_candidate_child_command':'original fixed /usr/bin/x86_64-linux-gnu-ld.bfd, once, -shared --no-undefined -Bsymbolic -z noexecstack -e 0, empty PATH/LC_ALL=C, no shell',
        'static_scope_findings':[
            'Only main and fixed input/count constants change; all nine byte-binding/readback/failure functions remain exact baseline bytes.',
            'All five frozen report/review identities and three new object identities match actual local raw files; each new object matches both compile receipt and independent review.',
            'All 94 predecessor object rows were reconstructed independently, including the retired VM object. Ninety-three remain byte-identical; new VM adds one export and preserves its eleven imports and nineteen CALL relocations.',
            'The pure AST selection uses the fixed complete graph/scalar source bytes, only six original reader definitions plus PROFILE/TERMINALS constants. No project main/import is executed by the candidate reader loader.',
            'The unique child site is unchanged original linker Popen; no compiler, native prelink, subject, provider, library loader, assembler or guest invocation exists.',
            'Linked text is compared against complete object text after only the 130 declared four-byte CALL operands; complete metadata concatenation and all export extents are bound. Entry zero, NX GNU stack and no remaining relocation/undefined symbols are required.',
            'Original inputs, 96 saved objects, ten snapshots including retired VM, exact linker streams and complete image are reread. Output inventory is read twice; save verifies complete report bytes. Failure removes an unverified PASS before secondary inventory and removes a partial FAILED write.',
        ],
        'limitations':[
            'This review has not run the 96-object adapter or linker and contains no actual linked-image result.',
            'Linker alignment padding is recorded but its instruction semantics are explicitly not qualified.',
            'No assembly caller, current task authority, physical transaction, integrated stack proof or runtime activation is established. Full Linux acceptance remains HOLD.',
            'The original compiler directories were already covered by pinned independent reports; this review rereads the actual selected objects/reports, not a new compiler campaign.',
        ],
        'full_linux_acceptance':'HOLD','final_whole_byte_input_readback_count':len(READS),
        'input_files':{p:identity(b) for p,b in sorted(READS.items())},
    }
    raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
    target=HERE/'review.json'
    with target.open('xb') as stream:stream.write(raw)
    need(target.read_bytes()==raw,'review byte readback')
    print(json.dumps({'status':report['status'],'report':identity(raw),'inputs':len(READS),'objects':96,'exports':107,'imports':93,'CALLs':130,'new_linker_calls':0},sort_keys=True))

if __name__=='__main__':
    main()
