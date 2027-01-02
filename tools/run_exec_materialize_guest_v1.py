#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the unchanged HIA first-exec materializer in isolated real guests.

Controlled ordinary lease/table fixtures are inputs, not production admission.
Only the separately compiled HIA object performs the tested page copying.
"""
from __future__ import annotations
import argparse, copy, hashlib, json, os, re, shutil, struct, subprocess, sys, time, traceback
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Hardware qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import bootstrap_hia_kernel as kernel
import author_disk_init_exec_materialize_v1 as author
import test_disk_init_exec_materialize_source_v1 as fixtures
import check_disk_init_boot_stack as stack
import exec_materialize_guest_v1_oracle as oracle
from virtio_blk_legacy_support import elf
from run_hpet_cpu_account_hook_v1 import StdioQMP
from run_x86_hpet_counter_v1 import save_physical
from hia_python_imports import local_import_closure
from run_disk_init_prepared_shared_vm_guest_v1 import qualify_qemu, verify_qemu

SCHEMA = 'heptakernel.exec-materialize-hardware.v1'
SOURCE_SHA = 'b8cbd6cefdfe22b1ae2ed115a341f0b91ed77392817ba84ee94a4c5b9850e7b8'
OBJECT_SHA = '47de3f88eb6d5f941bf152a449656b125305b793348f0fdff54bd379ad5723f0'
EXPORT = 'native_disk_init_exec_materialize_v1'
SNAPSHOT = 0x2000000
ASM = ROOT/'arch/x86_64/exec_materialize_guest_v1.S'
sha = lambda raw: hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True)+'\n')

def command(directory, name, argv, *, input_bytes=None, timeout=120):
    stdout, stderr = directory/(name+'.stdout'), directory/(name+'.stderr')
    args = [str(v) for v in argv]
    result = dict(argv=args, cwd=str(directory), started_ns=time.monotonic_ns())
    if input_bytes is not None:
        (directory/(name+'.stdin')).write_bytes(input_bytes)
    try:
        with stdout.open('wb') as out, stderr.open('wb') as err:
            proc = subprocess.run(args, cwd=directory, input=input_bytes, stdout=out, stderr=err,
                env={**os.environ,'LC_ALL':'C','LANG':'C','PYTHONDONTWRITEBYTECODE':'1'}, timeout=timeout)
        result['exit_code'] = proc.returncode
    finally:
        result['finished_ns'] = time.monotonic_ns()
        result.update(stdout=identity(stdout), stderr=identity(stderr))
        save(directory/(name+'.command.json'), result)
    assert proc.returncode == 0, (name, proc.returncode, stderr.read_text(errors='replace'))
    return stdout

def plans():
    result = []
    for old in fixtures.plans():
        if old['name'] == 'mode-pcid':
            continue
        item = copy.deepcopy(old)
        item['source_case'] = old['name']
        item['hardware_adaptation'] = None
        if item['name'] == 'actual-cr3':
            item['name'] = 'actual-cr3-valid-alternate'
            item['registers']['cr3'] = 0x210000
            item['hardware_adaptation'] = 'Valid independent CR3 with the original mismatching context root'
        item['unmapped_input_pages'] = bool(item['no_payload'])
        result.append(item)
    allowed = copy.deepcopy(result[0])
    allowed.update(name='mode-pge-allowed', source_case=None, registers={'cr4':0xa0},
        hardware_adaptation='PGE is permitted by the unchanged 0x21020 CR4 mask')
    result.append(allowed)
    assert len(result) == 51 and len({r['name'] for r in result}) == 51
    return json.loads(json.dumps(result))

def compile_subject(output, compiler, raw, label, *, original=False):
    directory = output/label
    directory.mkdir()
    path = command(directory,'compile',[compiler],input_bytes=raw,timeout=60)
    assert (directory/'compile.stderr').read_bytes() == b''
    obj = path.read_bytes()
    if original:
        assert sha(raw) == SOURCE_SHA and sha(obj) == OBJECT_SHA and len(obj) == 41704
    parsed = elf(obj)
    assert parsed['kind'] == 1 and parsed['bits'] == 64
    assert {n for n,r in parsed['symbols'].items() if r['info']>>4 == 1} == {'f0'}
    assert not any(r['section'] == 0 for r in parsed['symbols'].values())
    final = directory/'subject.o'
    final.write_bytes(obj)
    return final

def image_inputs(directory, plan):
    regions = fixtures.patched(fixtures.fixture(plan['generation'],plan['multiple']),plan['edits'])
    if plan['unmapped_input_pages']:
        regions = fixtures.patched(regions,[('root',8192+2*8,0)])
    layout, offset, instructions, data = [], 0, [], []
    for index,(name,base,raw) in enumerate(regions):
        (directory/(name+'.input')).write_bytes(raw)
        layout.append(dict(name=name,base=base,bytes=len(raw),snapshot_offset=offset))
        instructions += [f'    movabsq ${base},%rsi',f'    movabsq ${SNAPSHOT+offset},%rdi',
                         f'    movl ${len(raw)},%ecx','    rep movsb']
        data += [f'.section .region_{index},"aw",@progbits',f'.incbin "{name}.input"']
        offset += len(raw)
    registers = plan['registers']
    values = {f'CASE_ARG{i}':v for i,v in enumerate(plan['args'])}
    values.update(SNAPSHOT_BYTES=offset, CASE_CR3=registers.get('cr3',fixtures.RBASE),
        CASE_FLAGS=registers.get('rflags',2),CASE_NO_WP=int('cr0' in registers),
        CASE_NO_NX=int('efer' in registers),CASE_PGE=int(registers.get('cr4',32)==0xa0))
    text = '\n'.join(f'.set {k},{v}' for k,v in values.items())+'\n'
    text += '.macro SNAPSHOT_REGIONS\n'+'\n'.join(instructions)+'\n.endm\n'+'\n'.join(data)+'\n'
    (directory/'fixture.inc').write_text(text)
    return layout

def linker(layout):
    headers = ['text PT_LOAD FLAGS(5);','harness PT_LOAD FLAGS(6);','bootstrap PT_LOAD FLAGS(6);',
               'stack PT_LOAD FLAGS(6);','snapshots PT_LOAD FLAGS(6);']
    headers += [f'region{i} PT_LOAD FLAGS(6);' for i in range(len(layout))]
    sections = ['. = 0x100000;', '.multiboot : { KEEP(*(.multiboot)) } :text',
        '.text.boot ALIGN(16) : { boot.o(.text.boot) } :text',
        '.native ALIGN(4096) : { subject.o(.text) } :text',
        '.hia.abi 0 : { subject.o(.hia.abi) } :NONE',
        '.harness 0x200000 : { *(.harness) } :harness',
        '.bootstrap 0x210000 (NOLOAD) : { *(.bootstrap) } :bootstrap',
        '.stack 0x300000 (NOLOAD) : { *(.stack) } :stack']
    sections += [f'.region_{i} {row["base"]} : {{ *(.region_{i}) }} :region{i}'
                 for i,row in sorted(enumerate(layout),key=lambda x:x[1]['base'])]
    sections += ['.snapshots 0x2000000 (NOLOAD) : { *(.snapshots) } :snapshots',
        '/DISCARD/ : { *(.comment) *(.note*) *(.eh_frame) }']
    return 'OUTPUT_FORMAT(elf64-x86-64)\nENTRY(_start)\nPHDRS {\n'+'\n'.join(headers)+'\n}\nSECTIONS {\n'+'\n'.join(sections)+'\n}\n'

def bind_image(directory, layout, objdump):
    original = elf((directory/'subject.o').read_bytes())
    compiler_object = elf((directory/'compiler.o').read_bytes())
    removed = set(compiler_object['sections']) - set(original['sections'])
    assert all(compiler_object['sections'][n]['type'] in (4,9) and compiler_object['sections'][n]['size']==0 for n in removed)
    assert not (set(original['sections']) - set(compiler_object['sections']))
    for name,row in compiler_object['sections'].items():
        if name not in ('.symtab','.strtab','.shstrtab') and name not in removed:
            assert {k:row[k] for k in ('type','flags','size','data')} == {k:original['sections'][name][k] for k in ('type','flags','size','data')}
    renamed = {EXPORT if n=='f0' else n:{k:v for k,v in r.items() if k!='name'}
        for n,r in compiler_object['symbols'].items()}
    assert renamed == {n:{k:v for k,v in r.items() if k!='name'} for n,r in original['symbols'].items()}
    linked = elf((directory/'image64.elf').read_bytes())
    converted = elf((directory/'image.elf').read_bytes())
    assert (linked['bits'],converted['bits'],linked['kind'],converted['kind']) == (64,32,2,2)
    native = linked['sections']['.native']
    assert native['data'] == original['sections']['.text']['data'] and native['size'] > 0
    assert not any(r['size'] for r in original['sections'].values() if r['type'] in (4,9))
    assert not any(r['size'] and r['flags'] & 2 and n != '.text' for n,r in original['sections'].items())
    symbols = {name:r['value'] for name,r in linked['symbols'].items()}
    assert symbols[EXPORT] == native['address'] + original['symbols'][EXPORT]['value']
    assert not any(r['section'] == 0 for r in linked['symbols'].values())
    for name,value in dict(observation=0x200000,bootstrap_root=0x210000,stack_base=0x300000,stack_top=0x310000).items():
        assert symbols[name] == value
    assert symbols['materialize_return'] == symbols['materialize_call'] + 5
    boot = linked['sections']['.text.boot']
    call_at = symbols['materialize_call'] - boot['address']
    raw = boot['data'][call_at:call_at+5]
    assert raw[0] == 0xe8 and symbols['materialize_return'] + struct.unpack_from('<i',raw,1)[0] == symbols[EXPORT]
    for i,row in enumerate(layout):
        section = linked['sections'][f'.region_{i}']
        assert (section['address'],section['size']) == (row['base'],row['bytes'])
        assert section['data'] == (directory/(row['name']+'.input')).read_bytes()
    for parsed in (linked,converted):
        assert parsed['entry'] == symbols['_start']
        loads = sorted((r for r in parsed['segments'] if r['type']==1),key=lambda r:r['physical'])
        assert len(loads) == 5 + len(layout)
        for i,row in enumerate(loads):
            assert row['address'] == row['physical'] >= 0x100000
            assert row['physical'] + row['memory_bytes'] <= 64*1024*1024
            if i:
                assert loads[i-1]['physical']+loads[i-1]['memory_bytes'] <= row['physical']
        for section in parsed['sections'].values():
            if not section['flags'] & 2 or not section['size']:
                continue
            holders = [r for r in loads if r['address'] <= section['address'] and
                section['address'] + section['size'] <= r['address'] + r['memory_bytes']]
            assert len(holders) == 1
            holder = holders[0]
            if section['type'] != 8:
                offset = holder['offset'] + section['address'] - holder['address']
                image_raw = (directory/('image64.elf' if parsed['bits']==64 else 'image.elf')).read_bytes()
                assert image_raw[offset:offset+section['size']] == section['data']
        allocated = {n:{k:r[k] for k in ('address','size','flags','type','data')}
            for n,r in parsed['sections'].items() if r['flags'] & 2}
        if parsed is linked:
            original_allocated = allocated
        else:
            assert allocated == original_allocated
    decoded = stack.decode(native['data'],native['address'],objdump)
    analyzer = stack.Analyzer(decoded,[(native['address'],native['address']+native['size'])],symbols,-1,65536)
    depth = analyzer.function(symbols[EXPORT])
    policy = stack.load_policy()
    required = policy['minimum_capacity_multiple']*(depth['bytes']+8)+policy['additional_reserve_bytes']
    assert required <= 65536 and depth['return_sites'] and not analyzer.handoff_sites
    return dict(symbols=symbols,input_directory=str(directory),
        inputs={r['name']:identity(directory/(r['name']+'.input')) for r in layout},
        compiler_object=identity(directory/'compiler.o'),object=identity(directory/'subject.o'),
        linked=identity(directory/'image64.elf'),image=identity(directory/'image.elf'),
        native_text_address=native['address'],complete_native_text_bytes=native['size'],complete_native_text_sha256=sha(native['data']),
        call_rel32_targets_native_export=True,all_load_segments_disjoint=True,all_allocated_bytes_bound=True,
        stack=dict(configured_bytes=65536,entry_return_address_bytes=8,native=depth,
            required_bytes=required,reachable_functions=len(analyzer.functions),
            reachable_instructions=len(analyzer.decoded_reachable),policy=identity(stack.POLICY)))

def build_image(directory, plan, subject, tools):
    directory.mkdir(parents=True)
    shutil.copyfile(subject,directory/'compiler.o')
    command(directory,'alias',[tools['objcopy']['path'],'--redefine-sym','f0='+EXPORT,'compiler.o','subject.o'])
    layout = image_inputs(directory,plan)
    (directory/'image.ld').write_text(linker(layout))
    command(directory,'assemble',[tools['as']['path'],'--64','-I',directory,'-o',directory/'boot.o',ASM])
    command(directory,'link',[tools['ld']['path'],'--build-id=none','-nostdlib','-z','max-page-size=4096',
        '-T',directory/'image.ld','-o',directory/'image64.elf','boot.o','subject.o'])
    command(directory,'convert',[tools['objcopy']['path'],'-O','elf32-i386',directory/'image64.elf',directory/'image.elf'])
    binding = bind_image(directory,layout,tools['objdump']['path'])
    save(directory/'binding.json',binding);save(directory/'layout.json',layout);save(directory/'plan.json',plan)
    return layout,binding

def run_guest(directory, board, plan, layout, binding, qemu):
    directory.mkdir(parents=True)
    argv = [str(qemu),'-machine',board+',smm=off','-cpu','qemu64','-smp','1','-m','64M',
        '-accel','tcg,thread=single','-nodefaults','-display','none','-serial','none','-monitor','none',
        '-no-reboot','-no-shutdown','-S','-qmp','stdio','-kernel',binding['image']['path'],
        '-d','int','-D',str(directory/'cpu-interrupts.log')]
    machine = dict(argv=argv,board=board,case=plan['name'],image=binding['image'],
        started_ns=time.monotonic_ns(),qmp_transport='stdio',guest_executions=1)
    save(directory/'command.json',machine)
    process = qmp = None
    try:
        with (directory/'qemu.stderr').open('wb') as stderr:
            process = subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,
                cwd=directory,env={**os.environ,'LC_ALL':'C','LANG':'C'},bufsize=0)
            qmp = StdioQMP(process,directory)
            qmp.call('cont')
            deadline = time.monotonic()+60
            phase = 0
            while time.monotonic() < deadline:
                line = qmp.hmp('xp /1gx 0x200008')
                matches = re.findall(r':\s*0x([0-9a-fA-F]+)',line)
                assert len(matches) == 1, line
                phase = int(matches[0],16)
                if phase in (4,255):
                    break
                time.sleep(.01)
            qmp.call('stop')
            status = qmp.call('query-status')
            assert status['running'] is False
            machine.update(phase=phase,stopped_ns=time.monotonic_ns(),status=status,
                registers=qmp.hmp('info registers'))
            machine['dumps'] = {}
            for name,address,size in dump_ranges(layout):
                save_physical(qmp,address,size,directory/name)
                machine['dumps'][name] = dict(address=address,bytes=size,file=identity(directory/name))
            qmp.call('quit')
            machine['returncode'] = process.wait(timeout=10)
            qmp.finish()
            assert machine['returncode'] == 0
            assert (directory/'qemu.stderr').read_bytes() == b''
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill();process.wait(timeout=5)
        if qmp is not None:
            qmp.close()
        machine['finished_ns'] = time.monotonic_ns()
        machine['files'] = {n:identity(directory/n) for n in
            ('qmp.jsonl','qemu.stdout','qemu.stderr','cpu-interrupts.log') if (directory/n).is_file()}
        save(directory/'machine.json',machine)
    assert phase in (4,255), ('guest did not reach completion/fault',board,plan['name'],phase)
    return machine

def dump_ranges(layout):
    return [('observation.bin',0x200000,256),('before.bin',SNAPSHOT,sum(r['bytes'] for r in layout))] + [
        (r['name']+'.after',r['base'],r['bytes']) for r in layout]

def verify_machine(directory, machine, plan, layout, binding, qemu):
    assert machine['guest_executions'] == 1 and machine['returncode'] == 0
    assert machine['board'] in ('pc','q35') and machine['case'] == plan['name']
    assert machine['image'] == binding['image'] and machine['qmp_transport'] == 'stdio'
    assert machine['started_ns'] < machine['stopped_ns'] < machine['finished_ns']
    expected = [str(qemu),'-machine',machine['board']+',smm=off','-cpu','qemu64','-smp','1','-m','64M',
        '-accel','tcg,thread=single','-nodefaults','-display','none','-serial','none','-monitor','none',
        '-no-reboot','-no-shutdown','-S','-qmp','stdio','-kernel',binding['image']['path'],
        '-d','int','-D',str(directory/'cpu-interrupts.log')]
    assert machine['argv'] == expected
    initial = json.loads((directory/'command.json').read_bytes())
    assert initial == {key:machine[key] for key in
        ('argv','board','case','image','started_ns','qmp_transport','guest_executions')}
    for name,row in machine['files'].items():
        assert row == identity(directory/name)
    assert set(machine['files']) == {'qmp.jsonl','qemu.stdout','qemu.stderr','cpu-interrupts.log'}
    assert (directory/'qemu.stderr').read_bytes() == b''
    dumps = dump_ranges(layout)
    assert set(machine['dumps']) == {r[0] for r in dumps}
    for name,address,size in dumps:
        assert machine['dumps'][name] == dict(address=address,bytes=size,file=identity(directory/name))
    rows = [json.loads(line) for line in (directory/'qmp.jsonl').read_text().splitlines()]
    assert rows
    assert all(set(row)=={'direction','monotonic_ns','message'} and
        row['direction'] in ('send','receive') and type(row['monotonic_ns']) is int and
        machine['started_ns'] <= row['monotonic_ns'] <= machine['finished_ns'] and
        type(row['message']) is dict for row in rows)
    assert all(rows[i]['monotonic_ns'] <= rows[i+1]['monotonic_ns'] for i in range(len(rows)-1))
    wire = (directory/'qemu.stdout').read_bytes()
    assert wire.endswith(b'\n') and all(line.strip() for line in wire.splitlines())
    received = [row['message'] for row in rows if row['direction']=='receive']
    assert received == [json.loads(line) for line in wire.splitlines()]
    sent, replies = [], {}
    outstanding = None
    greeted = False
    for row in rows:
        message = row['message']
        if row['direction'] == 'send':
            assert greeted and outstanding is None
            assert type(message.get('id')) is int and message['id'] == len(sent)+1
            outstanding = message['id']
            sent.append(message)
        elif 'QMP' in message:
            assert not greeted and row is rows[0] and set(message)=={'QMP'}
            greeted = True
        elif 'event' in message:
            assert greeted and type(message['event']) is str
            assert not set(message) & {'id','error','return','QMP'}
        else:
            assert greeted and set(message)=={'id','return'}
            serial = message['id']
            assert type(serial) is int and serial == outstanding and serial not in replies
            replies[serial] = message['return']
            outstanding = None
    assert greeted and outstanding is None and len(replies)==len(sent)
    commands = [{k:v for k,v in row.items() if k!='id'} for row in sent]
    assert commands[:2] == [dict(execute='qmp_capabilities'),dict(execute='cont')]
    split = commands.index(dict(execute='stop'))
    assert split > 2 and all(row==dict(execute='human-monitor-command',arguments={'command-line':'xp /1gx 0x200008'})
        for row in commands[2:split])
    tail = [dict(execute='query-status'),dict(execute='human-monitor-command',arguments={'command-line':'info registers'})]
    tail += [dict(execute='human-monitor-command',arguments={'command-line':
        'pmemsave '+hex(address)+' '+str(size)+' '+json.dumps(str(directory/name))}) for name,address,size in dumps]
    tail += [dict(execute='quit')]
    assert commands[split+1:] == tail
    for index in (0,1,split,len(commands)-1):
        assert replies[sent[index]['id']] == {}
    phases = []
    for index in range(2,split):
        response = replies[sent[index]['id']]
        assert type(response) is str
        matches = re.findall(r':\s*0x([0-9a-fA-F]+)',response)
        assert len(matches)==1
        phases.append(int(matches[0],16))
    assert phases[-1] in (4,255) and all(phase in (0,1,2) for phase in phases[:-1])
    assert phases[-1] == machine['phase'] == struct.unpack_from('<Q',(directory/'observation.bin').read_bytes(),8)[0]
    status = replies[sent[split+1]['id']]
    assert type(status) is dict and status.get('running') is False and machine['status']==status
    registers = replies[sent[split+2]['id']]
    assert type(registers) is str and machine['registers']==registers
    for index in range(split+3,len(commands)-1):
        assert replies[sent[index]['id']] == ''
    return True


def source_inputs():
    seeds = [Path(__file__),Path(fixtures.__file__),Path(author.__file__),
        ROOT/'tools/author_disk_init_exec_joint_frames_v1.py',ROOT/'tests/test_disk_init_exec_joint_frames_source_v1.py']
    sources = local_import_closure(ROOT,seeds)
    sources |= {ASM,author.SOURCE,author.ABI,kernel.LOCK,stack.POLICY,ROOT/'src/pmm_multi_arena.hepta'}
    sources |= {ROOT/p for p in author.PINS}
    sources |= {Path(m.__file__).resolve() for m in list(sys.modules.values()) if getattr(m,'__file__',None)
        and Path(m.__file__).resolve().is_relative_to(ROOT) and Path(m.__file__).suffix=='.py'}
    return {str(p.relative_to(ROOT)):identity(p) for p in sorted(sources)}

def frozen_sources(output):
    manifest = source_inputs()
    for name,row in manifest.items():
        path = output/'inputs'/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes((ROOT/name).read_bytes())
        assert sha(path.read_bytes()) == row['sha256']
    save(output/'inputs.json',manifest)
    return manifest

def verify_sources(output, manifest):
    assert source_inputs() == manifest
    assert json.loads((output/'inputs.json').read_bytes()) == manifest
    for name,row in manifest.items():
        frozen = identity(output/'inputs'/name)
        assert (frozen['bytes'],frozen['sha256']) == (row['bytes'],row['sha256'])
    source,abi = author.compose()
    assert source == author.SOURCE.read_bytes() and sha(source)==SOURCE_SHA
    assert abi == json.loads(author.ABI.read_bytes())

def tools_used():
    return {name:identity(shutil.which(name)) for name in ('as','ld','objcopy','objdump')}

def observe_result(directory, plan, layout, binding, *, wrong_native=False):
    try:
        observed = oracle.verify_case(directory,plan,layout,binding)
    except ValueError:
        if not wrong_native:
            raise
        label = directory.parent.name
        assert label.startswith('wrong-native-')
        observed = oracle.verify_wrong_native_case(directory,plan,layout,binding,label.removeprefix('wrong-native-'))
    else:
        assert not wrong_native, ('wrong native code was accepted',plan['name'])
    return observed

def compile_receipt(subject):
    directory = subject.parent
    record = json.loads((directory/'compile.command.json').read_bytes())
    assert record['exit_code']==0 and record['stdout']==identity(directory/'compile.stdout')
    assert record['stderr']==identity(directory/'compile.stderr') and (directory/'compile.stderr').read_bytes()==b''
    assert record['started_ns'] < record['finished_ns']
    assert subject.read_bytes()==(directory/'compile.stdout').read_bytes()
    return dict(subject=identity(subject),source=identity(directory/'compile.stdin'),command=record)

def verify_compile(row, compiler):
    subject = Path(row['subject']['path'])
    assert compile_receipt(subject)==row
    assert row['command']['argv']==[str(compiler)]
    return subject

def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    compiler_directory = args.kernel_compiler_dir.resolve(strict=True)
    compiler = compiler_directory/'compiler-rebuilt-2'
    qualification = kernel.validate_compiler(compiler_directory)
    qemu_qualification = qualify_qemu(args.qemu_runtime,output/'qemu-qualification')
    qemu = Path(qemu_qualification['runtime'])/'run-qemu'
    source,abi = author.compose()
    assert source == author.SOURCE.read_bytes() and abi==json.loads(author.ABI.read_bytes())
    source_manifest = frozen_sources(output)
    tools = tools_used()
    report = dict(schema=SCHEMA,status='RUNNING',output=str(output),smoke=bool(args.smoke),
        source_inputs=source_manifest,tools=tools,compiler_directory=str(compiler_directory),
        compiler_qualification=qualification,qemu_qualification=qemu_qualification,
        python=identity(sys.executable),python_version=sys.version,
        original_source_sha256=SOURCE_SHA,original_object_sha256=OBJECT_SHA,
        actual_provider_composition_qualified=False,default_runtime_integrated=False,
        full_linux_acceptance='HOLD',pcid_case_qualified=False,
        fixture_providers='Original ordinary reserve/handoff and PMM source interpretation; controlled table-provider fixture',
        register_cases='49 unchanged source cases, one valid alternate-CR3 adaptation, one additional permitted-PGE success',
        compilations=[],cases=[])
    save(output/'report.json',report)
    try:
        campaign(report,source,output,compiler,tools,qemu,args.smoke)
        assert kernel.validate_compiler(compiler_directory)==qualification and tools_used()==tools
        verify_qemu(qemu_qualification);verify_sources(output,source_manifest)
        counts = summarize(report)
        assert counts['guest_executions']==(2 if args.smoke else 110)
        report.update(status='SMOKE_PASS' if args.smoke else 'PASS',counts=counts,
            original_inputs_and_tools_unchanged=True,complete_campaign_passed=not args.smoke)
        save(output/'report.json',report)
        return report
    except BaseException as error:
        report.update(status='FAIL',error=type(error).__name__+': '+str(error))
        save(output/'report.json',report)
        raise

def campaign(report,source,output,compiler,tools,qemu,smoke):
    subjects = output/'subjects';subjects.mkdir()
    original = compile_subject(subjects,compiler,source,'original',original=True)
    repeat = compile_subject(subjects,compiler,source,'repeat',original=True)
    assert original.read_bytes()==repeat.read_bytes()
    report['compilations'] += [compile_receipt(original),compile_receipt(repeat)]
    targets = [(p['name'],p,original,False) for p in (plans()[:1] if smoke else plans())]
    if not smoke:
        for name,mutant,old in fixtures.controls(source,fixtures.plans()):
            subject = compile_subject(subjects,compiler,mutant,name)
            report['compilations'].append(compile_receipt(subject))
            plan = next(copy.deepcopy(p) for p in plans() if p['source_case']==old['name'])
            targets.append(('wrong-native-'+name,plan,subject,True))
    for name,plan,subject,control in targets:
        image_dir = output/'images'/name
        layout,binding = build_image(image_dir,plan,subject,tools)
        row = dict(name=name,plan=plan,layout=layout,binding=binding,wrong_native=control,guests=[])
        report['cases'].append(row)
        for board in ('pc','q35'):
            directory = output/'guests'/name/board
            machine = run_guest(directory,board,plan,layout,binding,qemu)
            verify_machine(directory,machine,plan,layout,binding,qemu)
            observed = observe_result(directory,plan,layout,binding,wrong_native=control)
            row['guests'].append(dict(directory=str(directory),machine=machine,observation=observed))
            save(output/'report.json',report)
            print(json.dumps(dict(case=name,board=board,result=observed['status']),sort_keys=True),flush=True)

def summarize(report):
    ordinary = [g for c in report['cases'] if not c['wrong_native'] for g in c['guests']]
    controls = [g for c in report['cases'] if c['wrong_native'] for g in c['guests']]
    successes = sum(2 for c in report['cases'] if not c['wrong_native'] and c['plan']['expected']==0)
    observed = [struct.unpack('<32Q',(Path(g['directory'])/'observation.bin').read_bytes())
        for g in ordinary+controls]
    return dict(guest_executions=len(ordinary)+len(controls),ordinary_guests=len(ordinary),
        wrong_native_guests=len(controls),ordinary_successful_copies=successes,
        ordinary_refusals=len(ordinary)-successes,wrong_native_rejections=len(controls),
        observed_native_attempts=sum(r[3] for r in observed),observed_native_returns=sum(r[4] for r in observed),
        total_owned_bytes_per_guest=727600,complete_destination_bytes_per_success=32768,
        dynamic_store_instruction_count_claimed=False,executed_compiler_processes=len(report['compilations']))

def verify_saved(output):
    output = output.resolve(strict=True)
    original_report = identity(output/'report.json')
    report = json.loads((output/'report.json').read_bytes())
    assert report['schema']==SCHEMA and report['output']==str(output)
    smoke = report['smoke'];assert type(smoke) is bool
    assert report['status']==('SMOKE_PASS' if smoke else 'PASS')
    assert report['complete_campaign_passed'] == (not smoke)
    for key in ('actual_provider_composition_qualified','default_runtime_integrated','pcid_case_qualified'):
        assert report[key] is False
    assert report['full_linux_acceptance']=='HOLD' and report['original_inputs_and_tools_unchanged'] is True
    assert report['original_source_sha256']==SOURCE_SHA and report['original_object_sha256']==OBJECT_SHA
    assert report['python']==identity(sys.executable) and report['python_version']==sys.version
    verify_sources(output,report['source_inputs'])
    compiler_directory = Path(report['compiler_directory'])
    compiler = compiler_directory/'compiler-rebuilt-2'
    assert kernel.validate_compiler(compiler_directory)==report['compiler_qualification']
    assert tools_used()==report['tools']
    qemu = verify_qemu(report['qemu_qualification'])/'run-qemu'
    source = author.SOURCE.read_bytes()
    mutations = list(fixtures.controls(source,fixtures.plans())) if not smoke else []
    expected_sources = [('original',source),('repeat',source)]+[(n,s) for n,s,_ in mutations]
    assert len(report['compilations'])==len(expected_sources)
    subjects = {}
    for row,(name,raw) in zip(report['compilations'],expected_sources):
        subject = verify_compile(row,compiler)
        assert subject==output/'subjects'/name/'subject.o'
        assert Path(row['source']['path']).read_bytes()==raw
        if name in ('original','repeat'):
            assert row['subject']['sha256']==OBJECT_SHA and row['subject']['bytes']==41704
        subjects[name]=subject
    targets = [(p['name'],p,'original',False) for p in (plans()[:1] if smoke else plans())]
    for name,_,old in mutations:
        plan = next(copy.deepcopy(p) for p in plans() if p['source_case']==old['name'])
        targets.append(('wrong-native-'+name,plan,name,True))
    assert len(report['cases'])==len(targets)
    for row,target in zip(report['cases'],targets):
        verify_saved_case(output,row,target,subjects,report['tools'],qemu)
    assert summarize(report)==report['counts']
    assert report['counts']['guest_executions']==(2 if smoke else 110)
    verify_sources(output,report['source_inputs'])
    assert identity(output/'report.json')==original_report
    result = dict(schema=SCHEMA+'.saved-replay',status='PASS',original_report=original_report,
        original_counts=report['counts'],new_guest_executions=0,new_subject_compilations=0,
        new_native_calls=0,actual_provider_composition_qualified=False,
        default_runtime_integrated=False,full_linux_acceptance='HOLD')
    save(output/'saved-replay.json',result)
    return result

def verify_saved_case(output,row,target,subjects,tools,qemu):
    name,plan,subject_name,control = target
    assert row['name']==name and row['plan']==plan and row['wrong_native'] is control
    directory = output/'images'/name
    assert row['layout']==json.loads((directory/'layout.json').read_bytes())
    assert plan==json.loads((directory/'plan.json').read_bytes())
    assert row['binding']==json.loads((directory/'binding.json').read_bytes())
    assert row['binding']==bind_image(directory,row['layout'],tools['objdump']['path'])
    assert (directory/'compiler.o').read_bytes()==subjects[subject_name].read_bytes()
    regions = fixtures.patched(fixtures.fixture(plan['generation'],plan['multiple']),plan['edits'])
    if plan['unmapped_input_pages']:
        regions = fixtures.patched(regions,[('root',8192+16,0)])
    offset = 0
    for (region,base,raw),saved in zip(regions,row['layout'],strict=True):
        assert saved == dict(name=region,base=base,bytes=len(raw),snapshot_offset=offset)
        assert (directory/(region+'.input')).read_bytes()==raw
        offset += len(raw)
    assert len(row['guests'])==2
    for guest,board in zip(row['guests'],('pc','q35')):
        guest_dir = output/'guests'/name/board
        assert guest['directory']==str(guest_dir) and guest['machine']['board']==board
        assert guest['machine']==json.loads((guest_dir/'machine.json').read_bytes())
        verify_machine(guest_dir,guest['machine'],plan,row['layout'],row['binding'],qemu)
        assert guest['observation']==observe_result(guest_dir,plan,row['layout'],row['binding'],wrong_native=control)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-compiler-dir',type=Path)
    parser.add_argument('--qemu-runtime',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    parser.add_argument('--smoke',action='store_true',help='Only first successful case on two boards; never full qualification')
    args = parser.parse_args()
    if args.verify_only:
        assert not any((args.kernel_compiler_dir,args.qemu_runtime,args.output,args.smoke))
        result = verify_saved(args.verify_only)
    else:
        assert args.kernel_compiler_dir and args.qemu_runtime and args.output
        result = run(args)
    print(json.dumps({k:result[k] for k in ('status','counts','original_counts','new_guest_executions') if k in result},sort_keys=True))
    return 0

if __name__=='__main__':
    try:
        raise SystemExit(main())
    except Exception:
        traceback.print_exc();raise SystemExit(1)
