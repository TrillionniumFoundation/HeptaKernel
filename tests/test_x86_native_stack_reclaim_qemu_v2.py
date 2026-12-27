#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual HIA restore -> old-stack recycling with retained physical/QMP evidence.

The bounded harness is one BSP, IF=0, masked PIC and no DMA/NMI. It has no
scheduler/interrupt resume roots for the task. Existing v1 and v5 stay frozen.
"""
from __future__ import annotations
import argparse
import base64
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native stack evidence requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_x86_native_page_recycle_qemu_v1 as base
import virtio_blk_legacy_support as elf_reader

require, identity, read, digest, write = base.require, base.identity, base.read, base.digest, base.write
BOOT = ROOT / 'tests/fixtures/x86_native_stack_reclaim_v2.S'
LINKER = ROOT / 'tests/fixtures/x86_native_stack_reclaim_v2.ld'
RESTORE = ROOT / 'src/x86_native_kernel_frame.hepta'
RETURNING = ROOT / 'tests/negative/x86_native_restore_return_v2.hepta'
SCHEMA = 'heptakernel.native-stack-reclaim-qemu.v2'
RECYCLE_TEXT = 'ddbe56f128f464b5646db1610afe202a4be1573e67d988a20bf144551e8b2e13'
RESTORE_TEXT = 'cff46eafd3a1e9fe2da10036041e67ab41f15fca0c4fce0a27b5e24d9e2b07b8'
GPRS = ('r15','r14','r13','r12','r11','r10','r9','r8','rbp','rdi','rsi','rdx','rcx','rbx','rax')
VALUES = tuple(0 if name == 'rbp' else 0x510000 + 0x111 * (index + 1) for index, name in enumerate(GPRS))
CASES = ('native', 'returning-restore', 'old-stack-target', 'old-generation')
DEBUG = {'native': b'THP', 'returning-restore': b'TUF', 'old-stack-target': b'TAF', 'old-generation': b'THGF'}
PATTERN, REUSED = 0x12345678a5a5f00d, 0xdeadbeefcafebabe
PREMISES = ['one BSP', 'IF=0 and PIC masked', 'no DMA/NMI',
            'closed caller without scheduler/IRQ resume roots', 'permanent disjoint control stack']


def inputs():
    result = base.inputs()
    for p in (Path(__file__), BOOT, LINKER, RESTORE, RETURNING, Path(elf_reader.__file__)):
        result[str(p.resolve())] = identity(p)
    return result


def decode(path):
    result = []
    for line in base.run(['objdump', '-d', '--no-show-raw-insn', path]).decode().splitlines():
        match = re.fullmatch(r'\s*([0-9a-f]+):\s+(\S+)(?:\s+(.*))?', line)
        if match:
            result.append((int(match[1], 16), match[2], (match[3] or '').split(' #', 1)[0].strip()))
    return result


def source_for(case, role):
    if role == 'restore':
        return (RETURNING if case == 'returning-restore' else RESTORE).read_bytes()
    return base.candidate_source('reuse-old-generation' if case == 'old-generation' else 'native').encode()


def provider_elf(raw):
    obj = elf_reader.elf(raw)
    require(obj['bits'] == 64 and obj['kind'] == 1 and
            set(obj['symbols']) == {'f0'} and obj['symbols']['f0']['info'] == 18,
            'Unexpected native provider symbol inventory')
    require(not any(row['size'] for row in obj['sections'].values() if row['type'] in (4,9)) and
            all(not row['size'] for name, row in obj['sections'].items() if row['flags'] & 2 and name != '.text'),
            'Native provider imports, relocation or allocated state differ')
    return obj


def compile_native(case, role, compiler, folder, report, built):
    source = source_for(case, role)
    if role == 'recycle':
        admitted, proof = base.alpha.normalize(source.decode())
        raw_input = admitted.encode()
    else:
        raw_input, proof = source, {'kind': 'unchanged qualified source'}
    source_path, input_path = folder / (role + '.hepta'), folder / (role + '-input.hepta')
    source_path.write_bytes(source)
    input_path.write_bytes(raw_input)
    value = {'source': identity(source_path), 'compiler_input': identity(input_path),
             'normalization': proof, 'compilations': []}
    built['providers'][role] = value
    for ordinal in (1, 2):
        process = subprocess.Popen([compiler], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env={'PATH': ''}, cwd=folder)
        report['actual_compiler_executions'] += 1
        timeout = False
        try:
            stdout, stderr = process.communicate(raw_input, timeout=60)
        except subprocess.TimeoutExpired:
            timeout = True
            process.kill()
            stdout, stderr = process.communicate(timeout=5)
        obj, err = folder / f'{role}-{ordinal}.o', folder / f'{role}-{ordinal}.stderr'
        obj.write_bytes(stdout)
        err.write_bytes(stderr)
        value['compilations'].append({'command': [compiler], 'environment': {'PATH': ''},
            'cwd': str(folder), 'returncode': process.returncode, 'timeout': timeout,
            'object': identity(obj), 'stderr': identity(err)})
        require(not timeout and process.returncode == 0 and not stderr and stdout.startswith(b'\x7fELF'),
                'Pinned compiler refused ' + case + '/' + role)
    raw = read(value['compilations'][0]['object'])
    require(raw == read(value['compilations'][1]['object']), 'Provider compilation is not reproducible')
    obj = provider_elf(raw)
    value['text_sha256'] = digest(obj['sections']['.text']['data'])
    value['text_bytes'] = obj['sections']['.text']['size']
    if role == 'restore' and case != 'returning-restore':
        require((value['text_sha256'], value['text_bytes']) == (RESTORE_TEXT, 300), 'Qualified restore changed')
    if role == 'recycle' and case != 'old-generation':
        require(value['text_sha256'] == RECYCLE_TEXT, 'Frozen v1 recycler changed')
    return value, obj


def restore_layout(path):
    obj = elf_reader.elf(Path(path).read_bytes())
    text, wrapper = obj['sections']['.text']['data'], obj['symbols']['f0']
    start, end = wrapper['value'], wrapper['value'] + wrapper['size']
    require(text[start:start+7] == bytes.fromhex('554889e54881ec'), 'Restore wrapper prologue differs')
    frame = struct.unpack_from('<I', text, start+7)[0]
    calls = [(at, op, args) for at, op, args in decode(path) if start <= at < end and op in ('call','callq')]
    require(len(calls) == 1 and 0 < frame <= 256, 'Restore wrapper has no unique bounded private call')
    at = calls[0][0]
    require(text[at] == 0xe8 and 0 <= at + 5 + struct.unpack_from('<i', text, at+1)[0] < start,
            'Restore private call does not enter its original complete core')
    return {'wrapper_offset': start, 'wrapper_bytes': wrapper['size'], 'wrapper_frame_bytes': frame,
            'private_call_offset': at, 'private_return_offset': at+5, 'old_private_return_slot': frame+24}


def at(image, address, size):
    return elf_reader.section_bytes_at(image, address, size)


def control_entry_binding(image, decoded):
    symbols = {name: row['value'] for name, row in image['symbols'].items()}
    address, end = symbols['control_entry'], symbols['control_entry_stack_admitted']
    start = address
    numbers = (15,14,13,12,11,10,9,8,5,7,6,2,1,3,0,4)
    for index, number in enumerate(numbers):
        raw = at(image, address, 7)
        wanted = symbols['observed_gprs'] + index * 8 if index < 15 else symbols['observed_control_rsp']
        require(raw[:3] == bytes((0x48 | (4 if number >= 8 else 0), 0x89, (number & 7) * 8 + 5)) and
                address + 7 + struct.unpack_from('<i', raw, 3)[0] == wanted,
                'Control entry must capture each complete incoming GPR before clobber or stack use')
        address += 7
    rows = [(where, op, args) for where, op, args in decoded if start <= where < end]
    require(rows and rows[0][0] == start and all(op in ('mov','movabs','lea','cmp','cmpq','jne') for _, op, _ in rows),
            'Control-entry pre-admission uses an unexpected operation or the stack')
    for _, op, args in rows:
        require(not re.search(r'\([^)]*%(?:rsp|rbp)[^)]*\)', args), 'Control-entry pre-admission accesses stack memory')
        if op not in ('cmp','cmpq'):
            require(not re.search(r',%(?:rsp|esp|sp|rbp|ebp|bp)$', args), 'Control-entry pre-admission changes a stack root')
        if op == 'jne':
            require(int(args.split()[0],16) in (symbols['alias_refused'], symbols['failure']),
                    'Unexpected pre-admission branch destination')
    tail = [(where, op, args) for where, op, args in rows if where >= address]
    require(len(tail) >= 3 and tail[0][1] == 'lea' and tail[0][2].endswith(',%r11') and
            tail[1][1:] == ('cmp', '%r11,%rsp') and tail[2][1] == 'jne' and
            int(tail[2][2].split()[0],16) == symbols['alias_refused'],
            'The first admission must compare actual RSP with the separate control stack')
    raw = at(image, tail[0][0], 7)
    require(raw[:3] == bytes.fromhex('4c8d1d') and
            tail[0][0] + 7 + struct.unpack_from('<i',raw,3)[0] == symbols['control_stack_top'],
            'RSP admission target is not the permanent control stack')
    require(at(image,end,1) == b'\x9c', 'First admitted stack operation must be the explicit RFLAGS observation')
    return {'start': start, 'end': end, 'bytes': end-start, 'sha256': digest(at(image,start,end-start)),
            'incoming_gprs_captured_before_stack_use': 15, 'rsp_captured_before_stack_use': True,
            'first_stack_use_after_exact_disjoint_rsp_check': True}


def build_case(name, compiler, folder, report):
    folder.mkdir()
    built = {'name': name, 'providers': {}, 'machines': []}
    report['cases'].append(built)
    for role in ('recycle','restore'):
        compile_native(name, role, compiler, folder, report, built)
    layout = restore_layout(built['providers']['restore']['compilations'][0]['object']['path'])
    built['restore_layout'] = layout
    aliases = {'recycle': 'page_recycle', 'restore': 'hia_restore_frame'}
    objects = []
    for role, alias in aliases.items():
        src = built['providers'][role]['compilations'][0]['object']['path']
        target = folder / (role + '-link.o')
        argv = ['objcopy','--redefine-sym','f0='+alias]
        if role == 'restore':
            argv += ['--add-symbol', 'hia_restore_private_return=.text:0x%x,global' % layout['private_return_offset']]
        argv += [src,target]
        base.run(argv)
        require(base.text(src) == base.text(target), 'Symbol alias changed complete native text')
        built['providers'][role]['linked_object'] = identity(target)
        objects.append(target)
    observer, guest, image_path = folder/'observer.o', folder/'guest.elf', folder/'guest32.elf'
    flags = ['-DRESTORE_PRIVATE_SLOT='+str(layout['old_private_return_slot'])]
    if name == 'old-stack-target': flags.append('-DRESTORE_STACK_ALIAS=1')
    command = ['cc','-m64','-c','-nostdlib','-fno-pie',*flags,str(BOOT),'-o',str(observer)]
    base.run(command)
    built['observer_command'] = [base.ACTIVE_TOOLS['cc'], *command[1:]]
    base.run(['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',LINKER,'-o',guest,observer,*objects])
    base.run(['objcopy','-O','elf32-i386',guest,image_path])
    built.update(observer=identity(observer),guest=identity(guest),image=identity(image_path))
    binding = image_binding(built)
    built['binding'] = binding
    return built


def image_binding(built):
    images = [elf_reader.elf(read(built[key])) for key in ('guest','image')]
    require([image['bits'] for image in images] == [64,32] and all(image['kind'] == 2 for image in images),
            'Expected matching linked ELF64 and booted ELF32')
    allocated = lambda image: {n:(r['address'],r['size'],r['type'],r['flags'],r['data'])
                             for n,r in image['sections'].items() if r['flags'] & 2}
    require(allocated(images[0]) == allocated(images[1]), 'ELF conversion changed allocated bytes or storage')
    image = images[0]
    symbols = {n:r['value'] for n,r in image['symbols'].items()}
    require(symbols['pool'] == symbols['slab'] + 45056 and symbols['old_stack_bottom'] == symbols['pool'] and
            symbols['old_stack_top'] == symbols['pool'] + 16384 and symbols['pool_end'] == symbols['pool'] + 262144 and
            symbols['pool_end'] <= 0x200000 and symbols['slab'] % 4096 == 0,
            'Old stack does not occupy exactly four pages of the established owner arena')
    require(symbols['control_stack'] >= symbols['pool_end'] + 16 and
            symbols['control_stack_top'] - symbols['control_stack'] == 65536 and
            symbols['control_stack_top'] % 16 == 0 and symbols['reused_snapshot'] >= symbols['control_guard_high'] + 16,
            'Permanent control/snapshot storage overlaps reclaimable pages')
    bindings = {}
    for role, alias in (('recycle','page_recycle'),('restore','hia_restore_frame')):
        raw = elf_reader.elf(read(built['providers'][role]['compilations'][0]['object']))
        text = raw['sections']['.text']['data']
        start = symbols[alias] - raw['symbols']['f0']['value']
        require(all(at(value,start,len(text)) == text for value in images), 'Whole native provider differs in linked image')
        bindings[role] = {'start':start,'bytes':len(text),'sha256':digest(text)}
    call = at(image,symbols['native_restore_call'],5)
    require(call[0] == 0xe8 and symbols['native_restore_call']+5 == symbols['old_unexpected_return'] and
            symbols['native_restore_call']+5+struct.unpack_from('<i',call,1)[0] == symbols['hia_restore_frame'],
            'Terminal caller does not directly call the unchanged native restore wrapper')
    layout = built['restore_layout']
    require(symbols['hia_restore_private_return'] == bindings['restore']['start'] + layout['private_return_offset'],
            'Private return observation symbol differs')
    frame_rsp = symbols['old_stack_top'] if built['name']=='old-stack-target' else symbols['control_stack_top']
    frame = struct.pack('<20Q',*VALUES,symbols['control_entry'],24,2,frame_rsp,16)
    require(symbols['restore_frame_end'] - symbols['restore_frame'] == 160 and
            at(image,symbols['restore_frame'],160) == frame and
            all(not (symbols['old_stack_bottom'] <= value < symbols['old_stack_top']) for value in VALUES),
            'Restore frame retains an old stack root or differs from the complete intended frame')
    prefix = control_entry_binding(image,decode(built['guest']['path']))
    return {'symbols':symbols,'providers':bindings,'control_entry':prefix,
            'restore_frame_sha256':digest(frame),'restore_frame_bytes':160,
            'reclaimable_stack_bytes':16384,'permanent_control_stack_bytes':65536}


class Monitor:
    def __init__(self, sock, path):
        self.sock = sock
        sock.settimeout(10)
        self.stream = sock.makefile('rwb', buffering=0)
        self.log = Path(path).open('wb')
        self.next_id = 0
        greeting = self.receive()
        require('QMP' in greeting, 'Missing QMP greeting')
        self.command('qmp_capabilities')

    def record(self, direction, raw):
        self.log.write((json.dumps({'direction':direction,'base64':base64.b64encode(raw).decode()},sort_keys=True)+'\n').encode())
        self.log.flush()

    def receive(self):
        line = self.stream.readline(1 << 20)
        require(line and line.endswith(b'\n'), 'Incomplete or oversized QMP record')
        self.record('receive',line)
        value = json.loads(line)
        require(type(value) is dict, 'QMP payload is not an object')
        return value

    def command(self, name, arguments=None):
        self.next_id += 1
        request = {'execute':name,'id':self.next_id}
        if arguments is not None: request['arguments']=arguments
        raw = (json.dumps(request,separators=(',',':'))+'\n').encode()
        self.record('send',raw)
        self.stream.write(raw)
        while True:
            value = self.receive()
            if 'event' in value: continue
            require(value.get('id') == self.next_id and 'return' in value and 'error' not in value,
                    'QMP reply does not match the exact request')
            return value['return']

    def close(self):
        self.stream.close()
        self.sock.close()
        self.log.close()


def guest_command(machine,built,qemu,folder,fd):
    return [qemu,'-machine',machine,'-cpu','qemu64','-smp','1','-m','64M','-accel','tcg',
            '-icount','shift=3,align=off,sleep=off','-display','none','-serial','none','-monitor','none',
            '-no-reboot','-nodefaults','-no-user-config','-device','isa-debug-exit,iobase=0xf4,iosize=0x04',
            '-debugcon','file:'+str(folder/'debug.log'),'-global','isa-debugcon.iobase=0xe9',
            '-kernel',built['image']['path'],'-chardev','socket,id=qmp,fd='+str(fd),
            '-mon','chardev=qmp,mode=control','-S']


def run_machine(machine,built,qemu,folder,report):
    folder.mkdir()
    parent,child=socket.socketpair()
    process=monitor=None
    stdout,stderr=(folder/'qemu.stdout').open('wb'),(folder/'qemu.stderr').open('wb')
    fd=child.fileno()
    result={'machine':machine,'folder':str(folder),'qmp_fd':fd,'started_ns':time.monotonic_ns(),
            'command':guest_command(machine,built,qemu,folder,fd),'dumps':[]}
    built['machines'].append(result)
    try:
        process=subprocess.Popen(result['command'],stdout=stdout,stderr=stderr,pass_fds=(fd,))
        report['actual_guest_boots']+=1
        child.close()
        monitor=Monitor(parent,folder/'qmp-wire.jsonl')
        monitor.command('cont')
        deadline=time.monotonic()+45
        expected=DEBUG[built['name']]
        while time.monotonic()<deadline:
            require(process.poll() is None,'Stack guest exited before observation')
            debug=(folder/'debug.log').read_bytes() if (folder/'debug.log').exists() else b''
            require(expected.startswith(debug),'Unexpected actual stack observer output: '+repr(debug))
            if debug==expected: break
            time.sleep(0.01)
        else: raise ValueError('Stack guest did not complete within 45 seconds')
        time.sleep(0.01)
        monitor.command('stop')
        result['cpu_text']=monitor.command('human-monitor-command',{'command-line':'info registers'})
        result['vm_status']=monitor.command('query-status')
        symbols=built['binding']['symbols']
        for name,start,length in (('image',symbols['__kernel_start'],symbols['__bss_start']-symbols['__kernel_start']),
                                  ('bss',symbols['__bss_start'],symbols['__bss_end']-symbols['__bss_start'])):
            target=folder/(name+'.bin')
            monitor.command('pmemsave',{'val':start,'size':length,'filename':str(target)})
            result['dumps'].append({'name':name,'address':start,'bytes':length,'artifact':identity(target)})
        monitor.command('quit')
        result['returncode']=process.wait(timeout=10)
        require(result['returncode']==0,'QMP quit failed')
    finally:
        if process is not None and process.poll() is None:
            process.kill();process.wait(timeout=5)
        result['process_returncode']=process.returncode if process else None
        if monitor: monitor.close()
        else: parent.close()
        child.close()
        stdout.close();stderr.close()
        result['finished_ns']=time.monotonic_ns()
        for key,name in (('stdout','qemu.stdout'),('stderr','qemu.stderr'),('debug','debug.log'),('wire','qmp-wire.jsonl')):
            if (folder/name).is_file():result[key]=identity(folder/name)
        write(folder/'machine.json',result)
    return result


def cpu_fields(raw):
    fields={}
    for name in ('RSP','RBP','RIP','RFL','CR0','CR3','CR4','EFER','CS','SS'):
        values=re.findall(r'\b'+name+r'\s*=([0-9a-f]+)',raw,re.I)
        require(len(values)==1,'Missing or repeated CPU field '+name)
        fields[name.lower()]=int(values[0],16)
    return fields


def verify_wire(machine):
    requests=[];replies={};greetings=0;pending=None
    for line in read(machine['wire']).splitlines():
        row=json.loads(line)
        require(set(row)=={'direction','base64'} and row['direction'] in ('send','receive'),'Bad QMP wire row')
        raw=base64.b64decode(row['base64'],validate=True)
        require(raw.endswith(b'\n') and len(raw)<1<<20,'Incomplete or oversized retained QMP record')
        value=json.loads(raw)
        require(type(value) is dict,'QMP payload is not an object')
        if row['direction']=='send':
            require(greetings==1 and pending is None and type(value.get('id')) is int and value['id']==len(requests)+1,
                    'QMP request precedes greeting or overlaps an unfinished request')
            requests.append(value);pending=value['id']
        elif 'QMP' in value:
            require(greetings==0 and not requests and not replies,'Late or repeated QMP greeting')
            greetings+=1
        elif 'event' in value:
            require(greetings==1 and 'return' not in value and 'error' not in value and 'id' not in value,
                    'QMP event conceals a response')
        else:
            require(type(value.get('id')) is int and value['id']==pending and value['id'] not in replies,
                    'Repeated, out-of-order or unbound QMP reply')
            replies[value['id']]=value;pending=None
    expected=[{'execute':'qmp_capabilities'}, {'execute':'cont'}, {'execute':'stop'},
              {'execute':'human-monitor-command','arguments':{'command-line':'info registers'}},
              {'execute':'query-status'}]
    expected += [{'execute':'pmemsave','arguments':{'val':row['address'],'size':row['bytes'],
                 'filename':row['artifact']['path']}} for row in machine['dumps']]
    expected += [{'execute':'quit'}]
    expected=[dict(row,id=index+1) for index,row in enumerate(expected)]
    require(greetings==1 and pending is None and requests==expected and set(replies)==set(range(1,len(expected)+1)),
            'QMP command/reply inventory changed')
    for request in requests:
        reply=replies[request['id']]
        require(set(reply)=={'return','id'},'QMP failure or unexpected response field')
        if request['execute'] not in ('human-monitor-command','query-status'):
            require(type(reply['return']) is dict and not reply['return'],
                    'QMP command acknowledgement is not an empty object')
    require(replies[4]['return']==machine['cpu_text'] and replies[5]['return']==machine['vm_status'],
            'Saved CPU/status differs from the raw QMP reply')


def verify_machine(machine,built,qemu):
    symbols=built['binding']['symbols']
    folder=Path(built['image']['path']).parent/machine['machine']
    require(machine['folder']==str(folder) and
            all(machine[key]['path']==str(folder/name) for key,name in
                (('stdout','qemu.stdout'),('stderr','qemu.stderr'),('debug','debug.log'),('wire','qmp-wire.jsonl'))),
            'Saved machine artifact role differs')
    require(machine['command']==guest_command(machine['machine'],built,qemu,Path(machine['folder']),machine['qmp_fd']) and
            machine['machine'] in ('pc','q35') and machine['returncode']==machine['process_returncode']==0 and
            all(type(machine[key]) is int for key in ('qmp_fd','started_ns','finished_ns','returncode','process_returncode')) and
            machine['qmp_fd']>=0 and machine['finished_ns']>machine['started_ns'],
            'Actual command or process completion changed')
    require(json.loads((Path(machine['folder'])/'machine.json').read_bytes())==machine,'Saved machine receipt differs')
    require(read(machine['debug'])==DEBUG[built['name']] and not read(machine['stdout']) and not read(machine['stderr']),
            'Guest process output differs')
    require(machine['vm_status']['status']=='paused' and machine['vm_status']['running'] is False,'Guest was not stopped')
    require([row['name'] for row in machine['dumps']]==['image','bss'],'Physical dump inventory differs')
    expected_ranges=[(symbols['__kernel_start'],symbols['__bss_start']-symbols['__kernel_start']),
                     (symbols['__bss_start'],symbols['__bss_end']-symbols['__bss_start'])]
    for row,expected in zip(machine['dumps'],expected_ranges,strict=True):
        require(row['artifact']['path']==str(folder/(row['name']+'.bin')) and
                (row['address'],row['bytes'])==expected and len(read(row['artifact']))==row['bytes'],
                'Physical dump range or artifact role differs')
    verify_wire(machine)
    image_data,bss=(read(row['artifact']) for row in machine['dumps'])
    image=elf_reader.elf(read(built['guest']))
    for row in image['sections'].values():
        if row['flags']&2 and row['size'] and row['type']!=8:
            start=row['address']-symbols['__kernel_start']
            require(image_data[start:start+row['size']]==row['data'],'Loaded code/frame bytes changed')
    def contents(name,length):
        offset=symbols[name]-symbols['__bss_start']
        require(0<=offset<=len(bss)-length,'Observation leaves the complete BSS snapshot')
        return bss[offset:offset+length]
    def word(name):return struct.unpack('<Q',contents(name,8))[0]
    cpu=cpu_fields(machine['cpu_text'])
    require(cpu['cs']==24 and cpu['ss']==16 and cpu['cr3']==symbols['pml4'] and cpu['cr4']==0x20 and
            cpu['cr0']&0x80010001==0x80010001 and cpu['efer']==0x500 and not cpu['rfl']&0x600 and
            symbols['finished']<=cpu['rip']<symbols['finished_end'],'Unexpected final architectural state')
    require(word('observed_old_rsp')==symbols['old_stack_top'],'Task did not run on the actual owned stack')
    ledger=struct.unpack('<64Q',contents('slab',4096)[3584:4096])
    require(ledger[4:]==(5120,)*60,'Unrelated ownership ledger entries changed')
    require(contents('pool',262144)[16384:]==struct.pack('<Q',PATTERN)*30720,'Unrelated physical pages changed')
    require(word('control_guard_low')==0x1122334455667788 and word('control_guard_high')==0x8877665544332211,
            'Permanent control stack guard changed')
    expected_counts={'native':52,'returning-restore':8,'old-stack-target':8,'old-generation':9}
    require(word('call_count')==expected_counts[built['name']],'Native call inventory differs')
    if built['name']=='returning-restore':
        require(word('unexpected_return')==1 and word('handoff_admitted')==0 and word('observed_control_rsp')==0 and
                ledger[:4]==(5633,)*4 and cpu['rsp']==symbols['old_stack_top'] and word('failed')==1,
                'Returning-provider refusal did not preserve retired old-stack ownership')
    else:
        require(contents('observed_gprs',120)==struct.pack('<15Q',*VALUES) and word('unexpected_return')==0,
                'HIA restore did not replace every saved GPR including the old RBP root')
        if built['name']=='old-stack-target':
            require(word('alias_rejection')==1 and word('observed_control_rsp')==symbols['old_stack_top'] and
                    word('handoff_admitted')==0 and ledger[:4]==(5633,)*4 and cpu['rsp']==symbols['old_stack_top'] and
                    word('failed')==1,'Old-stack RSP was not refused before recycling')
        else:
            require(word('observed_control_rsp')==cpu['rsp']==symbols['control_stack_top'] and cpu['rbp']==0 and
                    word('alias_rejection')==0 and word('handoff_admitted')==1 and
                    not word('observed_control_flags')&0x600 and
                    word('observed_old_return')==symbols['old_unexpected_return'] and
                    word('observed_private_return')==symbols['hia_restore_private_return'],
                    'Independent post-restore control admission differs')
            if built['name']=='old-generation':
                require(word('generation_rejection')==1 and ledger[:4]==(5120,5633,5633,5633) and
                        contents('old_stack_bottom',4096)==bytes(4096) and word('failed')==1,
                        'Incorrect generation publication was not detected')
            else:
                require(ledger[:4]==(7168,)*4 and contents('old_stack_bottom',16384)==bytes(16384) and
                        contents('reused_snapshot',16384)==struct.pack('<Q',REUSED)*2048 and
                        all(word(key)==4 for key in ('first_recycled_pages','reused_pages','second_recycled_pages')) and
                        word('completed')==1 and word('failed')==word('generation_rejection')==0,
                        'Complete old-stack scrub/reuse/release observation differs')
    if built['name']!='native':
        require(word('completed')==word('first_recycled_pages')==word('reused_pages')==word('second_recycled_pages')==0,
                'Negative control received successful page-reuse credit')
    return {'machine':machine['machine'],'case':built['name'],'status':'PASS',
            'old_stack_pages_reused':4 if built['name']=='native' else 0,
            'native_recycle_transitions':8 if built['name']=='native' else 0,
            'native_restore_handoff':built['name']!='returning-restore',
            'control_stack_admitted':built['name'] in ('native','old-generation')}


def artifact_roles(built):
    folder=Path(built['image']['path']).parent
    require(folder.is_absolute() and folder.name==built['name'] and
            all(built[key]['path']==str(folder/name) for key,name in
                (('observer','observer.o'),('guest','guest.elf'),('image','guest32.elf'))),
            'Case image or observer artifact role differs')
    for role,value in built['providers'].items():
        require(all(value[key]['path']==str(folder/name) for key,name in
                    (('source',role+'.hepta'),('compiler_input',role+'-input.hepta'),
                     ('linked_object',role+'-link.o'))), 'Provider input or linked-object role differs')
        for ordinal,row in enumerate(value['compilations'],1):
            require(row['cwd']==str(folder) and row['object']['path']==str(folder/f'{role}-{ordinal}.o') and
                    row['stderr']['path']==str(folder/f'{role}-{ordinal}.stderr'),
                    'Provider compilation output role differs')


def verify_observer(built):
    """Reproduce frozen assembly and complete links without HIA/guest calls."""
    flags=['-DRESTORE_PRIVATE_SLOT='+str(built['restore_layout']['old_private_return_slot'])]
    if built['name']=='old-stack-target':flags.append('-DRESTORE_STACK_ALIAS=1')
    prefix=['-m64','-c','-nostdlib','-fno-pie',*flags,str(BOOT),'-o']
    require(built['observer_command']==[base.ACTIVE_TOOLS['cc'],*prefix,built['observer']['path']],
            'Independent observer command differs')
    with tempfile.TemporaryDirectory(prefix='stack-v2-observer-replay-') as temporary:
        folder=Path(temporary)
        observer,guest,image=(folder/name for name in ('observer.o','guest.elf','guest32.elf'))
        base.run(['cc',*prefix,observer])
        require(observer.read_bytes()==read(built['observer']),
                'Observer object differs from the frozen assembly source')
        objects=[built['providers'][role]['linked_object']['path'] for role in ('recycle','restore')]
        base.run(['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
                  '-T',LINKER,'-o',guest,observer,*objects])
        require(guest.read_bytes()==read(built['guest']),
                'Complete linked guest differs from the frozen observer and providers')
        base.run(['objcopy','-O','elf32-i386',guest,image])
        require(image.read_bytes()==read(built['image']),
                'Boot image differs from the reproduced complete linked guest')


def verify(value):
    report=json.loads(Path(value).read_bytes()) if isinstance(value,(str,Path)) else value
    require(report['schema']==SCHEMA and report['status']=='PASS' and report['source_inputs']==inputs(),
            'Campaign source/identity changed')
    require(report['compiler_qualification']==base.bootstrap.validate_compiler(Path(report['compiler_directory'])) and
            report['compiler']==identity(Path(report['compiler_directory'])/'compiler-rebuilt-2'),
            'Locked compiler identity or execution role changed')
    require(report['qemu']==base.qemu_runtime(report['qemu']['directory']),'Locked QEMU runtime changed')
    read(report['compiler'])
    require(set(report['tools'])=={'cc','ld','objcopy','nm','readelf','objdump'},'Tool inventory differs')
    for row in report['tools'].values():read(row)
    base.ACTIVE_TOOLS.clear();base.ACTIVE_TOOLS.update({key:row['path'] for key,row in report['tools'].items()})
    require([case['name'] for case in report['cases']]==list(CASES),'Campaign case inventory differs')
    require(len({str(Path(case['image']['path']).parent.parent) for case in report['cases']})==1,
            'Case images do not share their original output root')
    receipts=[]
    for built in report['cases']:
        require(set(built['providers'])=={'recycle','restore'},'Provider inventory differs')
        artifact_roles(built)
        for role,value in built['providers'].items():
            source=source_for(built['name'],role)
            normalized,proof=base.alpha.normalize(source.decode()) if role=='recycle' else (source.decode(),{'kind':'unchanged qualified source'})
            require(read(value['source'])==source and read(value['compiler_input'])==normalized.encode() and
                    value['normalization']==proof,'Provider source admission changed')
            require(len(value['compilations'])==2,'Missing repeated native compilation')
            for row in value['compilations']:
                require(row['command']==[report['compiler']['path']] and row['environment']=={'PATH':''} and
                        row['returncode']==0 and row['timeout'] is False and not read(row['stderr']),
                        'Compiler observation differs')
            raw=read(value['compilations'][0]['object'])
            require(raw==read(value['compilations'][1]['object']),'Repeated native objects differ')
            text=provider_elf(raw)['sections']['.text']['data']
            linked=elf_reader.elf(read(value['linked_object']))['sections']['.text']['data']
            require(text==linked and digest(text)==value['text_sha256'] and len(text)==value['text_bytes'],
                    'Provider symbol alias changed its machine code')
            if role=='restore' and built['name']!='returning-restore':
                require((digest(text),len(text))==(RESTORE_TEXT,300),'Qualified restore object changed')
            if role=='recycle' and built['name']!='old-generation':
                require(digest(text)==RECYCLE_TEXT,'Original v1 native recycler changed')
        require(built['restore_layout']==restore_layout(built['providers']['restore']['compilations'][0]['object']['path']),
                'Restore call-stack binding changed')
        verify_observer(built)
        require(built['binding']==image_binding(built),'Linked image binding changed')
        require([row['machine'] for row in built['machines']]==['pc','q35'],'Machine pair differs')
        receipts.extend(verify_machine(row,built,report['qemu']['wrapper']['path']) for row in built['machines'])
    require(report['actual_compiler_executions']==16 and report['actual_guest_boots']==8 and
            report['positive_guest_boots']==2 and report['negative_control_boots']==6 and
            report['physical_observations']==receipts,'Execution/observation inventory differs')
    require(report['production_adoption'] is False and report['v5_task_stack_reclamation'] is False and
            report['general_smp_grace_period'] is False and report['full_linux_acceptance']=='HOLD' and
            report['premises']==PREMISES,
            'Unsupported lifecycle scope')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir',type=Path)
    parser.add_argument('--qemu-runtime',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args()
    if args.verify_report:
        require(not any((args.compiler_dir,args.qemu_runtime,args.output)),'Saved replay does not launch a campaign')
        result=verify(args.verify_report)
        print(json.dumps({'status':'PASS','retained_guest_boots':result['actual_guest_boots'],'new_guest_boots':0,
                          'new_hia_compiler_executions':0,'observer_reassemblies':len(result['cases']),
                          'guest_relinks':len(result['cases']),'elf_conversions':len(result['cases'])}))
        return
    require(all((args.compiler_dir,args.qemu_runtime,args.output)),'All execution inputs are required')
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report={'schema':SCHEMA,'status':'FAIL','cases':[],'actual_compiler_executions':0,'actual_guest_boots':0,
            'positive_guest_boots':0,'negative_control_boots':0,'physical_observations':[],
            'production_adoption':False,'v5_task_stack_reclamation':False,'general_smp_grace_period':False,
            'full_linux_acceptance':'HOLD','premises':PREMISES}
    try:
        report.update(source_inputs=inputs(),compiler_directory=str(args.compiler_dir.resolve()),
                      compiler_qualification=base.bootstrap.validate_compiler(args.compiler_dir.resolve()),
                      compiler=identity(args.compiler_dir.resolve()/'compiler-rebuilt-2'),
                      qemu=base.qemu_runtime(args.qemu_runtime))
        report['tools']={name:identity(shutil.which(name)) for name in ('cc','ld','objcopy','nm','readelf','objdump')}
        base.ACTIVE_TOOLS.clear();base.ACTIVE_TOOLS.update({key:row['path'] for key,row in report['tools'].items()})
        for name in CASES:
            built=build_case(name,report['compiler']['path'],output/name,report)
            for machine in ('pc','q35'):
                actual=run_machine(machine,built,report['qemu']['wrapper']['path'],output/name/machine,report)
                receipt=verify_machine(actual,built,report['qemu']['wrapper']['path'])
                report['physical_observations'].append(receipt)
                report['positive_guest_boots' if name=='native' else 'negative_control_boots']+=1
                print(json.dumps(receipt,sort_keys=True),flush=True)
        report['status']='PASS'
        verify(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        write(output/'report.json',report)


if __name__=='__main__':main()
