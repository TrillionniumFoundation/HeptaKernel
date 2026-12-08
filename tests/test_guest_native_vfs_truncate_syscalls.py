#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual file exec, raw SYSCALL, and complete-state native ftruncate witnesses."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests')); sys.path.insert(0, str(ROOT))
import test_guest_native_raw_file_exec as raw
import vfs_truncate_exec_scenario as scenario
import vfs_truncate_syscall_support as support
import test_x86_vfs_truncate_syscalls as host
from build_guest_open import compile_object, run, sha, symbols

SOURCE = 'src/x86_vfs_truncate_syscalls.hepta'
OBSERVER = 'tests/fixtures/vfs_truncate_syscall_observer.S'
FAULTS = 'tests/fixtures/vfs_truncate_faults.inc.S'
FIRST = 38
U64 = (1 << 64) - 1
CASES = {'ok': (None, None), 'bad-canary': ('bad-canary', None),
         'bad-pin': ('bad-pin', None), 'active-writer': ('active-writer', None),
         'bad-pin-unchecked': ('bad-pin', 'skip-pin'),
         'active-writer-unchecked': ('active-writer', 'skip-writer'),
         **{name: (None, name) for name in ('omit-zero', 'omit-size', 'omit-epoch', 'full-width-fd', 'ignore-write-mode')}}


def frozen():
    names = set(raw.frozen())
    names.update((SOURCE, OBSERVER, FAULTS, scenario.PROGRAM,
                  'arch/x86_64/vfs_guest_open_truncate.inc.S', 'Makefile',
                  'tools/vfs_native_truncate_syscalls.mk', '.github/workflows/native-vfs-truncate-syscalls.yml'))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file(): names.add(str(path.relative_to(ROOT)))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    records = []
    def replace(name, before, after, reason):
        path = ROOT / name; assert path.read_bytes() == before
        base = out / 'derivations' / str(len(records))
        old = base / 'original' / name; new = base / 'derived' / name
        old.parent.mkdir(parents=True, exist_ok=True); new.parent.mkdir(parents=True, exist_ok=True)
        old.write_bytes(before); new.write_bytes(after); path.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                            original=str(old), derived=str(new), reason=reason))
    name = 'tests/guest_file_exec_program.S'; before = (ROOT / name).read_bytes()
    replace(name, before, (ROOT / scenario.PROGRAM).read_bytes(), 'Independent 26-call ftruncate ELF; original argc/auxv/BSS and complete integer-register checks retained.')
    name = 'arch/x86_64/vfs_guest_open.inc.S'; before = (ROOT / name).read_bytes()
    marker = b'gopen_dispatch:\n'; assert before.count(marker) == 1
    replace(name, before, before.replace(marker, marker + b'#include "../../tests/fixtures/vfs_truncate_faults.inc.S"\n'),
            'Negative-only impossible-state injection before the unchanged transaction snapshot; normal image emits no instructions.')
    name = 'arch/x86_64/vfs_guest_file_exec.inc.S'; before = (ROOT / name).read_bytes()
    old = b'cmpq %rax, 0x601ff8'; assert before.count(old) == 1
    replace(name, before, before.replace(old, b'cmpq %rax, 0x601fa0'),
            'Observe the actual new program canary below its argument scratch; keep the exact comparison.')
    records.extend(raw.derive(out / 'raw-derivations'))
    name = raw.FIXTURE; before = (ROOT / name).read_bytes()
    old = b"    movabsq $0x735441434b475541, %rax\n    cmpq %rax, 0x601ff8\n    jne gopen_bad_state\n"
    new = b"""    movabsq $0x735441434b475541, %rax
    cmpq $0, gopen_state+9008(%rip)
    jne .Ltruncate_published_canary
    cmpq %rax, 0x601ff8
    jne gopen_bad_state
    jmp .Ltruncate_canary_admitted
.Ltruncate_published_canary:
    cmpq %rax, 0x601fa0
    jne gopen_bad_state
.Ltruncate_canary_admitted:
"""
    assert before.count(old) == 1
    replace(name, before, before.replace(old, new), 'Both pre-exec and published-program canaries remain exact; original unsupported-combination guard remains unchanged.')
    return records


def program(fault):
    stem = Path('build/truncate-program'); flags = []
    if fault: flags = ['-DHEPTAKERNEL_TRUNCATE_' + fault.replace('-', '_').upper() + '=1']
    run('cc', *flags, '-c', '-m64', '-nostdlib', '-fno-pie', 'tests/guest_file_exec_program.S', '-o', stem.with_suffix('.o'))
    linker = stem.with_suffix('.ld')
    linker.write_text('SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n')
    run('ld', '-T', linker, '-o', stem.with_suffix('.elf'), stem.with_suffix('.o'))
    image = raw.initial.elf_image(raw.text_section(stem.with_suffix('.elf'))[1])
    stem.with_suffix('.bin').write_bytes(image); table = symbols(stem.with_suffix('.elf'))
    sites = sorted((int(n.removeprefix('exec_site_')), a) for n, a in table.items() if n.startswith('exec_site_'))
    assert len(sites) == 26
    for i, a in sites:
        assert image[a-0x400000:a-0x400000+2] == b'\x0f\x05' and table['exec_return_' + str(i)] == a + 2
    return image, table, sites


def decode_model(state):
    model = raw.initial.Model()
    for fd in range(8):
        epoch, obj, mode, reserved = host.get(state, fd * 32, 4)
        model.fds[fd] = [epoch, obj - 1 if obj else None, bool(host.get(state, 264 + fd * 16))]
    for ofd in range(8):
        epoch, inode, cursor, mode, flags, refs = host.get(state, 384 + ofd * 48, 6)
        model.ofds[ofd] = [epoch, inode - 1 if inode else None, cursor, mode, flags, refs]
    for inode in range(2):
        at = 768 + inode * 4112; epoch, length = host.get(state, at, 2)
        model.inodes[inode] = [epoch, length, bytearray(state[at + 16:at + 4112])]
    return model


def truncate_effect(q, state, defect):
    """Predict each deliberate source defect without invoking any native object."""
    working = state
    if defect == 'full-width-fd' and host.get(q, 32) <= host.MAX and host.get(q, 24) >= 8:
        return -9, state
    if defect == 'ignore-write-mode':
        fd = host.get(q, 24) & 0xffffffff
        if fd < 8 and host.get(state, fd * 32 + 8):
            obj = host.get(state, fd * 32 + 8)
            # Only the entry's permission branch is bypassed; canonical graph
            # and pin still consume the real read-only mode unchanged.
            base = 768 + (host.get(state, 384 + (obj-1)*48 + 8)-1)*4112
            if host.get(q, 32) <= 4096 and host.pin_valid(state) and not host.active_writer(state):
                length = host.get(q, 32); old = host.get(state, base+8); epoch = host.get(state, base)
                if old == length: return 0, state
                after = bytearray(state); lo, hi = sorted((length, old))
                after[base+16+lo:base+16+hi] = bytes(hi-lo); struct.pack_into('<2Q', after, base, epoch+1, length)
                return 0, bytes(after)
    if defect == 'skip-pin':
        active = host.get(state, 9008)
        working = host.with_word(state, 9016, host.get(state, 768 + (active-1)*4112) if active else 0)
    if defect == 'skip-writer':
        working = host.with_word(host.with_word(state, 9008, 0), 9016, 0)
    code, reply, after = host.expected(q, b'?' * 96, working)
    assert code == 0; value = host.signed(host.get(reply))
    if defect in ('skip-pin', 'skip-writer'): after = after[:8992] + state[8992:]
    if value == 0 and defect in ('omit-zero', 'omit-size', 'omit-epoch'):
        fd = host.get(q, 24) & 0xffffffff; obj = host.get(state, fd*32 + 8)
        inode = host.get(state, 384 + (obj-1)*48 + 8); base = 768 + (inode-1)*4112
        changed = bytearray(after)
        if defect == 'omit-zero': changed[base+16:base+4112] = state[base+16:base+4112]
        if defect == 'omit-size': changed[base+8:base+16] = state[base+8:base+16]
        if defect == 'omit-epoch': changed[base:base+8] = state[base:base+8]
        after = bytes(changed)
    return value, after


def predicted_history(image, fault, defect):
    planned = scenario.sequence(image); model = raw.initial.Model(); pin = host.words(host.PIN, 1, 0, 0)
    rows, history = [], []; stop = None
    for phase, item in enumerate(planned):
        kind, nr, a, b, c, d, wanted, payload = item
        before = model.encode() + pin
        if phase == FIRST and fault == 'bad-pin':
            before = host.with_word(before, 9016, host.get(before, 9016) ^ 1)
        if phase == FIRST and fault == 'active-writer':
            obj = model.fds[6][1]; model.ofds[obj][3] = 3; before = model.encode() + pin
        pin = before[8992:]
        if phase == FIRST and fault == 'bad-canary':
            rows.append(item); stop = 'canary'; break
        actual, actual_payload = wanted, payload
        if nr == 77:
            q = host.saved(a, b)
            actual, after = truncate_effect(q, before, defect if phase >= FIRST else None)
            model = decode_model(after); pin = after[8992:]
        elif nr == 59:
            if wanted == 0:
                raw.initial.close_exec(model); pin = host.words(host.PIN, 2, 1, model.inodes[0][0])
        elif nr in (0, 1, 17, 18):
            operation = {0:3, 1:4, 17:5, 18:6}[nr]
            actual, observed = model.operate(operation, a, c, d, user=payload if nr in (1,18) else bytes(c))
            if nr in (0,17) and actual >= 0: actual_payload = observed[:actual]
        elif nr == 8:
            actual, _ = model.operate(7, a, b, c)
        elif nr == 257:
            if wanted != -26: actual, _ = model.operate(0, 2 if b == raw.initial.BETA else 1, (c&3)+1, c&1536, int(bool(c&raw.initial.CLO)))
        elif nr == 32: actual, _ = model.operate(1, a)
        elif nr == 3: actual, _ = model.operate(2, a)
        elif nr == 72:
            if kind == 'setfd': model.fds[a & 0xffffffff][2] = bool(c & 1)
            else: actual = -9 if a >= 8 or model.fds[a][1] is None else int(model.fds[a][2])
        elif nr != 60: raise AssertionError(item)
        after = model.encode() + pin
        rows.append((kind,nr,a,b,c,d,actual,actual_payload))
        history.append(dict(phase=phase,case=rows[-1],before=before,after=after))
        if phase == FIRST and fault in ('bad-pin','active-writer'):
            stop = 'refusal' if not defect else 'user'; break
        if actual != wanted or nr in (0,17) and actual >= 0 and actual_payload != payload:
            stop = 'user'; break
        if nr == 60 and after != scenario.expected_state(image): stop = 'state'
    if not fault and not defect:
        assert stop is None and rows == planned and len(history) == len(planned)
    if defect: assert stop in ('user','state'), (defect, stop)
    return rows, history, stop


def prepare(case):
    fault, defect = CASES[case]; payload, table, sites = program(fault)
    previous = raw.single_build.prefix
    try:
        raw.single_build.prefix = scenario.prefix
        old, total = raw.single_build.make_calls(payload, table, sites)
    finally: raw.single_build.prefix = previous
    planned = old + scenario.suffix(); assert planned == scenario.sequence(payload) and total == 64
    rows, history, stop = predicted_history(payload, fault, defect)
    before = scenario.history(payload)[FIRST]['before']; obj = host.get(before, 6*32+8)
    mode_at = 384 + 48*(obj-1) + 24
    Path('build/guest-file-exec-program.bin').write_bytes(payload)
    Path('build/guest-file-exec-initial-state.bin').write_bytes(raw.initial.encode(raw.initial.Model()))
    Path('build/guest-file-exec-expected-state.bin').write_bytes(scenario.expected_state(payload))
    return dict(profile='single',case=case,fault=fault,defect=defect,payloads={'parent':payload},tables={'parent':table},
                sites=sites,old_calls=len(old),calls=total,rows=rows,history=history,stop=stop,
                expected_state=scenario.expected_state(payload),observed_final=history[-1]['after'],writer_mode_at=mode_at)


def compile_base(args):
    objects, config = raw.compile_base(args)
    _, meta = compile_object(str(args.compiler), 'native_vfs_truncate_syscalls', (ROOT/SOURCE).read_bytes(),
                             'f0', 'native_vfs_truncate_syscalls', 'truncate')
    meta.update(source=SOURCE,compiler_sha256=sha(args.compiler.read_bytes()))
    objects['native_vfs_truncate_syscalls'] = meta
    return objects, config


def link(out, prepared, base, config, control=None):
    case = prepared['case']; objects = {name:dict(meta) for name,meta in base.items()}
    if control: objects['native_vfs_truncate_control'] = control
    for meta in objects.values(): meta['object'] = str(Path(meta['object']).resolve())
    flags = ['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO',
             'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE','HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',
             'HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE','HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS','HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS',
             'HEPTAKERNEL_NATIVE_VFS_TRUNCATE_SYSCALLS',raw.FLAG,*config['flags']]
    if prepared['fault']:
        flags.extend(('HEPTAKERNEL_TRUNCATE_'+prepared['fault'].replace('-','_').upper(),
                      'TRUNCATE_ACTIVE_OFD_MODE_AT='+str(prepared['writer_mode_at'])))
    definitions = ['-D'+flag if '=' in flag else '-D'+flag+'=1' for flag in flags]
    boot, observer, elf, image = [out/(case+suffix) for suffix in ('-boot.o','-observer.o','.elf','-multiboot.elf')]
    run('cc',*definitions,'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    privilege = raw.raw_capture.boot_checks(boot)
    disassembly = subprocess.check_output(['objdump','-dr',boot],text=True)
    transport = disassembly.split('<gopen_truncate>:',1)[1].split('\n\n',1)[0]
    assert transport.count('native_vfs_truncate_syscalls') == 1
    assert all(name not in transport for name in ('gopen_plan','gopen_copy_f0','gopen_trunc_f0','gopen_owner_f0','gopen_io_tx'))
    observer_flags = ['-DHEPTAKERNEL_TRUNCATE_CONTROL=1'] if control else []
    run('cc',*observer_flags,'-c','-m64','-nostdlib','-fno-pie','-o',observer,OBSERVER)
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','--wrap=native_vfs_truncate_syscalls',
        '-T','arch/x86_64/linker.ld','-o',elf,boot,observer,*[m['object'] for m in objects.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip(); run('objcopy','-O','elf32-i386',elf,image)
    bound = raw.single_build.verify_linked(elf,image,objects,prepared['payloads']['parent'],prepared['sites'],prepared['old_calls'])
    table = symbols(elf)
    spans = sorted((table[name],table[name]+size,name) for name,size in (
        ('gopen_saved',128),('gopen_state',9024),('gopen_truncate_reply',96),('truncate_observation_count',8),
        ('truncate_observation',26752),('gopen_capture_descriptor',16),('gopen_capture_frame',8),
        ('gopen_capture_context',56),('gopen_exec_selected_frame',160),('stack_bottom',262144)))
    assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans) and all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    fixtures = {}
    for name in ('constants.inc.S','user-calls.inc.S','return-sites.inc.S','initial-state.bin','expected-state.bin','program.bin'):
        data = Path('build/guest-file-exec-'+name).read_bytes(); p = out/(case+'-'+name); p.write_bytes(data); fixtures[str(p)] = sha(data)
    return dict(elf=str(elf),image=str(image),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),
                objects=objects,binding=bound,owned_spans=spans,assembly_privilege_sites=privilege,fixtures=fixtures,
                old_program_syscalls=prepared['old_calls'],calls=prepared['calls'],tables=prepared['tables'],
                one_native_truncate_transport=True,staged_truncate_transport_absent=True,
                other_open_truncation_retains_separate_backend=True,
                observer_object=str(observer),observer_sha256=sha(observer.read_bytes()))


def capture_records(data, record, prepared):
    rows = raw.parse(data); table = symbols(record['elf']); sequence = prepared['rows']; at = 1
    assert rows[0] == ('G',struct.pack('<3Q',0,0,table['gopen_capture_descriptor']))
    model = raw.initial.Model(); calls = []; publications = []; last_start = None; witnesses = 0; final = None
    while at < len(rows):
        index = len(calls); kind,nr,a,b,c,d,wanted,_ = sequence[index]
        assert [x[0] for x in rows[at:at+2]] == ['A','H']
        original = rows[at][1]; context = struct.unpack('<7Q',rows[at+1][1]); at += 2
        rip = (0x400000+table['gopen_return_'+str(index)]-table['gopen_user_start']) if index<record['old_program_syscalls'] else record['tables']['parent']['exec_return_'+str(index-record['old_program_syscalls'])]
        regs = dict(raw.raw_capture.SEEDS,rax=nr,rdi=a,rsi=b,rdx=c,r10=d,rcx=rip,r11=0x202,rip=rip,flags=0x202,rsp=0x602000,cs=0x43,ss=0x3b)
        expected = struct.pack('<20Q',*(regs[n]&U64 for n in raw.RAW))
        assert original == expected, (prepared['case'],index,'original frame')
        assert context[:3] == (index+1,table['stack_top']-160,table['stack_top']-224)
        assert context[3]&0x600 == 0 and context[4:] == (table['gopen_capture_descriptor'],0,table['stack_top'])
        if last_start is not None:
            assert rows[at] == ('U',last_start+struct.pack('<2Q',0,0x45584543534e4150)); at += 1; witnesses += 1
        if prepared['stop']=='canary' and index==FIRST:
            assert at==len(rows)
            calls.append(dict(sequence=index,syscall=nr,result=None,stack_canary_refused=True)); break
        saved = struct.pack('<16Q',*(regs[n]&U64 for n in raw.SAVED)); assert rows[at] == ('B',saved); at += 1
        if nr in (3,32,8,72):
            label = 'L' if nr in (3,32) else 'S'; assert rows[at][0] == label
            phase,code,result = struct.unpack_from('<3Q',rows[at][1])
            assert (phase,code,result) == (index+1,0,wanted&U64) and rows[at][1][24:] == bytes(88); at += 1
        success = nr==59 and wanted==0
        if success:
            model,published = raw.old_single.publication(rows,at,model,prepared['payloads']['parent'],table,'ok')
            published['call_sequence'] = index; publications.append(published); at += 4
            new_rip,new_rsp = published['receipt_header'][6:8]
        else:
            new_rip,new_rsp = rip,0x602000
            if index < record['old_program_syscalls']: raw.setter_scenario.advance(model,sequence[index])
        call = dict(sequence=index,syscall=nr,result=wanted,saved=saved.hex(),raw_sha256=sha(original),context=context)
        if nr==60:
            assert rows[at]==('O',original) and rows[at+1]==('Z',prepared['observed_final'])
            final=rows[at+1][1]; at+=2; calls.append(call); assert at==len(rows); break
        assert [r[0] for r in rows[at:at+5]] == ['O','C','V','R','K'] and rows[at][1] == original
        expected_saved=bytearray(saved)
        if success: struct.pack_into('<2Q',expected_saved,104,new_rip,0x202)
        q=struct.pack('<2Q',wanted&U64,new_rsp)
        assert rows[at+1]==('C',q) and rows[at+2]==('V',bytes(expected_saved))
        code,unchanged,frame=raw.constructor_model(q,bytes(expected_saved),b'\xa9'*160)
        assert code==0 and unchanged==expected_saved and rows[at+3][1]==frame
        assert rows[at+4]==('K',struct.pack('<4Q',table['gopen_exec_selected_frame'],table['gopen_capture_descriptor'],0,table['stack_top']))
        call['selected_frame_sha256']=sha(frame)
        if success: last_start=frame
        calls.append(call); at+=5
    assert len(calls)==len(sequence) and len(publications)==1
    assert witnesses==len(sequence)-record['old_program_syscalls']
    assert (final is not None)==(prepared['stop'] in (None,'state'))
    return dict(calls=calls,raw_captures=len(calls),selected_returns=sum('selected_frame_sha256' in r for r in calls),
                publications=publications,actual_cpl3_startup_witnesses=witnesses,
                final_state_sha256=sha(final) if final else None,original_capture_bytes_unchanged=True)


def native_records(data):
    size=26752; assert len(data)%size==0; result=[]
    for at in range(0,len(data),size):
        rec=data[at:at+size]; counter,ql,rl,sl,code,qp,rp,sp=struct.unpack_from('<8Q',rec)
        assert (counter,ql,rl,sl,code)==(len(result)+1,128,96,9024,0)
        result.append(dict(counter=counter,qptr=qp,rptr=rp,sptr=sp,
            input_before=rec[64:192],reply_before=rec[192:288],state_before=rec[288:9312],user_before=rec[9312:13408],
            input_after=rec[13408:13536],reply_after=rec[13536:13632],state_after=rec[13632:22656],user_after=rec[22656:26752]))
    return result


def observe(args,out,record,prepared,board):
    case=prepared['case']; stem=case+'-'+board; table=symbols(record['elf'])
    trace,frames,states,log=[out/(stem+s) for s in ('.trace','.frames','.states','.log')]
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
             '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',record['image'],'-d','int','-D',str(trace),
             '-chardev','file,id=capture,path='+str(frames),'-device','isa-debugcon,iobase=0xe9,chardev=capture',
             '-chardev','file,id=states,path='+str(states),'-device','isa-debugcon,iobase=0xe8,chardev=states']
    process=subprocess.run(command,capture_output=True,timeout=35)
    log.write_bytes(process.stdout); (out/(stem+'.stderr')).write_bytes(process.stderr)
    (out/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=process.returncode),indent=2)+'\n')
    assert not process.stderr
    captured=capture_records(frames.read_bytes(),record,prepared); observed=native_records(states.read_bytes())
    indices=[i for i,row in enumerate(prepared['history']) if row['case'][1]==77]
    assert len(observed)==len(indices); joined=[]
    for index,item in zip(indices,observed):
        expected=prepared['history'][index]; wanted=expected['case'][6]
        assert item['input_before']==item['input_after']==bytes.fromhex(captured['calls'][index]['saved'])
        assert (item['qptr'],item['rptr'],item['sptr'])==(table['gopen_saved'],table['gopen_truncate_reply'],table['gopen_state'])
        assert item['reply_after']==host.words(wanted)+bytes(88)
        assert item['state_before']==expected['before'] and item['state_after']==expected['after'],(case,index,'native complete state')
        assert item['state_after'][:768]==item['state_before'][:768] and item['state_after'][8992:]==item['state_before'][8992:]
        assert item['user_after']==item['user_before']
        if wanted<0: assert item['state_after']==item['state_before']
        actual_changes=[i for i,(a,b) in enumerate(zip(item['state_before'],item['state_after'])) if a!=b]
        joined.append(dict(phase=index,result=wanted,state_before_sha256=sha(item['state_before']),
                           state_after_sha256=sha(item['state_after']),user_sha256=sha(item['user_before']),
                           changed_offsets=actual_changes,pin=host.get(item['state_before'],8992,4),
                           complete_request_reply_state_and_user_match=True))
    lines=process.stdout.splitlines(); events=raw.trace_events(trace); stop=prepared['stop']
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    assert lines.count(raw.old_single.PUBLISH)==1 and lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED')==5
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==len(prepared['rows'])-int(stop=='canary')
    if stop is None:
        assert process.returncode==45 and not events and lines.count(raw.old_single.SUCCESS)==1
        status='PASS'
    elif stop in ('canary','state'):
        assert process.returncode==35 and not events and lines.count(b'HIA GUEST OPEN STATE MISMATCH')==1
        status='REFUSED' if stop=='canary' else 'DETECTED'
    else:
        assert process.returncode==35 and len(events)==1
        rip=prepared['tables']['parent']['exec_refusal_done' if stop=='refusal' else 'exec_bad']
        event=events[0]
        assert (event['vector'],event['error'],event['cpl'],event['cs'],event['rip'],event['rsp'])==(6,0,3,0x43,rip,0x602000)
        marker=b'HIA GUEST OPEN STATE MISMATCH' if stop=='refusal' else b'HIA GUEST OPEN USER MISMATCH'
        assert lines.count(marker)==1
        status='REFUSED' if stop=='refusal' else 'DETECTED'
    raw.single_build.verify_linked(Path(record['elf']),Path(record['image']),record['objects'],prepared['payloads']['parent'],prepared['sites'],prepared['old_calls'])
    msrs=raw.raw_capture.msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+raw.raw_capture.HIGH},process.stdout.decode())
    return dict(case=case,board=board,status=status,exit_code=process.returncode,raw_captures=captured['raw_captures'],
                native_truncate_calls=len(observed),post_exec_truncate_calls=sum(i>=FIRST for i in indices),
                raw_evidence=captured,joined=joined,events=events,msrs=msrs,actual_exec_publications=1,
                trace_sha256=sha(trace.read_bytes()),frames_sha256=sha(frames.read_bytes()),states_sha256=sha(states.read_bytes()),
                log_sha256=sha(process.stdout),fault_injection=prepared['fault'],compiler_control=prepared['defect'])


original = raw.initial
raw_syscall = host.raw_syscall

def linux_reference(image,path):
    assert sys.platform=='linux'and os.uname().machine=='x86_64';raw=raw_syscall()
    with tempfile.TemporaryDirectory(prefix='hepta-fcntl-exec-')as directory:
        root=Path(directory);(root/'alpha').write_bytes(image);(root/'alpha').chmod(0o700);(root/'beta').write_bytes(b'UVWXYZ')
        read,write=os.pipe();report_fd=raw(72,write,1030,64);assert report_fd>=64;os.close(write)
        names={original.PATH:C.create_string_buffer(b'alpha'),original.BETA:C.create_string_buffer(b'beta'),original.MISSING:C.create_string_buffer(b'alphb')}
        argument=C.create_string_buffer(b'alpha');argv=(C.c_void_p*2)(C.addressof(argument),0)
        pid=os.fork()
        if pid==0:
            try:
                os.chdir(directory)
                for fd in range(64):raw(3,fd)
                model=original.Model();history=[]
                for phase,case in enumerate(scenario.prefix(image)):
                    kind,nr,a,b,c,d,wanted,payload=case
                    if kind=='open':value=raw(nr,a,C.addressof(names[b]),c,d)
                    elif kind=='pwrite':data=C.create_string_buffer(payload);value=raw(nr,a,C.addressof(data),c,d)
                    elif kind=='exec':value=raw(nr,C.addressof(names[a]),-1 if b==-1 else C.addressof(argv),c)
                    elif kind in('dup','close'):value=raw(nr,a)
                    elif kind=='truncate':value=raw(nr,a,b)
                    elif kind in('seek','setfd','fcntl'):value=raw(nr,a,b,c)
                    else:raise AssertionError(kind)
                    assert value==wanted,(phase,case,value)
                    scenario.advance(model,case);descriptors={}
                    for fd,(_,obj,clo)in enumerate(model.fds):
                        flag=raw(72,fd,1,0)
                        if obj is None:assert flag==-9;continue
                        cursor=raw(8,fd,0,1);assert flag==int(clo)and cursor==model.ofds[obj][2],(phase,fd,flag,cursor)
                        descriptors[str(fd)]=dict(cloexec=flag,cursor=cursor)
                    history.append(dict(phase=phase,kind=kind,syscall=nr,result=value,descriptors=descriptors))
                assert os.pread(6,4096,0)==image and os.pread(2,4096,0)==b'UVWXYZ'
                os.write(report_fd,json.dumps(dict(status='READY_FOR_EXEC',prefix=history)).encode())
                value=raw(59,C.addressof(names[original.PATH]),C.addressof(argv),0)
                raise AssertionError(('successful exec unexpectedly returned',value))
            except BaseException as error:
                os.write(report_fd,('\nERROR '+repr(error)).encode());os._exit(111)
        os.close(report_fd);chunks=[]
        while True:
            chunk=os.read(read,65536)
            if not chunk:break
            chunks.append(chunk)
        os.close(read);_,status=os.waitpid(pid,0);text=b''.join(chunks)
        assert os.WIFEXITED(status)and os.WEXITSTATUS(status)==0,(status,text)
        observed=json.loads(text);assert observed['status']=='READY_FOR_EXEC'
        assert(root/'alpha').read_bytes()==image and(root/'beta').read_bytes()==bytes(1)
        report=dict(status='PASS',linux_release=os.uname().release,file_sha256=sha(image),file_bytes=len(image),
            matching_raw_prefix_calls=len(observed['prefix']),prefix=observed['prefix'],actual_execve_entered_identical_elf=True,
            program_exit_status=0,final_beta_hex=bytes(1).hex(),full_linux_acceptance='HOLD')
    path.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');return report



def worker(args):
    os.chdir(ROOT); out=args.output.resolve(); out.mkdir(parents=True,exist_ok=False); Path('build').mkdir(exist_ok=True)
    inputs=frozen()
    identity=dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),capture=raw.raw_capture.validate_capture(args.capture_compiler_dir))
    execution=raw.raw_capture.tools_identity(args.qemu,args.qemu_binary)
    report=dict(schema='heptakernel.native-vfs-truncate-guest.v1',status='FAIL',inputs=inputs,
                source_binding=support.binding(),toolchains=identity,execution_tools=execution,builds=[],observations=[],
                full_linux_acceptance='HOLD',all_target_code_hia=False,
                active_writer_is_inconsistent_internal_state=True)
    try:
        report['original_guard_refusal']=raw.guard_refusal(out)
        derivations=derive(out); report['fixture_derivations']=derivations
        run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
        base,config=compile_base(args); report['native_entry']=config; controls={}
        for case in CASES:
            prepared=prepare(case); control=None
            if prepared['defect']:
                name=prepared['defect']
                if name not in controls:
                    changed,_,_=host.mutations((ROOT/SOURCE).read_bytes())[name]
                    path=out/(name+'.hepta'); path.write_bytes(changed)
                    _,meta=compile_object(str(args.compiler),name,changed,'f0','native_vfs_truncate_control','truncate-control')
                    meta['source']=str(path)
                    assert meta['native_text_sha256']!=base['native_vfs_truncate_syscalls']['native_text_sha256']
                    controls[name]=meta
                control=controls[name]
            record=link(out,prepared,base,config,control); report['builds'].append(record)
            if case=='ok': report['linux_reference']=linux_reference(prepared['payloads']['parent'],out/'linux-reference.json')
            for board in ('pc','q35'):
                result=observe(args,out,record,prepared,board); report['observations'].append(result)
                print(case+'/'+board+': actual exec and native ftruncate '+result['status'],flush=True)
        altered={r['path']:r['after_sha256'] for r in derivations}
        for name,digest in inputs.items(): assert sha((ROOT/name).read_bytes())==altered.get(name,digest),name
        assert identity==dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),capture=raw.raw_capture.validate_capture(args.capture_compiler_dir))
        assert execution==raw.raw_capture.tools_identity(args.qemu,args.qemu_binary)
        positive=[r for r in report['observations'] if r['case']=='ok']
        report.update(status='PASS',all_inputs_reread=True,guest_runs=len(report['observations']),
                      positive_raw_captures=sum(r['raw_captures'] for r in positive),
                      positive_native_truncate_calls=sum(r['native_truncate_calls'] for r in positive),
                      positive_post_exec_calls=sum(r['post_exec_truncate_calls'] for r in positive),
                      compiled_controls=len(controls),actual_exec_publications=len(report['observations']))
    finally: (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('compiler','kernel-compiler-dir','capture-compiler-dir'): ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--qemu',required=True); ap.add_argument('--qemu-binary',type=Path)
    ap.add_argument('--output',type=Path,required=True); ap.add_argument('--workspace-worker',action='store_true'); args=ap.parse_args()
    args.compiler=args.compiler.resolve(); args.kernel_compiler_dir=args.kernel_compiler_dir.resolve(); args.capture_compiler_dir=args.capture_compiler_dir.resolve()
    if args.workspace_worker: report=worker(args)
    else:
        out=args.output.resolve(); out.mkdir(parents=True,exist_ok=False); workspace=out/'workspace'; workspace.mkdir(); inputs=frozen()
        for name in ('arch','src','tests','tools','compatibility','.github'):
            shutil.copytree(ROOT/name,workspace/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        shutil.copy2(ROOT/'Makefile', workspace/'Makefile')
        for name,digest in inputs.items(): assert sha((workspace/name).read_bytes())==digest,name
        command=[sys.executable,'-I','-S','-B',str(workspace/'tests/test_guest_native_vfs_truncate_syscalls.py'),'--workspace-worker',
                 '--compiler',str(args.compiler),'--kernel-compiler-dir',str(args.kernel_compiler_dir),
                 '--capture-compiler-dir',str(args.capture_compiler_dir),'--qemu',args.qemu,'--output',str(out/'run')]
        if args.qemu_binary: command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        process=subprocess.run(command,cwd=workspace)
        report=json.loads((out/'run/report.json').read_bytes()); assert report['inputs']==inputs
        for name,digest in inputs.items(): assert sha((ROOT/name).read_bytes())==digest,('live input changed',name)
        report.update(isolated_workspace=str(workspace),live_inputs_reread=True,worker_exit=process.returncode)
        (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        assert process.returncode==0 and report['status']=='PASS'
    print(json.dumps({k:report[k] for k in ('status','guest_runs','positive_raw_captures','positive_native_truncate_calls','positive_post_exec_calls','compiled_controls')}),flush=True)


if __name__=='__main__': main()
