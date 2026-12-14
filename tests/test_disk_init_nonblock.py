#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the ordinary NONBLOCK owner and the unchanged 23-object router.

Only owned, accessible allocations and normally returning calls are used.
Python transports captured-frame fields around the ordinary router; it does
not execute or qualify the privileged syscall/frame bridge.
"""
from __future__ import annotations
import argparse
import ast
import copy
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import zlib

if sys.flags.optimize or not __debug__:
    raise SystemExit('NONBLOCK qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_nonblock_build_support as native
import build_hia_linux_vfs_dispatch as dispatch
import vfs_unified_dispatch_support as original
import linux_ofd_nonblock_reference as linux

SCHEMA = 'heptakernel.disk-init-nonblock-host.v1'
U64, U32, NONBLOCK, APPEND = (1 << 64) - 1, (1 << 32) - 1, 2048, 1024
ROOT_BYTES = (160, 122880)
STATE, STATE_BYTES, SIDE = 70112, 9024, 119040
SAVED, PACKET, OWNED, ADAPTER, REPLY = 79136, 65696, 79312, 79272, 70016
CAPTURE_OFFSETS = (112,104,64,72,80,88,56,48,40,24,16,8,0,96,32,144)
NAMESPACE = original.namespace()
sha = lambda raw: hashlib.sha256(raw).hexdigest()
get = lambda raw, at=0: struct.unpack_from('<Q', raw, at)[0]
signed = original.signed
BEHAVIOR_FIELDS = ('set_result','io_result','target_fl','alias_fl','target_fd',
                   'alias_fd','shared_cursor','control_cursor','initial_size','final_size')


def put(raw, at, value):
    struct.pack_into('<Q', raw, at, value & U64)


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def pattern(length, seed):
    block = bytes((seed + 29*i + (i >> 3)) & 255 for i in range(256))
    return (block * ((length + 255)//256))[:length]


def live(context):
    return sum((get(context, STATE + 384 + 48*i + 40) != 0) << i for i in range(8))


def target(context, descriptor):
    if descriptor >= 8:
        return 0
    row = STATE + 32*descriptor
    number, mode = get(context, row+8), get(context, row+16)
    return number if 1 <= number <= 8 and 1 <= mode <= 3 else 0


def present(mask, number):
    return 1 <= number <= 8 and bool(mask & (1 << (number-1)))


def argument_offset(number, command):
    return 80 if number == 2 else 88 if number == 257 or (number == 72 and command == 4) else 0


def owned_open(raw, number):
    if number not in (2, 257):
        return 0
    address = get(raw, 72 if number == 2 else 80)
    return int(0x40000000 <= address < 0x40008000 or
               0x40200000 <= address < 0x40240000)


def valid_flags(context):
    return all(get(context, SIDE + 8*i) in (0, NONBLOCK) for i in range(8))


def transaction(context):
    return list(struct.unpack_from('<12Q', context, SIDE + 64))


def active_valid(context):
    active, nr, cmd, fd, at, argument, before, object_id, owned, r0, r1, r2 = transaction(context)
    return (active == 1 and max(nr, cmd, fd) <= U32 and
            at == argument_offset(nr, cmd) and (at != 0 or argument == 0) and
            before <= 255 and object_id <= 8 and (nr == 72 or object_id == 0) and
            owned <= 1 and (nr in (2,257) or owned == 0) and (r0,r1,r2) == (0,0,0))


def oracle_begin(raw, context, lengths=None):
    lengths = tuple(map(len, (raw, context))) if lengths is None else tuple(lengths)
    if lengths != ROOT_BYTES:
        return (-22) & U64, raw, context
    if not valid_flags(context) or any(context[SIDE+64:SIDE+160]):
        return (-5) & U64, raw, context
    result_raw, result_context = bytearray(raw), bytearray(context)
    nr, command, descriptor = (get(raw, at) & U32 for at in (112,80,72))
    at = argument_offset(nr, command)
    argument = get(raw, at) if at else 0
    fields = (1,nr,command,descriptor,at,argument,live(context),
              target(context, descriptor) if nr == 72 else 0,owned_open(raw,nr),0,0,0)
    struct.pack_into('<12Q', result_context, SIDE+64, *fields)
    if at:
        put(result_raw, at, argument & (U64 ^ NONBLOCK))
    return 0, bytes(result_raw), bytes(result_context)


def oracle_end(raw, context, bridge_status, lengths=None):
    lengths = tuple(map(len, (raw, context))) if lengths is None else tuple(lengths)
    if lengths != ROOT_BYTES:
        return (-22) & U64, raw, context
    if not valid_flags(context) or not active_valid(context):
        return (-5) & U64, raw, context
    code = bridge_status & U32
    _, nr, command, descriptor, at, argument, before, prior_object, owned, *_ = transaction(context)
    after = live(context)
    bad = bool(at and (get(raw, at) != (argument & (U64 ^ NONBLOCK)) or owned_open(raw,nr) != owned))
    action = None
    value = get(raw,112)
    if not bad and code == 0:
        if nr in (2,257) and value < 8:
            number = target(context,value)
            bad = present(before,number) or not present(after,number)
            if not bad:
                action = ('set',number,argument & NONBLOCK)
        elif nr == 72 and ((command == 4 and value == 0) or (command == 3 and value < 1 << 63)):
            number = target(context,descriptor)
            bad = (number != prior_object or not present(before,number) or not present(after,number))
            if not bad and command == 4:
                action = ('set',number,argument & NONBLOCK)
            elif not bad:
                row = STATE + 384 + 48*(number-1)
                access, flags = get(context,row+24),get(context,row+32)
                bad = not (1 <= access <= 3 and flags in (0,APPEND) and value == (32768 | (access-1) | flags))
                if not bad:
                    action = ('get',number,0)
    result_raw, result_context = bytearray(raw),bytearray(context)
    if at:
        put(result_raw,at,argument)
        if code == 0:
            for base in (SAVED,PACKET,*((OWNED,) if owned else ())):
                put(result_context,base+at-48,argument)
    for i in range(8):
        retained = get(context,SIDE+8*i) if (before & after) & (1 << i) else 0
        put(result_context,SIDE+8*i,retained)
    if not bad and action:
        kind,number,flag = action
        if kind == 'set':
            put(result_context,SIDE+8*(number-1),flag)
        else:
            value |= get(result_context,SIDE+8*(number-1))
            put(result_raw,112,value)
            put(result_context,ADAPTER,value)
            put(result_context,REPLY,value)
    result_context[SIDE+64:SIDE+160] = bytes(96)
    return ((-5) & U64) if bad else code,bytes(result_raw),bytes(result_context)


def make_raw(number, first=0, second=0, third=0, fourth=0, *, seed=7):
    raw = bytearray(pattern(160,seed))
    for at,value in ((112,number),(72,first),(80,second),(88,third),(40,fourth),
                     (120,0x600100),(96,0x600100),(128,67),(136,514),
                     (32,514),(144,0x600f00),(152,59)):
        put(raw,at,value)
    return bytes(raw)


def decode_model(state):
    model = original.Model()
    model.fds = [[get(state,32*i),
                  None if get(state,32*i+8) == 0 else get(state,32*i+8)-1,
                  bool(get(state,256+16*i+8))] for i in range(8)]
    model.ofds = [[get(state,384+48*i),
                   None if get(state,384+48*i+8) == 0 else get(state,384+48*i+8)-1,
                   *(get(state,384+48*i+at) for at in (16,24,32,40))] for i in range(8)]
    model.inodes = [[get(state,768+4112*i),get(state,768+4112*i+8),
                     bytearray(state[784+4112*i:4880+4112*i])] for i in range(2)]
    assert model.encode() == state[:8992]
    return model


def fresh_context(*, seed=13, model=None, flags=None):
    model = original.Model() if model is None else model
    context = bytearray(pattern(ROOT_BYTES[1],seed))
    # The complete router requires the original executable-pin extension,
    # including its magic and nonzero epoch even when no inode is pinned.
    context[STATE:STATE+STATE_BYTES] = original.state_of(model)
    context[65600:65696] = NAMESPACE
    context[SIDE:SIDE+160] = bytes(160)
    if flags is not None:
        struct.pack_into('<8Q',context,SIDE,*flags)
    return bytes(context)


class Guarded:
    def __init__(self,raw,tag):
        self.length = len(raw)
        self.prefix,self.suffix = pattern(64,tag),pattern(64,tag+113)
        value = self.prefix + bytes(raw) + self.suffix
        self.storage = C.create_string_buffer(value,len(value))
        self.pointer = C.addressof(self.storage)+64
    def full(self):
        value = self.storage.raw
        assert value[:64] == self.prefix and value[-64:] == self.suffix,'root guard changed'
        return value
    def read(self):
        return self.full()[64:-64]
    def write(self,value):
        assert len(value) == self.length
        C.memmove(self.pointer,bytes(value),self.length)


class Archive:
    """Content addressed complete guarded roots, with one compressed pack file."""
    def __init__(self,directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True,exist_ok=False)
        self.pack = (self.directory/'roots.zlib').open('w+b')
        self.trace = (self.directory/'calls.jsonl').open('w+')
        self.index,self.counts = {},{}
        self.count = 0
    def blob(self,raw):
        digest = sha(raw)
        if digest not in self.index:
            encoded = zlib.compress(raw,1)
            at = self.pack.tell()
            self.pack.write(encoded)
            self.index[digest] = dict(offset=at,bytes=len(encoded),raw_bytes=len(raw))
        return digest
    def add(self,kind,label,before,after,**fields):
        assert len(before) == len(after)
        for a,b in zip(before,after):
            assert len(a) == len(b) and a[:64] == b[:64] and a[-64:] == b[-64:]
        row = dict(index=self.count,kind=kind,label=label,
                   before=[self.blob(x) for x in before],after=[self.blob(x) for x in after],**fields)
        self.trace.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')
        self.count += 1
        self.counts[kind] = self.counts.get(kind,0)+1
    def close(self):
        self.pack.flush();self.trace.flush()
        save(self.directory/'index.json',self.index)
        self.pack.close();self.trace.close()
        return dict(records=self.count,kinds=self.counts,unique_guarded_roots=len(self.index),
                    compressed_pack=native.identity(self.directory/'roots.zlib'),
                    trace=native.identity(self.directory/'calls.jsonl'),
                    index=native.identity(self.directory/'index.json'))


def disjoint_allocations(roots):
    spans = [[r.pointer-64,r.pointer+r.length+64] for r in roots]
    assert all(a[1] <= b[0] or b[1] <= a[0] for i,a in enumerate(spans) for b in spans[i+1:])
    return spans


def load_owner(path,caller):
    path = Path(path).resolve()
    payload = path.read_bytes()
    binding = native.text_binding(caller,path)
    parsed = native.elf(payload)
    library = C.CDLL(str(path))
    functions = {}
    bases = set()
    for name in native.EXPORTS:
        function = getattr(library,name)
        function.argtypes = [C.c_void_p,C.c_size_t]*2 + ([C.c_uint32] if name.endswith('_end') else [])
        function.restype = C.c_uint64
        bases.add(C.cast(function,C.c_void_p).value - parsed['symbols'][name]['value'])
        functions['end' if name.endswith('_end') else 'begin'] = function
    assert len(bases) == 1
    base = bases.pop()
    text = parsed['sections']['.text']
    def reread():
        assert path.read_bytes() == payload
        assert native.text_binding(caller,path) == binding
        assert C.string_at(base+text['address'],text['size']) == text['data']
    reread()
    return library,functions,reread,dict(library=native.identity(path),whole_object=binding,
        loaded_full_text_sha256=sha(text['data']),loaded_full_text_bytes=text['size'])


def owner_call(functions,kind,roots,archive,label,*,bridge=0,lengths=None,matching=True,control=None):
    assert kind in ('begin','end') and len(roots) == 2
    lengths = [root.length for root in roots] if lengths is None else list(lengths)
    assert all(0 <= n <= root.length for root,n in zip(roots,lengths))
    disjoint_allocations(roots)
    before = [root.full() for root in roots]
    bodies = [x[64:-64] for x in before]
    expected = (oracle_begin(*bodies,lengths=lengths) if kind == 'begin' else
                oracle_end(*bodies,bridge,lengths=lengths))
    args = [item for root,length in zip(roots,lengths) for item in (root.pointer,length)]
    if kind == 'end':
        args.append(bridge)
    value = int(functions[kind](*args))
    after = [root.full() for root in roots]
    actual = (value,*(x[64:-64] for x in after))
    matched = actual == expected
    archive.add('owner',label,before,after,entry=kind,bridge=bridge & U32,lengths=lengths,
                result=value,expected_result=expected[0],matches_oracle=matched,
                required_match=matching,control=control,actual_entry_calls=1)
    assert matched is matching,(label,kind,value,expected[0],
        [(i,next((j for j,(a,b) in enumerate(zip(actual[i+1],expected[i+1])) if a != b),None)) for i in range(2)])
    return value


def prepare_transport(raw,context,arena):
    captured = b''.join(raw[at:at+8] for at in CAPTURE_OFFSETS)
    context = bytearray(context)
    context[SAVED:SAVED+128] = captured
    context[PACKET:PACKET+224] = captured + context[65600:65696]
    return raw,bytes(context),arena


def finish_transport(raw,context,arena,value):
    raw,context = bytearray(raw),bytearray(context)
    put(raw,112,value)
    put(context,ADAPTER,value)
    context[REPLY:REPLY+96] = arena[4096:]
    return bytes(raw),bytes(context),arena


class RouterSession:
    def __init__(self,owner,router,archive,*,seed=31,model=None):
        self.owner,self.router,self.archive = owner,router,archive
        self.raw = Guarded(make_raw(0,seed=seed),seed)
        self.context = Guarded(fresh_context(seed=seed+1,model=model),seed+2)
        self.arena = Guarded(pattern(4192,seed+3),seed+4)
        self.roots = [self.raw,self.context,self.arena]
        disjoint_allocations(self.roots)
        self.router_calls = 0
    def layout(self,kind,label,**fields):
        before = [r.full() for r in self.roots]
        body = [x[64:-64] for x in before]
        result = prepare_transport(*body) if kind == 'capture' else finish_transport(*body,fields['result'])
        for root,value in zip(self.roots,result):
            root.write(value)
        self.archive.add('layout',label,before,[r.full() for r in self.roots],layout=kind,**fields)
    def call(self,label,nr,first=0,second=0,third=0,fourth=0):
        self.raw.write(make_raw(nr,first,second,third,fourth,seed=37+self.router_calls%173))
        code = owner_call(self.owner,'begin',[self.raw,self.context],self.archive,label+'/begin')
        assert code == 0
        self.layout('capture',label+'/capture')
        before = [r.full() for r in self.roots]
        raw,context,arena = [x[64:-64] for x in before]
        packet,state = context[PACKET:PACKET+224],context[STATE:STATE+STATE_BYTES]
        model = decode_model(state)
        result,request,expected_arena,expected_state = original.model_result(model,packet,arena,state)
        value = int(self.router(self.context.pointer+PACKET,224,self.arena.pointer,4192,
                                self.context.pointer+STATE,STATE_BYTES))
        after = [r.full() for r in self.roots]
        expected_context = bytearray(context)
        expected_context[PACKET:PACKET+224] = request
        expected_context[STATE:STATE+STATE_BYTES] = expected_state
        self.archive.add('router',label+'/router',before,after,result=value,expected_result=result,
                         actual_router_calls=1,ordinary_objects=23)
        assert (value,self.raw.read(),self.context.read(),self.arena.read()) == (
            result,raw,bytes(expected_context),expected_arena),(label,value,result)
        self.router_calls += 1
        self.layout('reply',label+'/reply',result=value)
        code = owner_call(self.owner,'end',[self.raw,self.context],self.archive,label+'/end',bridge=0)
        assert code == 0,(label,code)
        assert self.context.read()[SIDE+64:SIDE+160] == bytes(96)
        return signed(get(self.raw.read(),112))


def run_saved(directory,name,argv,*,input=None,timeout=180):
    result = subprocess.run([str(x) for x in argv],input=input,capture_output=True,timeout=timeout)
    (directory/(name+'.stdout')).write_bytes(result.stdout)
    (directory/(name+'.stderr')).write_bytes(result.stderr)
    row = dict(argv=[str(x) for x in argv],returncode=result.returncode,
               stdout=native.identity(directory/(name+'.stdout')),
               stderr=native.identity(directory/(name+'.stderr')))
    assert result.returncode == 0,(name,row,result.stderr.decode(errors='replace'))
    return result,row


def fresh_linux(directory,rows,gcc):
    directory.mkdir(parents=True,exist_ok=False)
    source = linux.SOURCE.read_bytes()
    copied = directory/'ofd_nonblock_init.c';copied.write_bytes(source)
    binary = directory/'linux-nonblock'
    argv = [gcc,'-std=c11','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-tree-loop-distribute-patterns','-fno-strict-aliasing','-fno-pie','-no-pie',
        '-nostdlib','-static','-Wl,--build-id=none','-Wl,-e,_start',copied,'-o',binary]
    _,compiled = run_saved(directory,'compile',argv)
    payload = linux.encode(rows)
    assert len(payload) == 58024 and sha(payload) == '27f1d099cf2ce121360bee84645f434d99474a467be0bbb8b19451d5d516ab00'
    (directory/'cases.bin').write_bytes(payload)
    executable = native.identity(binary)
    result,observed = run_saved(directory,'observe',[binary],input=payload,timeout=180)
    assert b'HEPTAKERNEL_NONBLOCK_REFERENCE COMPLETE' in result.stderr
    parsed = linux.decode(result.stdout,rows)
    assert parsed['status'] == 'PASS' and parsed['cases'] == 604 and parsed['tested_calls'] == 1208
    assert native.identity(binary) == executable and linux.SOURCE.read_bytes() == source
    save(directory/'decoded.json',parsed)
    return dict(status='PASS',source=native.identity(copied),executable=executable,
        input=native.identity(directory/'cases.bin'),compile=compiled,observe=observed,
        decoded=parsed,host_only=True,pinned_linux_guest_executions=0,
        no_hia_calls_in_reference_collector=True),result.stdout


def linux_case(session,value,index):
    label = f'linux-{index:03d}-'+value['label']
    page = bytearray(session.arena.read())
    page[1024:1030] = b'alpha\0'
    session.arena.write(page)
    control = session.call(label+'/control-open',2,original.BASE+1024,2)
    assert control == 0
    assert session.call(label+'/control-position',8,control,64,0) == 64
    fd = session.call(label+'/target-open',2,original.BASE+1024,value['mode']|value['initial_flags'])
    assert fd == 1
    alias = session.call(label+'/alias-dup',32,fd)
    assert alias == 2
    assert session.call(label+'/target-cloexec',72,fd,2,value['target_flags']) == 0
    assert session.call(label+'/alias-cloexec',72,alias,2,value['alias_flags']) == 0
    assert session.call(label+'/alias-position',8,alias,value['cursor'],0) == value['cursor']
    target_fd = U64 if value['kind'] == 1 else fd | value['fd_high']
    if value['kind'] == 2:
        assert session.call(label+'/close-target',3,fd) == 0
    memory = bytearray((0xa5+29*i)&255 for i in range(256));memory[128:131] = b'HIA'
    page = bytearray(session.arena.read());page[:256] = memory;session.arena.write(page)
    observed = dict(target_fl=[],alias_fl=[],target_fd=[],alias_fd=[],
                    shared_cursor=[],control_cursor=[],initial_size=64)
    def queries(phase):
        prefix = label+f'/phase-{phase}'
        for field,descriptor,command in (('target_fl',fd,3),('alias_fl',alias,3),
                                         ('target_fd',fd,1),('alias_fd',alias,1)):
            observed[field].append(session.call(prefix+'/'+field,72,descriptor,command))
        observed['shared_cursor'].append(session.call(prefix+'/shared-cursor',8,alias,0,1))
        observed['control_cursor'].append(session.call(prefix+'/control-cursor',8,control,0,1))
    queries(0)
    observed['set_result'] = session.call(label+'/setfl',72,target_fd,4|value['command_high'],value['set_arg'])
    queries(1)
    nr = (0,1,17,18)[value['operation']]
    observed['io_result'] = session.call(label+'/io',nr,alias,original.BASE+128,3,value['offset'])
    queries(2)
    context = session.context.read()
    state = context[STATE:STATE+STATE_BYTES]
    model = decode_model(state)
    actual_file = bytes(model.inodes[0][2][:model.inodes[0][1]])
    actual_memory = session.arena.read()[:256]
    observed['final_size'] = len(actual_file)
    expected = linux.expected(value)
    wanted = {key:expected['observed'][key] for key in BEHAVIOR_FIELDS}
    assert observed == wanted,(value['label'],observed,wanted)
    assert actual_file == expected['file'] and actual_memory == expected['memory']
    assert context[SIDE+64:SIDE+160] == bytes(96)
    assert get(context,SIDE) == 0
    assert get(context,SIDE+8) == (value['initial_flags'] if value['kind'] else value['set_arg']) & NONBLOCK
    assert session.router_calls == 27 + (value['kind'] == 2)
    return dict(index=index,label=value['label'],status='PASS',observed=observed,
        full_user_bytes=256,full_user_sha256=sha(actual_memory),
        full_file_bytes=len(actual_file),full_file_sha256=sha(actual_file),
        router_calls=session.router_calls,owner_entries=2*session.router_calls,
        final_raw_sha256=sha(session.raw.full()),final_context_sha256=sha(session.context.full()),
        final_arena_sha256=sha(session.arena.full()),fstat_native_calls=0,
        size_observation='complete native canonical inode bytes')


def reference_campaign(functions,router,archive,rows,linux_report,linux_raw,directory):
    observations = []
    for index,value in enumerate(rows):
        model = original.Model()
        model.inodes[0][0],model.inodes[0][1] = 1,64
        model.inodes[0][2] = bytearray(4096)
        model.inodes[0][2][:64] = bytes((97+13*i)&255 for i in range(64))
        session = RouterSession(functions,router,archive,seed=19+index%173,model=model)
        first_record = archive.count
        row = linux_case(session,value,index)
        linux_row = linux_report['decoded']['rows'][index]
        assert row['observed'] == {key:linux_row['observed'][key] for key in BEHAVIOR_FIELDS}
        assert row['full_user_sha256'] == linux_row['memory_sha256']
        assert row['full_file_sha256'] == linux_row['file_sha256']
        row.update(first_record=first_record,records=archive.count-first_record,
                   linux_raw_offsets=linux_row['raw_offsets'],same_fresh_linux_behavior=True)
        observations.append(row)
    assert len(observations) == 604
    assert sum(row['router_calls'] for row in observations) == 16372
    assert sum(row['owner_entries'] for row in observations) == 32744
    assert sum(row['observed']['set_result'] == 0 for row in observations) == 476
    assert sum(row['observed']['set_result'] == -9 for row in observations) == 128
    assert sum(row['observed']['io_result'] == 3 for row in observations) == 538
    assert sum(row['observed']['io_result'] == -9 for row in observations) == 64
    assert sum(row['observed']['io_result'] == 1 for row in observations) == 1
    assert sum(row['observed']['io_result'] == 0 for row in observations) == 1
    save(directory/'linux-comparison.json',observations)
    return dict(fixtures=604,actual_owner_entries=32744,actual_original_router_calls=16372,
        original_ordinary_objects=23,compared_behavior_fields=list(BEHAVIOR_FIELDS),
        full_user_and_file_match=True,reference_raw_sha256=sha(linux_raw),
        reference_host_tested_calls=1208,hia_fstat_calls=0,hia_filesystem_magic_calls=0,
        python_frame_layout_transport=True,actual_privileged_bridge_calls=0,
        actual_privileged_exec_calls=0,guest_executions=0,
        observations=native.identity(directory/'linux-comparison.json'))


def canonical_mask(mask,*,seed=0,access=3,append=0):
    model = original.Model()
    for index in range(8):
        if mask & (1 << index):
            model.fds[index] = [100+seed+index,index,bool(index&1)]
            model.ofds[index] = [200+seed+index,index&1,index,access,append,1]
    return model


def context_with_state(context,model):
    result = bytearray(context)
    result[STATE:STATE+STATE_BYTES] = model.encode()+context[STATE+8992:STATE+STATE_BYTES]
    return bytes(result)


def fixture_change(archive,label,roots,raw,context,*,description):
    before = [r.full() for r in roots]
    roots[0].write(raw);roots[1].write(context)
    archive.add('fixture',label,before,[r.full() for r in roots],
                description=description,actual_native_provider_calls=0)


def controlled_pair(functions,archive,label,raw,context,*,bridge=0,result=0,
                    post_model=None,replace_frame=False,private_effects=True,repeat_end=False):
    roots = [Guarded(raw,43),Guarded(context,181)]
    assert owner_call(functions,'begin',roots,archive,label+'/begin') == 0
    projected,active = roots[0].read(),roots[1].read()
    after_raw,after_context = projected,active
    if bridge == 0:
        after_raw,after_context,_ = prepare_transport(after_raw,after_context,bytes(4192))
    after_raw,after_context = bytearray(after_raw),bytearray(after_context)
    put(after_raw,112,result)
    if post_model is not None:
        after_context[STATE:STATE+STATE_BYTES] = post_model.encode()+after_context[STATE+8992:STATE+STATE_BYTES]
    if private_effects:
        after_context[118700:118716] = pattern(16,71)
        if bridge == 0:
            put(after_context,ADAPTER,result)
            put(after_context,REPLY,result)
            if get(active,SIDE+128):
                after_context[OWNED:OWNED+128] = after_context[SAVED:SAVED+128]
    if replace_frame:
        assert get(active,SIDE+96) == 0
        after_raw[:] = pattern(160,193)
        put(after_raw,112,result)
    fixture_change(archive,label+'/controlled-middle',roots,bytes(after_raw),bytes(after_context),
        description='normal-return owned-buffer fixture; no original provider executed')
    value = owner_call(functions,'end',roots,archive,label+'/end',bridge=bridge)
    assert roots[1].read()[SIDE+64:SIDE+160] == bytes(96)
    if replace_frame:
        assert roots[0].read() == bytes(after_raw),'end overwrote a successful exec replacement frame'
    if bridge != 0:
        for start,size in ((SAVED,128),(PACKET,224),(OWNED,136)):
            assert roots[1].read()[start:start+size] == after_context[start:start+size]
    if repeat_end:
        before = [r.read() for r in roots]
        assert owner_call(functions,'end',roots,archive,label+'/repeated-end',bridge=bridge) == (-5)&U64
        assert [r.read() for r in roots] == before
    return value


def controlled_campaign(functions,archive):
    first = archive.count
    pair_count = 0
    bridges = (0,1,2,0x7fffffff,0x80000000,0xffffffff)
    results = (0,(-5)&U64,(-9)&U64,(-95)&U64,1<<32,1<<63,U64)
    requested = (0,APPEND,NONBLOCK,APPEND|NONBLOCK,0x8000000000000800,0xffffffffffffffff)
    for prior in (0,NONBLOCK):
        for argument in requested:
            for bridge in bridges:
                for result in results:
                    model = canonical_mask(1<<3,seed=11,append=APPEND)
                    # The descriptor is deliberately different from the OFD row.
                    model.fds[0],model.fds[3] = [37,3,False],[103,None,False]
                    context = fresh_context(model=model,flags=[0,0,0,prior,0,0,0,0])
                    raw = make_raw(72 | (0x13579bdf << 32),0x1234567800000000,
                                   4 | (0xabcdef01 << 32),argument)
                    label = f'setfl-{prior}-{argument}-{bridge}-{result}'
                    controlled_pair(functions,archive,label,raw,context,bridge=bridge,result=result)
                    pair_count += 1
    for prior in (0,NONBLOCK):
        for access in (1,2,3):
            for append in (0,APPEND):
                model = canonical_mask(1<<7,seed=31,access=access,append=append)
                model.fds[2],model.fds[7] = [47,7,True],[107,None,False]
                context = fresh_context(model=model,flags=[0]*7+[prior])
                canonical = 32768|(access-1)|append
                for bridge in bridges:
                    for result in (canonical,(-9)&U64,1<<32,1<<63,U64):
                        raw = make_raw(72,2,3,0xfee1deadf00d)
                        controlled_pair(functions,archive,f'getfl-{prior}-{access}-{append}-{bridge}-{result}',
                                        raw,context,bridge=bridge,result=result)
                        pair_count += 1
    windows = (0x600400,0x40000000,0x40007fff,0x40008000,0x40200000,0x4023ffff,0x40240000)
    for nr in (2,257):
        for argument in (0,APPEND,NONBLOCK,APPEND|NONBLOCK,0x8000000000000800):
            for address in windows:
                for bridge in (0,0x80000000,0xffffffff):
                    for result in (3,(-2)&U64,1<<32):
                        before_model = original.Model()
                        after_model = copy.deepcopy(before_model)
                        if result == 3:
                            after_model.fds[3] = [41,5,True]
                            after_model.ofds[5] = [601,1,0,3,argument&APPEND,1]
                        context = fresh_context(model=before_model,flags=[NONBLOCK]*8)
                        raw = (make_raw(nr,address,argument) if nr == 2 else
                               make_raw(nr,(-100)&U64,address,argument))
                        controlled_pair(functions,archive,f'open-{nr}-{argument}-{address}-{bridge}-{result}',
                            raw,context,bridge=bridge,result=result,post_model=after_model)
                        pair_count += 1
    masks = (0,1,2,0x55,0xaa,0x80,0xfe,0xff)
    for before in masks:
        for after in masks:
            model = canonical_mask(before,seed=1)
            context = fresh_context(model=model,flags=[NONBLOCK if (i+before)&1 else 0 for i in range(8)])
            # Supported lifetime transitions are only observed between calls.
            # This fixture does not claim an actual close/exec provider ran.
            for bridge in (0,16,18,0xffffffff):
                controlled_pair(functions,archive,f'lifetime-{before}-{after}-{bridge}',
                    make_raw(59,0x40201000,0x40202000,0x40203000),context,
                    bridge=bridge,result=0,post_model=canonical_mask(after,seed=2),
                    replace_frame=bridge == 0,repeat_end=(before == after == 0xff))
                pair_count += 1
    return dict(controlled_pairs=pair_count,actual_controlled_provider_calls=0,
        records=archive.count-first,full_u32_bridge_statuses=list(bridges),
        full_u64_syscall_results=list(results),exec_frame_replacement_is_fixture_only=True)


def single(functions,archive,label,entry,raw,context,*,bridge=0,lengths=None):
    roots = [Guarded(raw,59),Guarded(context,207)]
    return owner_call(functions,entry,roots,archive,label,bridge=bridge,lengths=lengths)


def refusal_campaign(functions,archive):
    first = archive.count
    raw = make_raw(72,0,4,NONBLOCK)
    context = fresh_context(model=canonical_mask(1),flags=[NONBLOCK]*8)
    _,active_raw,active_context = oracle_begin(raw,context)
    counts = dict(shape=0,idle=0,flags=0,protocol=0,integrity=0)
    for entry in ('begin','end'):
        good = (raw,context) if entry == 'begin' else (active_raw,active_context)
        for index in (0,1):
            for size in (0,ROOT_BYTES[index]-1,ROOT_BYTES[index]+1):
                values = list(good)
                values[index] = (values[index]+pattern(max(0,size-len(values[index])),71))[:size]
                assert single(functions,archive,f'shape-{entry}-{index}-{size}',entry,*values,bridge=0xffffffff) == (-22)&U64
                counts['shape'] += 1
        assert single(functions,archive,'shape-'+entry+'-both-zero',entry,b'',b'') == (-22)&U64
        counts['shape'] += 1
    for word in range(12):
        for value in (1,U64):
            altered = bytearray(context);put(altered,SIDE+64+8*word,value)
            assert single(functions,archive,f'busy-{word}-{value}','begin',raw,bytes(altered)) == (-5)&U64
            counts['idle'] += 1
    for entry in ('begin','end'):
        good_raw,good_context = (raw,context) if entry == 'begin' else (active_raw,active_context)
        for index in range(8):
            for value in (1,APPEND,4096,U64):
                altered = bytearray(good_context);put(altered,SIDE+8*index,value)
                assert single(functions,archive,f'flag-{entry}-{index}-{value}',entry,good_raw,bytes(altered)) == (-5)&U64
                counts['flags'] += 1
    invalid = [(64,0),(64,2),(64,U64),(72,1<<32),(80,1<<32),(88,1<<32),
               (96,0),(96,79),(96,89),(96,U64),(112,256),(112,U64),
               (120,9),(120,U64),(128,1),(128,2),(128,U64),
               (136,1),(144,1),(152,1)]
    for at,value in invalid:
        altered = bytearray(active_context);put(altered,SIDE+at,value)
        assert single(functions,archive,f'protocol-{at}-{value}','end',active_raw,bytes(altered)) == (-5)&U64
        counts['protocol'] += 1
    for nr in (0,59,999):
        q = make_raw(nr);_,q,c = oracle_begin(q,context)
        for at,value in ((104,1),(120,1),(128,1)):
            altered = bytearray(c);put(altered,SIDE+at,value)
            assert single(functions,archive,f'protocol-unused-{nr}-{at}','end',q,bytes(altered)) == (-5)&U64
            counts['protocol'] += 1
    for fault in ('projected-argument','changed-target','gone-target','getter-value','owned-class'):
        if fault == 'owned-class':
            q = make_raw(2,0x40000000,NONBLOCK);c = fresh_context()
        elif fault == 'getter-value':
            q,c = make_raw(72,0,3),context
        else:
            q,c = raw,context
        _,q,c = oracle_begin(q,c);q,c = bytearray(q),bytearray(c)
        put(q,112,32768 if fault == 'getter-value' else 0)
        if fault == 'projected-argument':
            put(q,88,17)
        elif fault == 'changed-target':
            put(c,STATE+8,2)
        elif fault == 'gone-target':
            put(c,STATE+384+40,0)
        elif fault == 'owned-class':
            put(q,72,0x600400)
        assert single(functions,archive,'integrity-'+fault,'end',bytes(q),bytes(c)) == (-5)&U64
        counts['integrity'] += 1
    return dict(**counts,actual_entry_calls=archive.count-first,accessible_allocations_only=True,
                protected_memory_probes=0,mutated_executable_calls=0)


def lifecycle_campaign(functions,router,archive):
    observations = []
    def session(label,model=None):
        value = RouterSession(functions,router,archive,seed=91,model=model)
        page = bytearray(value.arena.read())
        page[1024:1030],page[1040:1045] = b'alpha\0',b'beta\0'
        value.arena.write(page)
        return value
    value = session('alias-lifetime')
    call = lambda label,nr,*args: value.call('alias-lifetime/'+label,nr,*args)
    assert call('first-open',2,original.BASE+1024,2|APPEND|NONBLOCK) == 0
    assert call('second-open',2,original.BASE+1040,2|NONBLOCK) == 1
    assert call('dup',32,0) == 2
    assert call('dupfd-cloexec',72,0,1030,4) == 4
    assert call('replace-second',33,0,1) == 1
    assert get(value.context.read(),SIDE+8) == 0
    assert call('reopen-second',2,original.BASE+1040,2) == 3
    assert get(value.context.read(),SIDE+8) == 0
    assert call('dup3',292,3,4,524288) == 4
    assert call('shared-set',72,3,4,NONBLOCK) == 0
    assert call('shared-get',72,4,3) == (32770|NONBLOCK)
    assert call('range-cloexec',436,0,2,4) == 0
    assert get(value.context.read(),SIDE) == NONBLOCK
    assert call('range-close',436,0,2,0) == 0
    assert get(value.context.read(),SIDE) == 0
    assert call('reopen-first',2,original.BASE+1024,2) == 0
    assert get(value.context.read(),SIDE) == 0
    assert call('replace-new-first',292,4,0,0) == 0
    assert get(value.context.read(),SIDE) == 0
    assert call('close-third',3,3) == 0
    assert call('close-fourth',3,4) == 0
    assert call('last-close',3,0) == 0
    assert value.context.read()[SIDE:SIDE+64] == bytes(64)
    assert call('fresh-open',2,original.BASE+1024,2) == 0
    assert call('fresh-get',72,0,3) == 32770
    observations.append(dict(name='dup-dupfd-dup2-dup3-range-close-reopen',calls=value.router_calls))
    model = original.Model()
    model.operate(0,1,3)
    model.ofds[0][0] = U64
    value = session('maximum-generation',model)
    before = value.context.read()[STATE:STATE+STATE_BYTES]
    assert value.call('maximum-generation/nonblock-only',72,0,4,NONBLOCK) == 0
    assert value.context.read()[STATE:STATE+STATE_BYTES] == before
    assert value.call('maximum-generation/get',72,0,3) == (32770|NONBLOCK)
    assert value.call('maximum-generation/append-overflow',72,0,4,APPEND) == -75
    assert get(value.context.read(),SIDE) == NONBLOCK
    assert value.call('maximum-generation/close-overflow',3,0) == -75
    assert get(value.context.read(),SIDE) == NONBLOCK
    for mask in (16384,262144):
        assert value.call('maximum-generation/unsupported-'+str(mask),72,0,4,mask) == -95
        assert get(value.context.read(),SIDE) == NONBLOCK
    observations.append(dict(name='nonblock-without-canonical-generation-change',calls=value.router_calls,
        canonical_state_unchanged_on_nonblock_only=True,failed_provider_updates_preserve_nonblock=True))
    return dict(histories=observations,actual_original_router_calls=sum(row['calls'] for row in observations),
                actual_owner_entries=2*sum(row['calls'] for row in observations),
                actual_privileged_exec_calls=0,all_original_objects_preserved=True)


def replace_function(source,name,old,new):
    text = source.decode()
    begin = text.index('fn '+name+'(')
    end = text.index('\nend\n',begin)+len('\nend\n')
    body = text[begin:end]
    assert old != new and body.count(old) == 1,(name,old,body.count(old))
    return (text[:begin]+body.replace(old,new,1)+text[end:]).encode()


def control_inventory():
    model = canonical_mask(1<<3,seed=11,append=APPEND)
    model.fds[0],model.fds[3] = [37,3,False],[103,None,False]
    context = fresh_context(model=model,flags=[0]*8)
    raw = make_raw(72|(0x13579bdf<<32),0x1234567800000000,
                   4|(0xabcdef01<<32),0x8000000000000c00)
    _,projected,active = oracle_begin(raw,context)
    completed = bytearray(projected);put(completed,112,0)
    end = ('end',bytes(completed),active,0)
    begin = ('begin',raw,context,0)
    get_context = bytearray(context);put(get_context,SIDE+24,NONBLOCK)
    get_raw = make_raw(72,0,3)
    _,get_raw,get_active = oracle_begin(get_raw,bytes(get_context))
    get_completed = bytearray(get_raw);put(get_completed,112,32770|APPEND)
    getter = ('end',bytes(get_completed),get_active,0)
    owned_raw = make_raw(2,0x40200008,0x8000000000000802)
    _,owned_projected,owned_active = oracle_begin(owned_raw,fresh_context())
    owned_done = bytearray(owned_projected);put(owned_done,112,(-2)&U64)
    owned_end = ('end',bytes(owned_done),owned_active,0)
    busy = ('begin',raw,active,0)
    bad_flags = bytearray(context);put(bad_flags,SIDE+24,4096)
    last_model = canonical_mask(1<<7)
    last = ('begin',make_raw(72,7,4,NONBLOCK),fresh_context(model=last_model),0)
    errno_raw = bytearray(completed);put(errno_raw,112,(-95)&U64)
    negative_get = bytearray(get_completed);put(negative_get,112,U64)
    released = bytearray(active)
    released[STATE:STATE+STATE_BYTES] = original.state_of(original.Model())
    put(released,SIDE+24,NONBLOCK)
    reserved = bytearray(active);put(reserved,SIDE+136,1)
    rows = []
    def add(label,function,old,new,case):
        rows.append(dict(label=label,function=function,old=old,new=new,case=case))
    add('begin-short-raw','native_disk_init_nonblock_begin','{"value":160}','{"value":159}',
        ('begin',raw[:159],context,0))
    add('begin-short-context','native_disk_init_nonblock_begin','{"value":122880}','{"value":122879}',
        ('begin',raw,context[:122879],0))
    add('end-short-raw','native_disk_init_nonblock_end','{"value":160}','{"value":159}',
        ('end',bytes(completed)[:159],active,0))
    add('end-short-context','native_disk_init_nonblock_end','{"value":122880}','{"value":122879}',
        ('end',bytes(completed),active[:122879],0))
    add('busy-begin','native_disk_init_nonblock_begin','bool.and(nb_v8,nb_v9)','bool.or(nb_v8,nb_v9)',busy)
    add('persistent-flags','nb_flags_valid','{"value":2048}','{"value":4096}',
        ('begin',raw,bytes(bad_flags),0))
    add('projection-mask','nb_begin_publish','{"value":18446744073709549567}',
        '{"value":18446744073709550591}',begin)
    add('number-low32','nb_begin_publish','nb_v3:u64 = const() {"value":4294967295}',
        'nb_v3:u64 = const() {"value":18446744073709551615}',begin)
    add('command-low32','nb_begin_publish','nb_v7:u64 = const() {"value":4294967295}',
        'nb_v7:u64 = const() {"value":18446744073709551615}',begin)
    add('descriptor-low32','nb_begin_publish','nb_v11:u64 = const() {"value":4294967295}',
        'nb_v11:u64 = const() {"value":18446744073709551615}',begin)
    add('last-object-liveness','nb_live_mask','{"value":8}','{"value":7}',last)
    add('descriptor-object-word','nb_target','nb_v7:u64 = const() {"value":8}',
        'nb_v7:u64 = const() {"value":0}',begin)
    add('second-owned-window','nb_owned_open','{"value":1075838976}','{"value":1076101120}',
        ('begin',owned_raw,fresh_context(),0))
    add('restore-original-argument','nb_restore','{"value":119144}','{"value":119136}',end)
    add('restore-after-bridge-error','nb_restore','compare.eq(raw_argument_code,nb_v9)',
        'compare.ne(raw_argument_code,nb_v9)',('end',bytes(completed),active,0x80000000))
    add('restore-owned-snapshot','nb_restore','nb_v23:u64 = const() {"value":1}',
        'nb_v23:u64 = const() {"value":0}',owned_end)
    add('getfl-result-slot','nb_finish','{"value":79272}','{"value":79280}',getter)
    add('getfl-combines-nonblock','nb_finish','bit.or(nb_v25,nb_v23)','bit.and(nb_v25,nb_v23)',getter)
    add('setfl-shared-object-slot','nb_finish','nb_v43:u64 = const() {"value":8}',
        'nb_v43:u64 = const() {"value":0}',end)
    add('reconcile-freed-object','nb_reconcile','bool.and(nb_v4,nb_v5)',
        'bool.or(nb_v4,nb_v5)',('end',bytes(completed),bytes(released),0))
    add('bridge-success-admission','nb_end_plan','compare.eq(bridge_code,nb_v2)',
        'compare.ne(bridge_code,nb_v2)',('end',bytes(completed),active,1))
    add('bridge-full-u32-return','nb_finish',
        '  nb_v49:u64 = int.cast(done_code) {"mode":"wrap"}',
        '  nb_v49:u64 = const() {"value":0}',
        ('end',bytes(completed),active,0x80000000))
    add('clear-active-word','nb_clear_transaction','{"value":64}','{"value":72}',end)
    add('setfl-errno-admission','nb_status_plan','compare.eq(setter_value,nb_v15)',
        'compare.ne(setter_value,nb_v15)',('end',bytes(errno_raw),active,0))
    add('getfl-negative-return','nb_status_plan','compare.lt(getter_value,nb_v7)',
        'compare.ge(getter_value,nb_v7)',('end',bytes(negative_get),get_active,0))
    add('active-protocol','nb_active_valid','nb_v41:u64 = const() {"value":1}',
        'nb_v41:u64 = const() {"value":0}',('end',bytes(completed),context,0))
    add('reserved-protocol','nb_active_valid','nb_v39:u64 = const() {"value":136}',
        'nb_v39:u64 = const() {"value":144}',('end',bytes(completed),bytes(reserved),0))
    assert len(rows) == 27 and len({row['label'] for row in rows}) == 27
    return rows


def compiled_controls(directory,report,original_functions,archive):
    directory.mkdir(parents=True,exist_ok=False)
    source = native.SOURCE.read_bytes()
    compiler = Path(report['compilers']['disjoint']['path'])
    core = Path(report['compilers']['core']['path'])
    observations,keepalive,retained = [],[],{}
    for item in control_inventory():
        label = item['label']
        child = directory/label;child.mkdir()
        changed = replace_function(source,item['function'],item['old'],item['new'])
        row = native.compile_source(child/'objects',compiler,changed,name='control-'+label)
        native.inspect_caller(row)
        admission = child/'admission';admission.mkdir()
        graph = dispatch.admit_and_link(core,admission,[Path(row['path'])],
            exported=native.EXPORTS[0],expected_object_sha256=[row['object_sha256']])
        assert (graph['prelink']['objects'],graph['prelink']['records'],
                graph['prelink']['relocations'],graph['prelink']['object_capacity']) == (1,2,0,24)
        library,functions,reread,binding = load_owner(graph['linked']['path'],row)
        keepalive.append((library,reread))
        kind,raw,context,bridge = item['case']
        roots = [Guarded(raw,61),Guarded(context,201)]
        original_result = owner_call(original_functions,kind,roots,archive,'control-baseline/'+label,bridge=bridge)
        roots = [Guarded(raw,61),Guarded(context,201)]
        result = owner_call(functions,kind,roots,archive,'compiled-control/'+label,
                           bridge=bridge,matching=False,control=label)
        reread()
        assert Path(row['path']).with_suffix('.hepta').read_bytes() == changed
        saved = dict(label=label,source_sha256=sha(changed),caller=row,graph=graph,binding=binding,
            original_result=original_result,control_result=result,detected=True,
            native_control_entry_calls=1,normal_return=True,protected_memory_experiments=0,
            modified_machine_code_executions=0,source_compilation_only=True)
        save(child/'report.json',saved)
        observations.append(saved)
        retained.update({str(path):native.identity(path) for path in sorted(child.rglob('*')) if path.is_file()})
    assert native.SOURCE.read_bytes() == source
    for _,check in keepalive:
        check()
    assert retained == {path:native.identity(path) for path in retained}
    return dict(count=27,baseline_calls=27,compiled_normal_return_calls=27,
        controls=observations,retained_files=retained,all_detected=True),keepalive


def replay_archive(directory):
    directory = Path(directory)
    index = json.loads((directory/'index.json').read_bytes())
    counts,controlled,seen = {},set(),set()
    calls = 0
    with (directory/'roots.zlib').open('rb') as pack, (directory/'calls.jsonl').open() as stream:
        def read_blob(digest):
            item = index[digest]
            pack.seek(item['offset'])
            raw = zlib.decompress(pack.read(item['bytes']))
            assert len(raw) == item['raw_bytes'] and sha(raw) == digest
            seen.add(digest)
            return raw
        for line in stream:
            row = json.loads(line)
            assert row['index'] == calls
            before,after = ([read_blob(x) for x in row[key]] for key in ('before','after'))
            assert len(before) == len(after)
            for a,b in zip(before,after):
                assert len(a) == len(b) and a[:64] == b[:64] and a[-64:] == b[-64:]
            inputs,outputs = ([value[64:-64] for value in group] for group in (before,after))
            kind = row['kind']
            if kind == 'owner':
                assert len(inputs) == 2 and row['actual_entry_calls'] == 1
                wanted = (oracle_begin(*inputs,lengths=row['lengths']) if row['entry'] == 'begin'
                          else oracle_end(*inputs,row['bridge'],lengths=row['lengths']))
                matched = (row['result'],*outputs) == wanted
                assert wanted[0] == row['expected_result']
                assert matched is row['matches_oracle'] is row['required_match']
                if row['control'] is not None:
                    assert not matched and row['control'] not in controlled
                    controlled.add(row['control'])
                else:
                    assert matched
            elif kind == 'router':
                assert len(inputs) == 3 and row['actual_router_calls'] == 1 and row['ordinary_objects'] == 23
                raw,context,arena = inputs
                state = context[STATE:STATE+STATE_BYTES]
                result,request,new_arena,new_state = original.model_result(decode_model(state),
                    context[PACKET:PACKET+224],arena,state)
                new_context = bytearray(context)
                new_context[PACKET:PACKET+224] = request
                new_context[STATE:STATE+STATE_BYTES] = new_state
                assert row['result'] == row['expected_result'] == result
                assert outputs == [raw,bytes(new_context),new_arena]
            elif kind == 'layout':
                wanted = (prepare_transport(*inputs) if row['layout'] == 'capture'
                          else finish_transport(*inputs,row['result']))
                assert outputs == list(wanted)
            else:
                assert kind == 'fixture' and row['actual_native_provider_calls'] == 0
            calls += 1
            counts[kind] = counts.get(kind,0)+1
    assert seen == set(index) and controlled == {row['label'] for row in control_inventory()}
    return dict(status='PASS',complete_records=calls,kinds=counts,
        all_guarded_root_blobs_reread=len(seen),compiled_controls_replayed=len(controlled),
        new_native_calls=0,new_linux_executions=0,new_guest_executions=0)


def source_paths():
    seen = set()
    pending = [Path(__file__).resolve(),Path(original.__file__).resolve(),
               Path(linux.__file__).resolve(),Path(dispatch.__file__).resolve()]
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node,ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names = [node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(seen | set(native.source_paths()) |
                  {linux.SOURCE,ROOT/'docs/native-disk-init-nonblock-host.md'})


def frozen_inputs(paths,directory):
    rows = {}
    for path in paths:
        path = Path(path).resolve()
        assert path.is_relative_to(ROOT)
        key = str(path.relative_to(ROOT))
        raw = path.read_bytes()
        target_path = directory/key
        target_path.parent.mkdir(parents=True,exist_ok=True)
        target_path.write_bytes(raw)
        rows[key] = dict(sha256=sha(raw),bytes=len(raw))
    return rows


def reread_inputs(rows,directory):
    for name,row in rows.items():
        raw = (ROOT/name).read_bytes()
        assert dict(sha256=sha(raw),bytes=len(raw)) == row
        assert (directory/name).read_bytes() == raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native-report','views-compiler-dir','subviews-compiler-dir','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    for name in ('core-compiler','disjoint-compiler-dir'):
        parser.add_argument('--'+name,type=Path)
    args = parser.parse_args()
    output = args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report = dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        actual_privileged_bridge_calls=0,actual_privileged_provider_calls=0,
        actual_privileged_exec_calls=0,guest_executions=0,full_linux_acceptance='HOLD',
        controlled_middle_is_original_provider=False,python_transport_is_privileged_bridge=False,
        new_protected_memory_probes=0,modified_machine_code_executions=0)
    archive = None
    archived = None
    try:
        native_report_path = args.native_report.resolve()
        native_report_bytes = native_report_path.read_bytes()
        component = native.verify(json.loads(native_report_bytes))
        core = (args.core_compiler or Path(component['compilers']['core']['path'])).resolve()
        disjoint = (args.disjoint_compiler_dir or Path(component['compilers']['disjoint']['path']).parent).resolve()
        views,subviews = args.views_compiler_dir.resolve(),args.subviews_compiler_dir.resolve()
        assert C.sizeof(C.c_void_p) == C.sizeof(C.c_size_t) == 8
        assert native.identity(core) == component['compilers']['core']
        assert native.identity(disjoint/'compiler-rebuilt-2') == component['compilers']['disjoint']
        inputs = frozen_inputs(source_paths(),output/'inputs')
        compilers = dict(core=core,disjoint=disjoint/'compiler-rebuilt-2',
                         views=views/'compiler-rebuilt-2',subviews=subviews/'compiler-rebuilt-2',
                         python=Path(sys.executable).resolve())
        for name in ('gcc','as','ld','nm','objdump'):
            found = shutil.which(name)
            assert found,name
            compilers[name] = Path(found).resolve()
        tool_ids = {name:native.identity(path) for name,path in compilers.items()}
        report.update(component_report=native.identity(native_report_path),source_inputs=inputs,tools=tool_ids)
        save(output/'report.json',report)
        bundle = dispatch.build_bundle(compilers['subviews'],compilers['views'],core,output/'original-router',
                                       disjoint_compiler_dir=disjoint)
        assert bundle['status'] == 'PASS' and bundle['production']
        assert bundle['production_provider_bodies_unchanged'] and bundle['all_source_and_tool_inputs_reread']
        assert (bundle['prelink']['objects'],bundle['prelink']['records'],
                bundle['prelink']['relocations'],bundle['prelink']['object_capacity']) == (23,53,36,24)
        old_paths = list(map(Path,bundle['object_paths']))
        old_objects = [path.read_bytes() for path in old_paths]
        old_hashes = list(map(sha,old_objects))
        assert old_hashes == bundle['prelink']['admitted_object_sha256']
        caller = component['caller']
        paths = old_paths + [Path(caller['path'])]
        hashes = old_hashes + [caller['object_sha256']]
        admission = output/'combined-admission';admission.mkdir()
        graph = dispatch.admit_and_link(core,admission,paths,exported=dispatch.EXPORT,
                                       expected_object_sha256=hashes)
        assert (graph['prelink']['objects'],graph['prelink']['records'],
                graph['prelink']['relocations'],graph['prelink']['object_capacity']) == (24,55,36,24)
        assert graph['prelink']['admitted_object_sha256'] == hashes
        library_path = Path(graph['linked']['path'])
        final = native.elf(library_path.read_bytes())
        expected_metadata = b''.join(native.elf(path.read_bytes())['sections']['.hia.abi']['data'] for path in paths)
        assert final['sections']['.hia.abi']['data'] == expected_metadata
        keeper,functions,reread,binding = load_owner(library_path,caller)
        router_keeper,router,router_binding = original.load_checked(library_path)
        report.update(original_router=bundle,combined_graph=graph,
            exact_object_paths=[str(path) for path in paths],exact_object_sha256=hashes,
            original_23_objects_preserved=True,owner_loaded_binding=binding,
            router_loaded_binding=router_binding,combined_metadata_sha256=sha(expected_metadata))
        save(output/'report.json',report)
        producer_files = {str(path):native.identity(path) for directory in (output/'original-router',admission)
                          for path in sorted(directory.rglob('*')) if path.is_file()}
        rows = list(linux.cases())
        assert len(rows) == 604
        save(output/'case-inventory.json',rows)
        reference,reference_raw = fresh_linux(output/'fresh-linux-reference',rows,compilers['gcc'])
        report['fresh_linux_reference'] = reference
        reference_files = {str(path):native.identity(path) for path in sorted((output/'fresh-linux-reference').rglob('*'))
                           if path.is_file()}
        archive = Archive(output/'observations')
        report['linux_comparison'] = reference_campaign(functions,router,archive,rows,reference,reference_raw,output)
        report['lifecycle_histories'] = lifecycle_campaign(functions,router,archive)
        report['controlled_owner'] = controlled_campaign(functions,archive)
        report['refusals'] = refusal_campaign(functions,archive)
        report['compiled_controls'],control_libraries = compiled_controls(output/'compiled-controls',component,functions,archive)
        archived = archive.close()
        report['observations'] = archived
        replayed = replay_archive(output/'observations')
        assert replayed['complete_records'] == archived['records'] and replayed['kinds'] == archived['kinds']
        assert replayed['kinds']['owner'] == 36486
        assert replayed['kinds']['router'] == 16396
        assert replayed['kinds']['layout'] == 32792 and replayed['kinds']['fixture'] == 1750
        report['complete_readback'] = replayed
        decoded_again = linux.decode((output/'fresh-linux-reference/observe.stdout').read_bytes(),rows)
        assert decoded_again == reference['decoded']
        comparison = json.loads((output/'linux-comparison.json').read_bytes())
        assert len(comparison) == 604
        root_index = json.loads((output/'observations/index.json').read_bytes())
        for item,row in zip(comparison,decoded_again['rows']):
            assert item['observed'] == {key:row['observed'][key] for key in BEHAVIOR_FIELDS}
            assert item['full_user_sha256'] == row['memory_sha256'] and item['full_file_sha256'] == row['file_sha256']
            assert all(item[key] in root_index for key in ('final_raw_sha256','final_context_sha256','final_arena_sha256'))
        reread()
        for _,check in control_libraries:
            check()
        assert producer_files == {path:native.identity(path) for path in producer_files}
        assert reference_files == {path:native.identity(path) for path in reference_files}
        retained_controls = report['compiled_controls']['retained_files']
        assert retained_controls == {path:native.identity(path) for path in retained_controls}
        for key in ('compressed_pack','trace','index'):
            assert native.identity(archived[key]['path']) == archived[key]
        assert native.elf(library_path.read_bytes())['sections']['.hia.abi']['data'] == expected_metadata
        assert [path.read_bytes() for path in old_paths] == old_objects
        assert [sha(path.read_bytes()) for path in paths] == hashes
        for name,digest in bundle['source_inputs'].items():
            assert sha((ROOT/name).read_bytes()) == digest
            assert sha((output/'original-router/inputs'/name).read_bytes()) == digest
        reread_inputs(inputs,output/'inputs')
        assert tool_ids == {name:native.identity(path) for name,path in compilers.items()}
        assert native_report_path.read_bytes() == native_report_bytes
        assert native.verify(json.loads(native_report_bytes)) == component
        report.update(status='PASS',all_source_tools_objects_and_loaded_text_reread=True,
            producer_files=producer_files,linux_reference_files=reference_files,
            actual_owner_entry_calls=36486,original_owner_entry_calls=36459,
            compiled_control_entry_calls=27,actual_original_router_calls=16396,
            fresh_linux_host_tested_calls=1208,complete_guarded_owner_bytes_per_exact_shape_call=123296,
            external_guards_per_owner_call=256,complete_call_records=replayed['complete_records'])
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        if archive is not None and archived is None:
            try:
                report['partial_observations'] = archive.close()
            except Exception as closing_error:
                report['observation_close_error'] = repr(closing_error)
        save(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],owner_entry_calls=report['actual_owner_entry_calls'],
        original_router_calls=report['actual_original_router_calls'],
        linux_fixtures=604,compiled_controls=27,privileged_bridge_calls=0,guests=0),sort_keys=True))


if __name__ == '__main__':
    main()
