#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author typed HIA for protected singleton memory policy and live capture."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('memory-policy source checks require assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
BOOT = Path('src/disk_init_brk_policy_boot_v1.hepta')
CAPTURE = Path('src/disk_init_brk_prepare_capture_v1.hepta')
BOOT_ABI = Path('compatibility/disk-init-brk-policy-boot-v1-abi.json')
CAPTURE_ABI = Path('compatibility/disk-init-brk-prepare-capture-v1-abi.json')
BOOT_EXPORT = 'native_disk_init_brk_policy_boot_v1'
CAPTURE_EXPORT = 'native_disk_init_brk_prepare_capture_v1'
MASK = (1 << 64) - 1
MAGIC = int.from_bytes(b'HIAMMP01', 'little')
CAPTURE_MAGIC = 3544408001328793928
POLICY_AT, POLICY_BYTES = 1280, 128
PREPARE_AT, PREPARE_BYTES = 1408, 168
OUTPUT_AT, OUTPUT_BYTES = 1584, 160
CONTEXT_BYTES = 40960
FIELDS = dict(magic=0, version=8, pid=16, incarnation=24,
              limit_generation=32, rlim_cur=40, start_brk=48,
              end_data=56, start_data=64, accepted_image_bytes=72,
              data_filesz=80, data_memsz=88, data_file_offset=96,
              accepted_entry=104, reserved0=112, reserved1=120)
PINNED = {
    'src/disk_init_brk_plan.hepta': '009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29',
    'src/disk_init_brk_init.hepta': '0fea32fde69df97b44509bba692397e95bf6c92c6e89bde75d73655cbfb89a82',
    'src/disk_init_elf_layout.hepta': '8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6',
    'src/elf64_load_segments.hepta': '0e553469db062e70bda7b11e3e9a758c3c111fbff8b881260bce4a5ceca63a6a',
    'src/disk_init_vm_frame.hepta': '58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774',
    'compatibility/disk-init-shared-vm-coordinator-contract.json': '3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c',
}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def function(raw, name):
    matches = re.findall(rb'(?ms)^fn ' + name.encode() + rb'\(.*?^end\n', raw)
    assert len(matches) == 1, name
    return matches[0].decode()

def rename(text, names):
    for old, new in names.items():
        text = re.sub(r'\b' + re.escape(old) + r'\b', new, text)
    return text

class HIA:
    """Deterministic typed source spelling; never emits native instructions."""
    def __init__(self, text=''):
        self.lines = [text.rstrip('\n')] if text else []
        self.serial = 0
    def add(self, text):
        self.lines.append(text.rstrip('\n'))
    def value(self, typ, expression, hint='v'):
        self.serial += 1
        name = f'{hint}_{self.serial}'
        self.lines.append(f'  {name}:{typ} = {expression}')
        return name
    def const(self, value, typ='u64'):
        return self.value(typ, 'const() ' + json.dumps({'value':value}, separators=(',',':')))
    def call(self, function_name, args, typ='u64'):
        return self.value(typ, f'call({",".join(args)}) ' + json.dumps({'function':function_name}, separators=(',',':')))
    def read(self, root, offset, function_name='policy_read'):
        return self.call(function_name, [root, self.const(offset, 'usize')])
    def image_read(self, root, offset, width=8):
        return self.call('policy_image_read', [root, self.const(offset, 'usize'), self.const(width, 'usize')])
    def check(self, op, a, b):
        return self.value('bool', f'compare.{op}({a},{b})')
    def all(self, values):
        assert values
        result = values[0]
        for value in values[1:]:
            result = self.value('bool', f'bool.and({result},{value})')
        return result
    def write(self, root, offset, value):
        self.call('policy_write', [root, self.const(offset, 'usize'), value], 'u32')
    def text(self):
        return '\n'.join(self.lines) + '\n'

def boot_source(inputs):
    h = HIA('''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_brk_policy_boot_v1)
fn native_disk_init_brk_policy_boot_v1(image:readbuf,policy:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(image:readbuf,policy:mutbuf)
  image_length:usize = buffer.len(image)
  policy_length:usize = buffer.len(policy)
  image_min:usize = const() {"value":176}
  image_max:usize = const() {"value":65536}
  policy_size:usize = const() {"value":128}
  image_long:bool = compare.ge(image_length,image_min)
  image_short:bool = compare.le(image_length,image_max)
  image_shape:bool = bool.and(image_long,image_short)
  policy_shape:bool = compare.eq(policy_length,policy_size)
  shapes:bool = bool.and(image_shape,policy_shape)
  branch shapes vacant(image,policy) shape_error()
block vacant(vacant_image:readbuf,vacant_policy:mutbuf)
  empty:bool = call(vacant_policy) {"function":"policy_all_zero"}
  branch empty admission(vacant_image,vacant_policy) busy_error()
block admission(accepted_image:readbuf,unpublished_policy:mutbuf)
  image_status:u32 = call(accepted_image) {"function":"policy_image_admit"}
  zero:u32 = const() {"value":0}
  image_accepted:bool = compare.eq(image_status,zero)
  branch image_accepted layout(accepted_image,unpublished_policy) image_error()
block layout(layout_image:readbuf,layout_policy:mutbuf)
  fixed_layout:bool = call(layout_image) {"function":"policy_fixed_layout"}
''')
    checks = ['fixed_layout']
    for at,width,value in [(32,8,64),(54,2,56),(56,2,2)]:
        checks.append(h.check('eq', h.image_read('layout_image',at,width), h.const(value)))
    h.add(f'  branch {h.all(checks)} publish(layout_image,layout_policy) image_error()')
    h.add('block publish(publish_image:readbuf,publish_policy:mutbuf)')
    start = h.image_read('publish_image',136)
    filesz = h.image_read('publish_image',152)
    memsz = h.image_read('publish_image',160)
    end = h.value('u64',f'int.add.wrap({start},{filesz})')
    start_brk = h.value('u64',f'int.add.wrap({start},{memsz})')
    image_size = h.value('usize','buffer.len(publish_image)')
    image_bytes = h.value('u64',f'int.cast({image_size}) {{"mode":"wrap"}}')
    entry = h.image_read('publish_image',24)
    dynamic = {48:start_brk,56:end,64:start,72:image_bytes,80:filesz,88:memsz,104:entry}
    constants = {8:1,16:1,24:1,32:1,40:MASK,96:4096,112:0,120:0}
    for offset in sorted(set(dynamic)|set(constants)):
        h.write('publish_policy',offset,dynamic[offset] if offset in dynamic else h.const(constants[offset]))
    h.write('publish_policy',0,h.const(MAGIC))
    h.add('''  success:u64 = const() {"value":0}
  ret(success)
block shape_error()
  bad_shape:u64 = const() {"value":18446744073709551594}
  ret(bad_shape)
block busy_error()
  not_fresh:u64 = const() {"value":18446744073709551600}
  ret(not_fresh)
block image_error()
  bad_image:u64 = const() {"value":18446744073709551608}
  ret(bad_image)
end
fn policy_all_zero(bytes:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(bytes:mutbuf)
  first:usize = const() {"value":0}
  length:usize = buffer.len(bytes)
  jump loop(bytes,first,length)
block loop(loop_bytes:mutbuf,index:usize,limit:usize)
  more:bool = compare.lt(index,limit)
  branch more byte(loop_bytes,index,limit) yes()
block byte(byte_bytes:mutbuf,at:usize,byte_limit:usize)
  value:u8 = buffer.load(byte_bytes,at)
  zero:u8 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  branch empty next(byte_bytes,at,byte_limit) no()
block next(next_bytes:mutbuf,old_at:usize,next_limit:usize)
  one:usize = const() {"value":1}
  after:usize = int.add.wrap(old_at,one)
  jump loop(next_bytes,after,next_limit)
block yes()
  all_empty:bool = const() {"value":true}
  ret(all_empty)
block no()
  dirty:bool = const() {"value":false}
  ret(dirty)
end''')
    elf = inputs['src/elf64_load_segments.hepta'].decode()
    elf = elf[elf.index('fn elf64_load_segments('):]
    assert elf.count('reply:mutbuf') == 2 and elf.count('scratch:mutbuf') == 2
    assert not re.search(r'\b(?:reply|scratch)\b', '\n'.join(elf.splitlines()[2:]))
    elf = elf.replace('image:readbuf,reply:mutbuf,scratch:mutbuf', 'image:readbuf')
    elf = rename(elf, {'elf64_load_segments':'policy_image_admit',
                      'read16':'policy_elf_read16','read32':'policy_elf_read32','read64':'policy_elf_read64'})
    h.add(elf)
    layout = inputs['src/disk_init_elf_layout.hepta']
    h.add(rename(function(layout,'layout_policy'),{'layout_policy':'policy_fixed_layout','layout_read':'policy_image_read'}))
    h.add(rename(function(layout,'layout_read'),{'layout_read':'policy_image_read'}))
    h.add(rename(function(inputs['src/disk_init_brk_init.hepta'],'brk_init_write_word'),{'brk_init_write_word':'policy_write'}))
    return h.text().encode()

def capture_source(inputs):
    h = HIA('''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_brk_prepare_capture_v1)
fn native_disk_init_brk_prepare_capture_v1(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  context_length:usize = buffer.len(context)
  required:usize = const() {"value":40960}
  shape:bool = compare.eq(context_length,required)
  branch shape request(context) shape_error()
block request(request_context:mutbuf)
  request_view:readbuf = borrow.read(request_context)
''')
    checks = [h.check('eq',h.read('request_view',at),h.const(value)) for at,value in [(384,0),(392,12)]]
    ready = h.all(checks)
    h.add('  _ = loan.end(request_view)')
    h.add(f'  branch {ready} policy(request_context) shape_error()')
    h.add('''block policy(policy_context:mutbuf)
  policy_view:readbuf = borrow.read(policy_context)
  canonical_policy:bool = call(policy_view) {"function":"policy_capture_valid"}
''')
    start_brk = h.read('policy_view',POLICY_AT+48)
    h.add('  _ = loan.end(policy_view)')
    h.add(f'  branch canonical_policy state(policy_context,{start_brk}) integrity_error()')
    h.add('''block state(state_context:mutbuf,policy_start:u64)
  state_at:usize = const() {"value":752}
  state_size:usize = const() {"value":64}
  state_view:readbuf = borrow.read_range(state_context,state_at,state_size)
  canonical_state:bool = call(state_view) {"function":"policy_state_valid"}
''')
    minimum = h.read('state_view',24)
    match = h.check('eq',minimum,'policy_start')
    h.add('  _ = loan.end(state_view)')
    h.add(f'  branch canonical_state binding(state_context,{match}) integrity_error()')
    h.add('''block binding(bound_context:mutbuf,bound:bool)
  branch bound publish(bound_context) stale_error()
block publish(publish_context:mutbuf)
  publish_view:readbuf = borrow.read(publish_context)
''')
    values = {at:h.read('publish_view',POLICY_AT+at) for at in (16,24,32,40,48,56,64)}
    requested = h.read('publish_view',400)
    h.add('  _ = loan.end(publish_view)')
    h.write('publish_context',PREPARE_AT+8,h.const(1))
    for to,fr in ((16,16),(24,24),(32,32),(40,16),(48,24),(56,32),(64,40),(72,48),(80,56),(88,64)):
        h.write('publish_context',PREPARE_AT+to,values[fr])
    h.write('publish_context',PREPARE_AT+160,requested)
    h.add('''  copied:u64 = call(publish_context) {"function":"policy_capture_snapshot"}
''')
    h.write('publish_context',PREPARE_AT,h.const(CAPTURE_MAGIC))
    h.add('''  success:u64 = const() {"value":0}
  ret(success)
block shape_error()
  bad_shape_or_request:u64 = const() {"value":18446744073709551594}
  ret(bad_shape_or_request)
block integrity_error()
  bad_policy_or_state:u64 = const() {"value":18446744073709551611}
  ret(bad_policy_or_state)
block stale_error()
  mismatched_start_brk:u64 = const() {"value":18446744073709551605}
  ret(mismatched_start_brk)
end
fn policy_capture_valid(context:readbuf) -> (bool) effects(read,trap) entry(start)
block start(context:readbuf)
''')
    checks=[]
    fixed={0:MAGIC,8:1,16:1,24:1,32:1,40:MASK,48:0x40008000,
           64:0x40004000,88:16384,96:4096,112:0,120:0}
    for at,value in fixed.items():
        checks.append(h.check('eq',h.read('context',POLICY_AT+at),h.const(value)))
    image_bytes=h.read('context',POLICY_AT+72)
    filesz=h.read('context',POLICY_AT+80)
    end_data=h.read('context',POLICY_AT+56)
    entry=h.read('context',POLICY_AT+104)
    room=h.value('u64',f'int.sub.wrap({image_bytes},{h.const(4096)})')
    file_end=h.value('u64',f'int.add.wrap({h.const(0x40004000)},{filesz})')
    checks.extend([h.check('ge',image_bytes,h.const(4096)),h.check('le',image_bytes,h.const(65536)),
                   h.check('le',filesz,h.const(16384)),h.check('le',filesz,room),
                   h.check('eq',end_data,file_end),h.check('ge',entry,h.const(0x40000000)),
                   h.check('lt',entry,h.const(0x40001000))])
    h.add(f'  ret({h.all(checks)})\nend')
    h.add('''fn policy_capture_snapshot(context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(context:mutbuf)
  first:usize = const() {"value":0}
  jump loop(context,first)
block loop(loop_context:mutbuf,index:usize)
  limit:usize = const() {"value":64}
  more:bool = compare.lt(index,limit)
  branch more byte(loop_context,index) done()
block byte(byte_context:mutbuf,byte_index:usize)
  source:usize = const() {"value":752}
  target:usize = const() {"value":1504}
  source_at:usize = int.add.wrap(source,byte_index)
  target_at:usize = int.add.wrap(target,byte_index)
  value:u8 = buffer.load(byte_context,source_at)
  _ = buffer.store(byte_context,target_at,value)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(byte_index,one)
  jump loop(byte_context,next)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end''')
    plan=inputs['src/disk_init_brk_plan.hepta']
    names={'brk_valid_state':'policy_state_valid','brk_read_word':'policy_read'}
    h.add(rename(function(plan,'brk_valid_state'),names))
    h.add(rename(function(plan,'brk_read_word'),names))
    h.add(rename(function(inputs['src/disk_init_brk_init.hepta'],'brk_init_write_word'),{'brk_init_write_word':'policy_write'}))
    return h.text().encode()

def generated(root=ROOT):
    root=Path(root)
    inputs={path:(root/path).read_bytes() for path in PINNED}
    for path,expected in PINNED.items():
        assert sha(inputs[path])==expected, path
    boot,capture=boot_source(inputs),capture_source(inputs)
    shared=dict(encoding='little-endian-u64', bytes=128, fields=FIELDS,
        magic=str(MAGIC), magic_bytes='HIAMMP01', version=1,
        initial_pid=1, initial_incarnation=1, initial_limit_generation=1,
        rlim_cur=str(MASK), finite_rlimit_mutation_supported=False,
        start_brk=0x40008000, start_data=0x40004000,
        end_data_expression='image.u64[136] + image.u64[152]',
        start_brk_expression='image.u64[136] + image.u64[160]',
        file_size_and_bss_memory_size_distinct=True,
        data_memsz=16384, data_file_offset=4096, reserved_words_zero=[112,120])
    custody=[
        'The runtime owns one protected system_context allocation and one active boot process. The caller binds this allocation to that sole live process; in-band PID/incarnation equality is not authentication.',
        'The initializer receives the exact immutable image held by the accepted boot loading chain. Revalidation of bytes does not establish image provenance or custody.',
        'The protected policy is published once into fresh zero storage after ELF admission and before user execution. No user alias, policy setter, exec replacement, fork or process reuse is admitted by this singleton contract.',
        'The caller serializes capture, admission, planning and subsequent commit with the live request and canonical state. No asynchronous reader or writer observes byte-store intermediates.',
        'All supplied roots are resident allocations of their complete declared lengths, disjoint from active native frames; boot image and policy roots are pairwise disjoint.',
    ]
    scope=dict(ordinary_allocated_buffers_only=True, privileged_operations=False,
        physical_ownership_qualified=False, physical_commit_qualified=False,
        actual_runtime_custody_qualified=False, guest_execution=False,
        finite_rlimit_syscalls=False, scheduler_or_multitask_support=False,
        full_linux_acceptance='HOLD')
    base=dict(profile='hepta.hia.program.disjoint.v1', result='u64',
        effects=['read','write','trap'], effect_bits=14, contract=1,
        policy=shared, original_inputs={p:dict(bytes=len(raw),sha256=sha(raw)) for p,raw in inputs.items()},
        caller_contract=custody, scope=scope,
        qualification=dict(status='SOURCE_ONLY_PENDING_NATIVE_EVIDENCE', native_compilation=False,
                           native_execution=False, runtime_adoption=False))
    boot_abi=dict(base, schema='heptakernel.disk-init-brk-policy-boot-abi.v1',
        source=str(BOOT), source_bytes=len(boot), source_sha256=sha(boot), export=BOOT_EXPORT,
        parameters=['readbuf','mutbuf'], parameter_codes=[6,7], machine_argument_words=4,
        roots=dict(image=dict(minimum_bytes=176,maximum_bytes=65536,mode='read-only'),policy=dict(bytes=128,mode='fresh mutable')),
        initialization=dict(all_128_policy_bytes_zero_before_first_write=True,
            reinitialization_refused=True, complete_original_elf_admission=True,
            elf_admission_derivation='Exact original elf64_load_segments function graph with helper identifiers prefixed and the two unused reply/scratch roots removed.',
            fixed_layout_derivation='Exact original layout_policy and layout_read bodies with helper identifiers prefixed, plus phoff64/phentsize56/phnum2 checks.',
            magic_written_last=True, success_writes_all_128_bytes=True,
            every_refusal_preserves_image_and_policy=True, all_shapes_checked_before_payload_access=True),
        returns={'0':'INITIALIZED',str(MASK-21):'SHAPE_ERROR',str(MASK-15):'ALREADY_INITIALIZED_OR_DIRTY',str(MASK-7):'IMAGE_REFUSED'},
        private_status_not_linux_errno=True)
    geometry=dict(system_context_bytes=122880,shared_context_base=0,shared_context_bytes=40960,
        binding_source='src/disk_init_vm_frame.hepta',
        binding='route_v94=0 and route_v95=40960 select the shared coordinator subview of system_context.',
        policy=[1280,128],prepare=[1408,168],output_reserved_for_consumer=[1584,160],
        canonical_brk_state=[752,64],existing_plan=[816,128],live_normalized_request=[384,64],
        first_existing_metadata=4096,fs_tail=[119040,176],
        absolute_policy_interval=[1280,1408],absolute_prepare_interval=[1408,1576],
        absolute_consumer_output_interval=[1584,1744],
        runtime_physical_nonoverlap_proof_provided=False)
    capture_fields={'magic':0,'version':8,'captured_pid':16,'captured_incarnation':24,
        'captured_limit_generation':32,'expected_pid':40,'expected_incarnation':48,
        'expected_limit_generation':56,'rlim_cur':64,'mm_start_brk':72,
        'mm_end_data':80,'mm_start_data':88,'captured_brk_state':96,'requested':160}
    capture_abi=dict(base,schema='heptakernel.disk-init-brk-prepare-capture-abi.v1',
        source=str(CAPTURE),source_bytes=len(capture),source_sha256=sha(capture),export=CAPTURE_EXPORT,
        parameters=['mutbuf'],parameter_codes=[7],machine_argument_words=2,
        exact_root_bytes=[CONTEXT_BYTES],runtime_regions=geometry,
        preparation=dict(bytes=168,fields=capture_fields,magic=str(CAPTURE_MAGIC),version=1,
            admission_prefix_bytes=160,provider='compatibility/disk-init-brk-prepare-v1-abi.json',
            state_snapshot=dict(source=[752,64],destination=[1504,64],all_bytes_copied=True),
            requested_source=400,requested_width=64,magic_written_last=True),
        validation_order=['Exact context40960 before payload access.',
            'Live normalized phase384==0 and syscall number392==12.',
            'Protected immutable singleton policy format, identity, generation, infinity limit and geometry.',
            'Exact original brk_valid_state logic over current state752/64.',
            'Current state.minimum24 equals protected policy.start_brk48; state.ceiling40 is independent.',
            'Publish fresh168-byte preparation from protected policy, all64 current state bytes, and raw requested400.'],
        preservation=dict(on_refusal='All40960 input bytes preserved.',
            on_success='Only [1408,1576) may change; all168 bytes are overwritten.',
            canonical_state_unchanged=True,existing_plan_unchanged=True,backend_receipt_unchanged=True,
            policy_unchanged=True,consumer_output_unchanged=True),
        returns={'0':'CAPTURED',str(MASK-21):'SHAPE_OR_PHASE_OR_SYSCALL_ERROR',
                 str(MASK-4):'POLICY_OR_CURRENT_STATE_INTEGRITY_ERROR',str(MASK-10):'START_BRK_BINDING_ERROR'},
        private_status_not_linux_errno=True)
    encode=lambda obj:(json.dumps(obj,indent=2,sort_keys=True)+'\n').encode()
    return {BOOT:boot,CAPTURE:capture,BOOT_ABI:encode(boot_abi),CAPTURE_ABI:encode(capture_abi)}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--root',type=Path,default=ROOT)
    args=parser.parse_args()
    rows=[]
    for path,raw in generated(args.root).items():
        target=args.root/path
        if args.check:
            assert target.read_bytes()==raw,path
        else:
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw)
        rows.append(dict(path=str(path),bytes=len(raw),sha256=sha(raw)))
    print(json.dumps(dict(status='SOURCE_BINDING_PASS' if args.check else 'AUTHORED',
        files=rows,native_compilations=0,target_calls=0,guest_executions=0)))

if __name__=='__main__':
    main()
