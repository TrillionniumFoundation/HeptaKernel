#!/usr/bin/env python3
"""Author a closed, readonly guard for the fixed initial-task callback prefix.

Only text and JSON are produced. This author executes no HIA entry, compiler,
linker, provider or guest. Storage provenance belongs to the actual caller.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    'src/disk_init_task_owner.hepta': '5594894c1e37ddae5c0b8bfe52c1730364e10817',
    'compatibility/disk-init-task-owner-abi.json': 'f27505b15b3914081ab7afa8bf740e6e37a23b51',
    'arch/x86_64/disk_init_boot.S': '1d47d0f3d0ad61a241a55cf111b840a7236d21a5',
    'compatibility/disk-init-callback-observe-abi.json': '3bdfb0cced9e5ea0268ae9d312409208fda64da8',
    'compatibility/hia-link-views-toolchain-lock.json': '7e6827c207e0cb5755d9f49c5389c14a1163dc3e',
}
SOURCE_PATH = 'src/disk_init_task_owner_guard.hepta'
ABI_PATH = 'compatibility/disk-init-task-owner-guard-abi.json'
PROOF_PATH = 'compatibility/disk-init-task-owner-guard-static-proof.json'
DOC_PATH = 'docs/disk-init-task-owner-guard.md'
EXPORT = 'native_disk_init_task_owner_guard'
PREFIX = '''hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf
exports(native_disk_init_task_owner_guard)
fn native_disk_init_task_owner_guard(owner:readbuf,incoming_frame:u64,callback_rsp:u64,callback_entry:u64) -> (u32) effects(read,trap) entry(start)
block start(owner:readbuf,incoming_frame:u64,callback_rsp:u64,callback_entry:u64)
  length:usize = buffer.len(owner)
  required:usize = const() {"value":128}
  shape:bool = compare.eq(length,required)
  branch shape record(owner,incoming_frame,callback_rsp,callback_entry) bad_shape()
block record(o:readbuf,f:u64,s:u64,c:u64)
  valid:bool = call(o) {"function":"owner_bound_record_valid"}
  branch valid frame(o,f,s,c) bad_record()
block frame(o1:readbuf,f1:u64,s1:u64,c1:u64)
  top_at:usize = const() {"value":80}
  top:u64 = call(o1,top_at) {"function":"context_read"}
  callback_at:usize = const() {"value":96}
  expected_callback:u64 = call(o1,callback_at) {"function":"context_read"}
  frame_span:u64 = const() {"value":160}
  expected_frame:u64 = int.sub.wrap(top,frame_span)
  frame_ok:bool = compare.eq(f1,expected_frame)
  branch frame_ok stack(top,s1,c1,expected_callback) bad_frame()
block stack(t:u64,s2:u64,c2:u64,expected_c:u64)
  prefix_span:u64 = const() {"value":224}
  expected_rsp:u64 = int.sub.wrap(t,prefix_span)
  rsp_ok:bool = compare.eq(s2,expected_rsp)
  branch rsp_ok callback(c2,expected_c) bad_stack()
block callback(actual:u64,expected:u64)
  callback_ok:bool = compare.eq(actual,expected)
  branch callback_ok success() bad_callback()
block success()
  okay:u32 = const() {"value":0}
  ret(okay)
block bad_shape()
  shape_error:u32 = const() {"value":1}
  ret(shape_error)
block bad_record()
  record_error:u32 = const() {"value":2}
  ret(record_error)
block bad_frame()
  frame_error:u32 = const() {"value":3}
  ret(frame_error)
block bad_stack()
  stack_error:u32 = const() {"value":4}
  ret(stack_error)
block bad_callback()
  callback_error:u32 = const() {"value":5}
  ret(callback_error)
end
'''
DOC = '''# Initial-task callback owner guard

`native_disk_init_task_owner_guard` adds the readonly admission check needed
between the existing callback prologue and any owner-dependent frame dispatch.
The source is inactive. It does not change assembly, the runtime image, or the
current task selected by the actual kernel.

## Input and result

The entry receives one readonly owner128 view and three u64 scalars: the actual
incoming frame address, the actual callback RSP at the original observation
point, and the linked callback entry address. They occupy five machine words
under the unchanged link-views transport. The return is u32; effects are read
and trap. There are no imported functions, writes, retained views or pointer
dereferences through the scalar arguments.

| Result | Meaning |
|---:|---|
| 0 | All conditional owner and callback relations match |
| 1 | Owner view is not exactly 128 bytes |
| 2 | Owner is not a valid constructed initial-task record |
| 3 | Incoming frame differs from syscall stack top minus 160 |
| 4 | Observation-point RSP differs from syscall stack top minus 224 |
| 5 | Actual linked callback differs from the stored callback entry |

The order is shape, complete constructed-record format and geometry, incoming
frame, observation-point RSP, then callback identity. Every result preserves
all input bytes. A zero result describes these relations; it cannot establish
the provenance of a caller-supplied record by itself.

## Exact helper lineage and bounds

The original `owner_bound_record_valid` and `context_read` functions are copied
byte for byte from the frozen initial-task owner source. The owner must have
magic HIATOW01, version/state/incarnation/TID/TGID 1 and PPID/parent 0. A retired
state2 record is refused. The original initial RIP/RSP and complete owner
geometry predicates remain intact.

The validator establishes an aligned syscall stack of exactly 262144 bytes,
with base at least 1048576 and top at most 6156288. Therefore the two new top
subtractions by 160 and 224 cannot wrap. Owner reads are limited to its existing
sixteen words, followed by rereads of offsets80 and96. The shape check precedes
every byte read. The graph has no write instruction or external call.

## Actual callback argument binding

The frame at owner+104 is the initial user frame, context+32. It must not be
used as the current SYSCALL frame. For the existing single-BSP, non-nested
capture path, that current frame is syscall_top-160.

The original assembly callback saves six registers and then subtracts eight
bytes for alignment. Together with the incoming CALL return word, this is
64 bytes below the current frame, giving syscall_top-224. The author verifies
the exact existing six pushes, alignment subtraction and CLD prefix. The
160-byte incoming capture extent remains an admitted-entry precondition from
the existing architectural path; this source author does not prove that path.

The caller must supply RSP measured before calling this guard. RSP observed
inside the guard already includes another CALL return word and is not the
required observation. Saving the incoming frame in a callee-saved register
does not change this measurement, but any new stack allocation must be
accounted for explicitly in the actual caller and complete stack proof.

A future integration must pass the unique linker-owned owner128 allocation,
preserve the actual incoming frame argument, use the linked syscall_callback
symbol, and call this guard before the callback observer and before both
owned-memory and legacy fallback dispatch. The observer currently records
unvalidated numbers; its output is not a substitute for these actual entry
arguments. Failure must prevent dispatch and use a defined fail-stop path.

## Lifetime and authority obligations

The owner must have been published only by the original context-start
composition, remain resident and exclusively owned, and be retired on both
terminal outcomes16 and18. No arbitrary record, copied snapshot, forged
callback number or zero/reinitialized allocation is an authorized owner.
This source cannot inspect a borrowed root's physical address, so the exact
linked image and trusted callsite must establish those facts.

This guard does not validate CS/SS/RFLAGS or user frame contents, establish an
MM generation, perform usercopy, manage resource limits, change CPU context,
provide synchronization, or prove an ordinary architectural return. Nested
entries, multiple CPUs, scheduling, exec, and task-slot reuse require distinct
protocols. The default dispatch is unchanged and full Linux acceptance is HOLD.

The ABI and conditional proof bind every original source and helper. Source
authoring and static graph checks are recorded separately from any later
bounded source model, exact compiler result, linked-image proof or runtime run.
'''


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def function_text(source, name):
    matches = list(re.finditer(r'^fn ' + re.escape(name) + r'\(', source, re.M))
    require(len(matches) == 1, 'missing or duplicate helper: ' + name)
    start = matches[0].start()
    stop = source.find('\nend\n', start)
    require(stop >= 0, 'unterminated helper: ' + name)
    return source[start:stop + 5]


def build(root):
    inputs = {name: (root / name).read_bytes() for name in PINS}
    for name, raw in inputs.items():
        require(identity(raw)['git_blob'] == PINS[name], 'frozen dependency differs: ' + name)
    original = inputs['src/disk_init_task_owner.hepta'].decode()
    helpers = {name: function_text(original, name)
               for name in ('owner_bound_record_valid', 'context_read')}
    source = PREFIX + helpers['owner_bound_record_valid'] + helpers['context_read']
    require(source.count('\nfn ') == 3 and source.count('\nend\n') == 3, 'source shape differs')
    require(not re.search(r'\b(buffer\.store|borrow\.write|import|extern)\b', source), 'unexpected mutation or import')
    calls = re.findall(r'\{"function":"([a-zA-Z0-9_]+)"\}', source)
    require(set(calls) == {'owner_bound_record_valid', 'context_read'}, 'unexpected call target')
    require(calls.count('owner_bound_record_valid') == 1 and calls.count('context_read') == 18,
            'helper call count differs')
    assembly = inputs['arch/x86_64/disk_init_boot.S'].decode()
    require(assembly.count('\nsyscall_callback:\n') == 1, 'callback source differs')
    prefix = assembly.split('\nsyscall_callback:\n', 1)[1].split('callback_observe_arguments_site:', 1)[0]
    instructions = [' '.join(line.split()) for line in re.sub(r'/\*.*?\*/', '', prefix, flags=re.S).splitlines() if line.strip()]
    expected = ['pushq %' + name for name in ('rbx','rbp','r12','r13','r14','r15')]
    expected += ['subq $8,%rsp', 'cld']
    require(instructions == expected, 'original callback prologue differs')
    lock = json.loads(inputs['compatibility/hia-link-views-toolchain-lock.json'])
    require(lock['compiler_sha256'] == '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4', 'compiler lock differs')
    raw = source.encode()
    counts = dict(functions=3, blocks=len(re.findall(r'^block ',source,re.M)),
                  typed_instructions=len(re.findall(r'^  [A-Za-z0-9_]+:[a-z0-9]+ = ',source,re.M)),
                  call_sites=len(calls), external_call_sites=0, store_instructions=0)
    abi = dict(schema='heptakernel.disk-init-task-owner-guard-abi.v1', source=SOURCE_PATH,
        source_identity=identity(raw), profile=lock['profile'], export=EXPORT,
        parameters=['readbuf','u64','u64','u64'], result='u32', effects=['read','trap'],
        exact_root_bytes=[128], machine_argument_words=5,
        expected_metadata=dict(section='.hia.abi',magic='HIALVW01',contract=1,bytes=352,
            exports=1,imports=0,types=[6,1,1,1],result_type=3,effect_mask=10),
        scalar_roles=['actual_incoming_frame','actual_observation_point_rsp','linked_callback_entry'],
        statuses={'success':0,'shape':1,'record':2,'frame':3,'stack':4,'callback':5},
        owner_field_offsets=dict(syscall_stack_top=80,callback=96,initial_frame=104),
        expected_relations=dict(incoming_frame_below_syscall_top=160,
            observation_rsp_below_syscall_top=224,callback_equal_owner_field=True),
        source_graph=counts, frozen_inputs={n:identity(b) for n,b in inputs.items()},
        all_results_preserve_owner=True, scalar_addresses_dereferenced=False,
        actual_owner_storage_bound=False, actual_callsite_integrated=False,
        compiler_qualified=False, native_qualified=False, full_linux_acceptance='HOLD')
    ab = encoded(abi)
    proof = dict(schema='heptakernel.disk-init-task-owner-guard-conditional-source-proof.v1',
        source=identity(raw), abi=identity(ab), source_graph=counts,
        exact_helper_lineage={n:identity(v.encode()) for n,v in helpers.items()},
        original_callback_prefix=instructions,
        checks=['Exact128-byte shape dominates every byte read.',
            'Original constructed-owner validator precedes current frame/RSP/callback checks.',
            'Admitted stack base>=1048576, span262144, top<=6156288 imply top-160/top-224 cannot wrap.',
            'All original helper bytes are unchanged; all19 calls are local and graph is acyclic.',
            'There is no store, import, borrow escape or scalar pointer dereference.',
            'Initial frame context+32 is distinct from the current syscall frame top-160.',
            'The prologue consumes48+8 bytes; its incoming CALL word adds8 to the160-byte capture extent.'],
        assumptions=['The actual linked caller selects its unique resident owner allocation.',
            'The owner has been produced by actual original context success and is not rewritten, cleared or reused.',
            'Scalars originate from the admitted incoming frame register, observation-point RSP and linked callback symbol.',
            'One BSP, non-nested callback, exclusive owner lifetime and unchanged architectural capture path.',
            'Actual entry, full caller stack and machine behavior require separate qualification.'],
        claim='Conditional readonly source relations only; numerical agreement is not storage or current-task authority.',
        executions=dict(HIA_source_entries=0,compiler_invocations=0,linker_invocations=0,
            native_subject_entries=0,native_library_loads=0,guest_runs=0,privileged_execution=0))
    for name, before in inputs.items():
        require((root/name).read_bytes() == before, 'input changed: ' + name)
    return {SOURCE_PATH:raw, ABI_PATH:ab, PROOF_PATH:encoded(proof), DOC_PATH:DOC.encode()}, inputs


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo-root', type=Path, default=ROOT)
    p.add_argument('--output', type=Path)
    p.add_argument('--check', action='store_true')
    args=p.parse_args()
    require(not(args.check and args.output), '--check and --output are mutually exclusive')
    outputs, inputs=build(args.repo_root)
    destination=args.repo_root if args.check else args.output
    require(destination is not None, 'use --output for a fresh source stage or --check')
    if not args.check:
        require(not destination.exists(), 'output directory must be new')
    for name, raw in outputs.items():
        target=destination/name
        if not args.check:
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw)
        require(target.read_bytes()==raw,'output differs: '+name)
    receipt=dict(schema='heptakernel.disk-init-task-owner-guard-author.v1',status='PASS',
        mode='check' if args.check else 'write',author=identity(Path(__file__).read_bytes()),
        source_inputs={n:identity(b) for n,b in inputs.items()},
        outputs={n:identity(b) for n,b in outputs.items()},
        complete_output_byte_readback=True,HIA_source_entries=0,compiler_invocations=0,
        linker_invocations=0,native_subject_entries=0,native_library_loads=0,
        guest_runs=0,privileged_execution=0)
    print(encoded(receipt).decode(),end='')


if __name__=='__main__':
    main()
