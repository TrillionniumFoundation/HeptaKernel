#!/usr/bin/env python3
"""Author a closed read-only brk plan/mlock admission component.

Only exact source bytes, ordinary Python parsing and deterministic authoring
are used. No HIA entry, compiler, provider, library, linker or guest is run.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import re
import sys
import types

PINS = {'compatibility/disk-init-brk-data-admission-abi.json': {'bytes': 11120, 'git_blob': '3a9d710fa16991599f6df175227d35fece71c58e', 'sha256': '7daf0d7354cb2a2aaa533c65490b820832ba133dd43fa09738baf1931b957c21'}, 'compatibility/disk-init-brk-data-admission-source-proof.json': {'bytes': 4920, 'git_blob': 'b9d2d69bc7b30777f16b6ee7c5e1906b992e5c1b', 'sha256': '2e0768773488043768f7b539386e53ac844823153822fab077d5114307f370ab'}, 'compatibility/disk-init-brk-data-vm-frame-abi.json': {'bytes': 21953, 'git_blob': '4101db924a569c348d8f7840bd25dbe0b8b775fb', 'sha256': '7c49bd3ed85dd92f144b279b8f42f879efa2d743fdb68adce43f411c972ca122'}, 'compatibility/disk-init-brk-plan-abi.json': {'bytes': 8553, 'git_blob': '98488b3cd8f1dc1740e8c037fdeac8f939b8187e', 'sha256': '22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1'}, 'compatibility/disk-init-mm-policy-payload-abi.json': {'bytes': 18569, 'git_blob': 'c00260d0697caa0fe2ad576f0b0d31c4e53c1169', 'sha256': 'e0dda8e18f5153f7c40e40bb37113964b24be8fb8ac05e936b63418ed56bb303'}, 'compatibility/hia-link-views-toolchain-lock.json': {'bytes': 2823, 'git_blob': '7e6827c207e0cb5755d9f49c5389c14a1163dc3e', 'sha256': '2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67'}, 'compatibility/hia-vm-views-toolchain-lock.json': {'bytes': 63954, 'git_blob': '765e65820585c25c1eb308ffc884d109d7d09671', 'sha256': '485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8'}, 'compatibility/linux-mlock-future-abi.json': {'bytes': 11652, 'git_blob': '7f3818b1039315042cb05cd51270f3a2cfcb6116', 'sha256': '02aded105f117c9abf550244f9dffff2fdb99c1100f4f18d1dc058cf1b35b77f'}, 'compatibility/linux-mlock-future-static-proof.json': {'bytes': 12502, 'git_blob': '1c0fd09525f097a8171c3f091ad39184739331cd', 'sha256': 'd1de90ec9da0e50e72d9556ed962fd8b04b8b55e975357e8a2ee5402f31ed56f'}, 'src/disk_init_brk_data_admission.hepta': {'bytes': 27869, 'git_blob': '5475f38c9feb2a88aeb4843bc3d260ecaa99e7f7', 'sha256': '4fd8463a2ab81f3ca9a76a7a6055aa321123e64eeeccae020e6530f348386cc8'}, 'src/disk_init_brk_data_vm_frame.hepta': {'bytes': 250709, 'git_blob': 'b19f834962788e8d6168590d6b1a7778eff1c545', 'sha256': '72514cae608d1cdbb3ff65714e8abf37125b4274dfaa9a2f6269b89e94ce6217'}, 'src/disk_init_brk_plan.hepta': {'bytes': 23253, 'git_blob': '8e21f07008993d3a0522e86b69d9a23bc49e0f21', 'sha256': '009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29'}, 'src/disk_init_mm_policy_payload.hepta': {'bytes': 48007, 'git_blob': '1bac77bc92323f375e7e7fe0fe8924078b16ceb1', 'sha256': '4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb'}, 'src/linux_mlock_future.hepta': {'bytes': 1860, 'git_blob': '9f4291f389b4ef43ab6adf2f95141641c8c5fd92', 'sha256': '52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809'}, 'tests/linux_reference/brk_locked/mm/mmap.c': {'bytes': 51299, 'git_blob': '4bf26b0f1e6e36dc089cfa8abd90b015a943fd77', 'sha256': '8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb'}, 'tools/check_mm_policy_source_model.py': {'bytes': 44786, 'git_blob': '17640f77dd5ccaeb1a67042ca2006145cf1b286d', 'sha256': 'df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b'}, 'tools/hia_vm_views_overlay.py': {'bytes': 9417, 'git_blob': '2e070db2beb39ae3cb7757adc8e79e5ca92041ad', 'sha256': '8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f'}, 'tools/vm_views_contract.py': {'bytes': 7283, 'git_blob': '30323355710870075cb8793e573262cd9f5afaf1', 'sha256': '08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509'}}
PROFILE = 'hepta.hia.program.link-views.v1'
EXPORT = 'native_disk_init_brk_mlock_admission'
SOURCE_PATH = 'src/disk_init_brk_mlock_admission.hepta'
ABI_PATH = 'compatibility/disk-init-brk-mlock-admission-abi.json'
PROOF_PATH = 'compatibility/disk-init-brk-mlock-admission-source-proof.json'
DOC_PATH = 'docs/disk-init-brk-mlock-admission.md'
PLAN_NAMES = ('brk_decision', 'brk_target', 'brk_page_end', 'brk_span',
              'brk_plan_word', 'brk_match_plan')
NAME_MAP = {name: 'mlock_' + name for name in PLAN_NAMES}

READERS = '''fn mlock_state_word(context:readbuf,at:usize) -> (u64) effects(read,trap) entry(start)
block start(context:readbuf,at:usize)
  mlock_state_bias:usize = const() {"value":752}
  mlock_state_offset:usize = int.add.wrap(at,mlock_state_bias)
  mlock_state_value:u64 = call(context,mlock_state_offset) {"function":"brk_read_word"}
  ret(mlock_state_value)
end
fn mlock_plan_word_read(context:readbuf,at:usize) -> (u64) effects(read,trap) entry(start)
block start(context:readbuf,at:usize)
  mlock_plan_bias:usize = const() {"value":816}
  mlock_plan_offset:usize = int.add.wrap(at,mlock_plan_bias)
  mlock_plan_value:u64 = call(context,mlock_plan_offset) {"function":"brk_read_word"}
  ret(mlock_plan_value)
end
'''

ENTRY = '''fn native_disk_init_brk_mlock_admission(policy:readbuf,context:readbuf,cap_ipc_lock:u64) -> (u32) effects(read,trap) entry(start)
block start(policy:readbuf,context:readbuf,cap_ipc_lock:u64)
  mlock_admit_data:u32 = call(policy,context) {"function":"native_disk_init_brk_data_admission"}
  mlock_admit_zero:u32 = const() {"value":0}
  mlock_admit_data_ok:bool = compare.eq(mlock_admit_data,mlock_admit_zero)
  branch mlock_admit_data_ok plan(policy,context,cap_ipc_lock) preserve(mlock_admit_data)
block plan(plan_policy:readbuf,plan_context:readbuf,plan_cap:u64)
  mlock_admit_requested_at:usize = const() {"value":400}
  mlock_admit_requested:u64 = call(plan_context,mlock_admit_requested_at) {"function":"brk_read_word"}
  mlock_admit_exact:bool = call(plan_context,plan_context,mlock_admit_requested) {"function":"mlock_brk_match_plan"}
  branch mlock_admit_exact decision(plan_policy,plan_context,plan_cap) stale_plan()
block decision(decision_policy:readbuf,decision_context:readbuf,decision_cap:u64)
  mlock_admit_decision_at:usize = const() {"value":840}
  mlock_admit_decision:u64 = call(decision_context,mlock_admit_decision_at) {"function":"brk_read_word"}
  mlock_admit_growth:u64 = const() {"value":2}
  mlock_admit_is_growth:bool = compare.eq(mlock_admit_decision,mlock_admit_growth)
  branch mlock_admit_is_growth locking(decision_policy,decision_context,decision_cap) permitted()
block locking(locking_policy:readbuf,locking_context:readbuf,locking_cap:u64)
  mlock_admit_bytes_at:usize = const() {"value":880}
  mlock_admit_bytes:u64 = call(locking_context,mlock_admit_bytes_at) {"function":"brk_read_word"}
  mlock_admit_locked_at:usize = const() {"value":184}
  mlock_admit_locked:u64 = call(locking_policy,mlock_admit_locked_at) {"function":"brk_read_word"}
  mlock_admit_pages_at:usize = const() {"value":176}
  mlock_admit_pages:u64 = call(locking_policy,mlock_admit_pages_at) {"function":"brk_read_word"}
  mlock_admit_limit_at:usize = const() {"value":128}
  mlock_admit_limit:u64 = call(locking_policy,mlock_admit_limit_at) {"function":"brk_read_word"}
  mlock_admit_allowed:u64 = call(mlock_admit_locked,locking_cap,mlock_admit_bytes,mlock_admit_pages,mlock_admit_limit) {"function":"native_linux_mlock_future_ok"}
  mlock_admit_one:u64 = const() {"value":1}
  mlock_admit_budget_ok:bool = compare.eq(mlock_admit_allowed,mlock_admit_one)
  branch mlock_admit_budget_ok permitted() denied()
block permitted()
  mlock_admit_permitted:u32 = const() {"value":0}
  ret(mlock_admit_permitted)
block denied()
  mlock_admit_denied:u32 = const() {"value":2}
  ret(mlock_admit_denied)
block stale_plan()
  mlock_admit_stale:u32 = const() {"value":138}
  ret(mlock_admit_stale)
block preserve(preserved_status:u32)
  ret(preserved_status)
end
'''


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def functions(raw):
    text = raw.decode('ascii')
    need(text.endswith('\n') and all(line.strip() for line in text.splitlines()), 'canonical source')
    matches = list(re.finditer(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n', text, re.M | re.S))
    result = {match.group(1): match.group(0) for match in matches}
    need(len(result) == len(matches) and len(result) > 0, 'unique function bodies')
    need(''.join(result.values()) == text[text.index('fn '):], 'complete canonical body partition')
    return result


def plan_adaptation(name, original):
    body = original.replace('fn ' + name + '(', 'fn ' + NAME_MAP[name] + '(', 1)
    for old, new in NAME_MAP.items():
        body = body.replace('{"function":"' + old + '"}', '{"function":"' + new + '"}')
    reader = 'mlock_plan_word_read' if name == 'brk_match_plan' else 'mlock_state_word'
    body = body.replace('{"function":"brk_read_word"}', '{"function":"' + reader + '"}')
    inverse = body.replace('fn ' + NAME_MAP[name] + '(', 'fn ' + name + '(', 1)
    for old, new in NAME_MAP.items():
        inverse = inverse.replace('{"function":"' + new + '"}', '{"function":"' + old + '"}')
    inverse = inverse.replace('{"function":"' + reader + '"}', '{"function":"brk_read_word"}')
    need(inverse == original, 'exact inverse of ' + name)
    return body


def compose(inputs):
    prefix_raw = inputs['src/disk_init_brk_data_admission.hepta']
    prefix = functions(prefix_raw)
    plan = functions(inputs['src/disk_init_brk_plan.hepta'])
    scalar = functions(inputs['src/linux_mlock_future.hepta'])
    need(len(prefix) == 9 and set(scalar) == {'native_linux_mlock_future_ok'}, 'fixed predecessor inventories')
    need(prefix['brk_read_word'] == plan['brk_read_word'], 'exact shared original word reader')
    adapted = {NAME_MAP[name]: plan_adaptation(name, plan[name]) for name in PLAN_NAMES}
    bodies = (list(prefix.values()) + list(adapted.values())
              + [scalar['native_linux_mlock_future_ok'], READERS, ENTRY])
    source = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n' + ''.join(bodies)).encode('ascii')
    need(all(line.strip() for line in source.splitlines()) and b'\r' not in source, 'canonical generated source')
    result = functions(source)
    need(len(result) == 19 and all(result[name] == raw for name, raw in prefix.items()), 'all nine prefix functions unchanged')
    recovered = prefix_raw[:prefix_raw.index(b'fn ')] + ''.join(result[name] for name in prefix).encode()
    need(recovered == prefix_raw, 'complete prefix reconstruction')
    need(result['native_linux_mlock_future_ok'] == scalar['native_linux_mlock_future_ok'], 'full original mlock scalar body')
    need(b'buffer.store' not in source and b'borrow.' not in source and b'import ' not in source, 'closed read-only composition')
    inverse = {name: {'original': identity(plan[name].encode()), 'adapted': identity(adapted[NAME_MAP[name]].encode()),
                      'new_name': NAME_MAP[name], 'reader': 'mlock_plan_word_read' if name == 'brk_match_plan' else 'mlock_state_word'}
               for name in PLAN_NAMES}
    return source, inverse


def parse_closed_source(core, source, core_path):
    need(identity(core) == PINS['tools/check_mm_policy_source_model.py'], 'exact original source model')
    module = types.ModuleType('_brk_mlock_author_original_source_parser')
    module.__file__ = str(core_path)
    sys.modules[module.__name__] = module
    exec(compile(core, str(core_path), 'exec'), module.__dict__)
    program = module.parse_program(source)
    need(program.exports == (EXPORT,) and program.structure['imports'] == 0, 'one closed export')
    return program.structure


def documentation(source_id, structure):
    return f'''# Brk growth plan and mlock admission

This inactive closed HIA component binds the fixed heap planner's complete
128-byte plan to the same policy, brk state and raw request used by the data
admission prefix. It adds the original mlock numeric decision only for a
plan whose exact recomputed decision is growth (2). It writes no input byte.

It does not establish a complete Linux brk implementation, prove that a
planner was actually called, or activate a runtime hook. The fixed heap
geometry is not Linux get_unmapped_area(MAP_FIXED).

## Interface and order

`native_disk_init_brk_mlock_admission(policy:readbuf[192], context:readbuf[40960], cap_ipc_lock:u64) -> u32`

The five machine words use the unchanged link-views profile. The roots are
read-only and may overlap. The caller must retain stable bytes, a live same-MM
association and authoritative current-task limit/credential observations.
The capability scalar is the authenticated result of capable(CAP_IPC_LOCK),
encoded as 0 or 1; its presence is not evidence that such a producer exists.

The original nine-function data admission prefix runs first, including the
raw minimum and RLIMIT_DATA relation before page classification. Its statuses
are returned unchanged. The next step recomputes all 16 original plan words
from context brk64 at752 and the full-u64 raw request at400, and compares them
against context[816:944]. A mismatch returns138. All original plan decisions,
page rounding, absolute ceiling and byte-epoch refusal semantics remain.

Only an exact growth decision2 reaches the unchanged mlock scalar. The call is
`native_linux_mlock_future_ok(policy184, cap_ipc_lock, context880, policy176, policy128)`.
Context880 is the page-rounded span in bytes. Context888 is a page count and
is not passed as bytes. Policy176 is already pages; policy128 is a soft limit
in bytes. The original function shifts bytes and the soft limit right12,
adds pages modulo2^64, and compares unsigned values. It has no extra infinity
shortcut or overflow rejection. Invalid Boolean scalar encoding is refused
by the original scalar, including when is_vma_locked is zero.

Status0 means only that this admission imposes no additional denial. For a
non-growth plan it skips the mlock scalar, including capability encoding;
it does not turn the original planner's refusal4 into successful brk. Status2
means the original mlock scalar returned0. Status1 and128..137 retain the
preceding data/policy admission meanings. All statuses preserve every byte.

## Exact current insertion boundary

The pinned b19f8349 composed source calls bc_receipt_begin and bc_plan in its
original native_disk_init_brk_syscall plan block. The full-u64 zero comparison
of bc_plan selects decision. A future new composed route can insert a
growth-only gate on that edge before bc_receipt_plan, epoch/staging, capacity,
bc_allocate (which reaches the original PMM and ac_zero) and bc_publish.

bc_receipt_begin has already written private receipt bytes976..1168, and the
planner has written816..944 at that point. The helper's zero-store guarantee
does not assert that the whole coordinator previously made no scratch writes.
No current VM body, provider, active entry, boot or callback is changed here.

Linux7595a62 mm/mmap.c checks raw minimum/data first, then distinguishes the
same-page/shrink cases. Growth calls check_brk_limits, whose get_unmapped_area
MAP_FIXED check precedes mlock_future_ok. This component supplies only the
fixed-profile plan/data binding and numeric mlock predicate. A genuine Linux
placement check, task/credential/limits producers, locked-page accounting,
MM synchronization, later VMA checks, physical effects and active routing
remain separate obligations.

## Source lineage and qualification

All nine data-admission function bodies and the entire original mlock scalar
body are unchanged. Six read-only planner helper bodies are adapted only by
declared function/call symbol substitutions. State reads add the fixed752
bias; plan reads add816. Their inverse substitutions recover each complete
original body. No numeric expression or validator decision is weakened.
The retained word reader is byte-identical in both predecessors.

The internal plan loop visits indices0..15. State reads remain within64
bytes and plan reads within128 bytes; the fixed additions cannot overflow.
There are no imports, stores or loans. Source {source_id['git_blob']} is
{source_id['bytes']} bytes; the unchanged parser reports {structure['functions']}
functions, {structure['blocks']} blocks and {structure['statements']} statements.
Authoring parses source only and executes zero HIA or native entries.

No compiler, linker, library, provider, privileged route or guest execution
is claimed by this source delivery. Any later bounded source-model evidence
must name its exact source, driver and unchanged interpreter separately.
'''.encode()


def artifacts(inputs, input_root):
    source, inverse = compose(inputs)
    structure = parse_closed_source(inputs['tools/check_mm_policy_source_model.py'], source,
                                    input_root / 'tools/check_mm_policy_source_model.py')
    sid = identity(source)
    abi = {'schema': 'heptakernel.disk-init-brk-mlock-admission-abi.v1', 'source': SOURCE_PATH,
           'source_sha256': sid['sha256'], 'profile': PROFILE, 'exports': [EXPORT], 'imports': [],
           'effects': ['read', 'trap'], 'result': 'u32', 'machine_argument_words': 5,
           'parameters': [{'name': 'policy', 'type': 'readbuf', 'bytes': 192},
                          {'name': 'context', 'type': 'readbuf', 'bytes': 40960},
                          {'name': 'cap_ipc_lock', 'type': 'u64', 'units': 'authenticated Boolean result, encoded0 or1'}],
           'metadata': {'magic': 'HIALVW01', 'version': 1, 'records': 1, 'stride': 320,
                        'bytes': 352, 'kind': 2, 'arity': 3, 'parameter_types': [6, 6, 1],
                        'result_type': 3, 'effects': 10, 'call_sites': 0, 'contract_word': 1},
           'root_bytes': [192, 40960], 'source_structure': structure,
           'read_only_roots_may_alias': True, 'stores': 0, 'loans': 0,
           'state_range': [752, 64], 'plan_range': [816, 128], 'requested_at': 400,
           'plan_word_meanings': ['magic', 'version', 'requested', 'decision', 'target', 'old_page_end',
                                  'new_page_end', 'span_start', 'span_bytes', 'span_pages',
                                  'state_epoch', 'minimum', 'current', 'absolute_ceiling', 'arena_start', 'arena_end'],
           'mlock_inputs': [{'value': 'default_locked', 'root': 'policy', 'offset': 184, 'units': 'Boolean0/1'},
                            {'value': 'cap_ipc_lock', 'root': 'scalar', 'units': 'Boolean0/1'},
                            {'value': 'growth_span', 'root': 'context', 'offset': 880, 'units': 'bytes'},
                            {'value': 'locked_vm', 'root': 'policy', 'offset': 176, 'units': 'pages'},
                            {'value': 'memlock_soft', 'root': 'policy', 'offset': 128, 'units': 'bytes'}],
           'statuses': {'0': 'no additional mlock denial; non-growth plan is skipped, not converted to success',
                        '1': 'unchanged raw minimum or data limit refusal', '2': 'original mlock scalar denied budget or Boolean encoding',
                        '128..137': 'unchanged data admission metadata/profile statuses', '138': 'complete original plan mismatch'},
           'order': ['unchanged raw data/policy admission', 'full16-word plan recomputation and equality',
                     'decision2 only', 'original mlock scalar'],
           'conditional_insertion': {'source': 'src/disk_init_brk_data_vm_frame.hepta',
                                    'source_blob': PINS['src/disk_init_brk_data_vm_frame.hepta']['git_blob'],
                                    'function': 'native_disk_init_brk_syscall',
                                    'edge': 'bc_plan full-u64 zero success -> decision, before bc_receipt_plan',
                                    'existing_private_writes': [[976, 192], [816, 128]],
                                    'planner_actual_success_required_from_trusted_caller': True,
                                    'fixed_heap_is_not_Linux_get_unmapped_area': True,
                                    'runtime_hook_added': False},
           'preconditions': ['Stable complete allocated root bytes and live same-MM binding.',
                             'Authentic current task limits, def_locked, locked_vm and capable(CAP_IPC_LOCK) result.',
                             'Original planner has actually returned full-u64 zero before a future insertion point.',
                             'Existing real owner/provider admission remains required; no physical owner claim is made.'],
           'retained_data_prefix': PINS['src/disk_init_brk_data_admission.hepta'],
           'retained_mlock_scalar': PINS['src/linux_mlock_future.hepta'],
           'plan_readonly_symbol_adaptation': inverse, 'source_inputs': PINS,
           'linux_basis': {'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
                           'file': 'mm/mmap.c', 'blob': '4bf26b0f1e6e36dc089cfa8abd90b015a943fd77',
                           'line_ranges': [[94, 115], [132, 194], [231, 245]]},
           'compiler_lock_unchanged': PINS['compatibility/hia-link-views-toolchain-lock.json'],
           'native_entries': 0, 'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    abi_raw = encoded(abi)
    proof = {'schema': 'heptakernel.disk-init-brk-mlock-admission-source-proof.v1',
             'source': sid, 'abi': identity(abi_raw), 'source_structure': structure,
             'method': 'Exact body/inverse identity, bounded-offset and CFG reasoning; not a machine-code proof.',
             'prefix_functions_unchanged': list(functions(inputs['src/disk_init_brk_data_admission.hepta'])),
             'mlock_body_unchanged': True, 'plan_adaptations': inverse,
             'arithmetic': ['Raw minimum/data check is the unchanged prefix and precedes plan classification.',
                            'All16 plan words are recomputed by original expressions; read biases do not change arithmetic.',
                            'Only decision2 calls the original mlock scalar; decision4 remains a refused original plan.',
                            'Growth bytes are original new_page_end-old_page_end, not raw requested-current or the page count.',
                            'Original scalar preserves checked shift12 and modulo2^64 page addition, with no infinity shortcut.'],
             'bounded_reads': {'state_helper_relative_bytes': [0, 64], 'plan_helper_relative_bytes': [0, 128],
                               'state_bias': 752, 'plan_bias': 816, 'prefix_maximum_word': [8752, 8]},
             'source_stores': 0, 'source_loans': 0, 'source_imports': 0,
             'model_calls_by_author': 0, 'compiler_calls': 0, 'linker_calls': 0,
             'native_entries': 0, 'provider_calls': 0, 'guest_runs': 0,
             'conditional_order_only': True, 'active_or_composed_route_changed': False,
             'scope_limits': ['Exact matching bytes do not authenticate call history, live MM or capability provenance.',
                              'Fixed heap plan admission does not establish Linux MAP_FIXED placement checks.',
                              'Coordinator scratch writes before this hook are not covered by helper zero-store claims.',
                              'No locked_vm update, VMA flag installation, physical effect or active hook is implemented here.'],
             'full_linux_acceptance': 'HOLD'}
    return {SOURCE_PATH: source, ABI_PATH: abi_raw, PROOF_PATH: encoded(proof),
            DOC_PATH: documentation(sid, structure)}


def write_verified(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            created = True
            stream.write(raw)
        path.chmod(0o600)
        need(path.read_bytes() == raw, 'output exact-byte readback')
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input-root', required=True, type=Path)
    parser.add_argument('--output-root', required=True, type=Path)
    parser.add_argument('--receipt', required=True, type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    own = Path(__file__).read_bytes()
    ast.parse(own)
    inputs = {}
    for name, expected in PINS.items():
        raw = (args.input_root / name).read_bytes()
        need(identity(raw) == expected, 'fixed source input ' + name)
        inputs[name] = raw
    outputs = artifacts(inputs, args.input_root)
    for name, raw in outputs.items():
        target = args.output_root / name
        if args.check:
            need(target.read_bytes() == raw, 'generated --check ' + name)
        else:
            write_verified(target, raw)
    for name, raw in inputs.items():
        need((args.input_root / name).read_bytes() == raw, 'input final byte readback')
    for name, raw in outputs.items():
        need((args.output_root / name).read_bytes() == raw, 'artifact final byte readback')
    need(Path(__file__).read_bytes() == own, 'author final byte readback')
    report = {'schema': 'heptakernel.brk-mlock-admission-author.v1', 'status': 'PASS',
              'check': args.check, 'author': identity(own), 'inputs': PINS,
              'outputs': {name: identity(raw) for name, raw in outputs.items()},
              'all_inputs_outputs_reread': True, 'source_parser_only': True,
              'HIA_model_calls': 0, 'compiler_calls': 0, 'linker_calls': 0,
              'provider_calls': 0, 'native_subject_calls': 0, 'guest_runs': 0}
    raw = encoded(report)
    write_verified(args.receipt, raw)
    print(raw.decode(), end='')


if __name__ == '__main__':
    main()
