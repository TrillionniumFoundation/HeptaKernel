#!/usr/bin/env python3
"""Author an inactive data-limit admission and append-only VM source candidate."""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import re
import sys
import types

PINS = {
    "compatibility/disk-init-mm-policy-payload-abi.json": {
        "bytes": 18569,
        "git_blob": "c00260d0697caa0fe2ad576f0b0d31c4e53c1169",
        "sha256": "e0dda8e18f5153f7c40e40bb37113964b24be8fb8ac05e936b63418ed56bb303"
    },
    "compatibility/disk-init-mm-policy-payload-static-proof.json": {
        "bytes": 37751,
        "git_blob": "429b1821fcb3c1aaa72be6b500739fad2b0e033e",
        "sha256": "0b21277f69c1711fcdb1c6f2486e15998eb32c410f7a08c63cf1ab3534d01c21"
    },
    "compatibility/disk-init-shared-frames-source-proof.json": {
        "bytes": 147878,
        "git_blob": "13f7cac0bb0b249df64dde2bf86740c96ca84396",
        "sha256": "c73c8de2c319192a51ae7b909eca03e24933b766e74f83eebff0472e0b82a8ca"
    },
    "compatibility/disk-init-shared-vm-coordinator-contract.json": {
        "bytes": 10785,
        "git_blob": "80652761c06583c9b2c590777d1b789b06f7a1c4",
        "sha256": "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c"
    },
    "compatibility/disk-init-shared-vm-frame-abi.json": {
        "bytes": 22472,
        "git_blob": "7616af57bb360954c3d83ebdf753fdbc236140f9",
        "sha256": "2c371e7bfda44f0607618e6710b23c3b8d400965d5effe7dd8647dc28791acf4"
    },
    "compatibility/disk-init-shared-vm-v2.json": {
        "bytes": 3484,
        "git_blob": "c105b91ba8ba7ee3dadf2f460b0ae74981a3969a",
        "sha256": "da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a"
    },
    "compatibility/hia-link-views-toolchain-lock.json": {
        "bytes": 2823,
        "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
        "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "compatibility/hia-vm-views-toolchain-lock.json": {
        "bytes": 63954,
        "git_blob": "765e65820585c25c1eb308ffc884d109d7d09671",
        "sha256": "485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8"
    },
    "compatibility/linux-brk-preflight-abi.json": {
        "bytes": 4336,
        "git_blob": "62a6038371eebe92ae9b91b34840cb297b3d9a24",
        "sha256": "e9daa94a9175047dd75730f619dcffaf13adfd6c62b6887291730543b804449d"
    },
    "compatibility/linux-brk-preflight-static-proof.json": {
        "bytes": 3663,
        "git_blob": "f35a96c546079cce30953221b7b6509d1c2a7617",
        "sha256": "76d87dcafe0c981b74ba3f46bedebe66be1ab7906b5bf7ea4b065e5de216c55b"
    },
    "compatibility/linux-data-rlimit-abi.json": {
        "bytes": 4658,
        "git_blob": "fc6c86ad6656d093cadca9bbce75b5b03971b1d4",
        "sha256": "f2828ae132c49e5491eb50f7d19b9925a8146dbbdfa76005921bb96879b7b19d"
    },
    "compatibility/linux-data-rlimit-static-proof.json": {
        "bytes": 4113,
        "git_blob": "a773d247009bab0d0cc9129f7dfb80a7a1ff8145",
        "sha256": "0a9b102d28c6592c88c1177532a708cc4dda2503382a5ec410e9d806497236aa"
    },
    "compatibility/linux-mlock-future-abi.json": {
        "bytes": 11652,
        "git_blob": "7f3818b1039315042cb05cd51270f3a2cfcb6116",
        "sha256": "02aded105f117c9abf550244f9dffff2fdb99c1100f4f18d1dc058cf1b35b77f"
    },
    "compatibility/linux-mlock-future-static-proof.json": {
        "bytes": 12502,
        "git_blob": "1c0fd09525f097a8171c3f091ad39184739331cd",
        "sha256": "d1de90ec9da0e50e72d9556ed962fd8b04b8b55e975357e8a2ee5402f31ed56f"
    },
    "src/disk_init_mm_policy_payload.hepta": {
        "bytes": 48007,
        "git_blob": "1bac77bc92323f375e7e7fe0fe8924078b16ceb1",
        "sha256": "4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb"
    },
    "src/disk_init_shared_vm_frame.hepta": {
        "bytes": 219748,
        "git_blob": "975bce3a9f52088cfe7e2e9dbd2a0ec1503813f3",
        "sha256": "8b8f6c06e2be2dce4ca9a6979f1c99149b9ed10f63df2be7f4732301ad4c6a51"
    },
    "src/linux_brk_preflight.hepta": {
        "bytes": 1290,
        "git_blob": "b7ef6e9beac48ca595e5af6aeb5d134f093c6a98",
        "sha256": "782457a8fdedeba59842f4e8118f87ef516e0d9e00604af3af4c534517520017"
    },
    "src/linux_data_rlimit.hepta": {
        "bytes": 1020,
        "git_blob": "cf52520d9009ef40ffa6ebae8b4021a3a642f270",
        "sha256": "e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8"
    },
    "src/linux_mlock_future.hepta": {
        "bytes": 1860,
        "git_blob": "9f4291f389b4ef43ab6adf2f95141641c8c5fd92",
        "sha256": "52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809"
    },
    "tests/linux_reference/brk_locked/mm/mmap.c": {
        "bytes": 51299,
        "git_blob": "4bf26b0f1e6e36dc089cfa8abd90b015a943fd77",
        "sha256": "8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb"
    },
    "tools/check_mm_policy_source_model.py": {
        "bytes": 44786,
        "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
        "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "tools/hia_vm_views_overlay.py": {
        "bytes": 9417,
        "git_blob": "2e070db2beb39ae3cb7757adc8e79e5ca92041ad",
        "sha256": "8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f"
    },
    "tools/vm_views_contract.py": {
        "bytes": 7283,
        "git_blob": "30323355710870075cb8793e573262cd9f5afaf1",
        "sha256": "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509"
    }
}
ORDINARY = 'src/disk_init_brk_data_admission.hepta'
COMPOSED = 'src/disk_init_brk_data_vm_frame.hepta'
ABI = 'compatibility/disk-init-brk-data-admission-abi.json'
VM_ABI = 'compatibility/disk-init-brk-data-vm-frame-abi.json'
PROOF = 'compatibility/disk-init-brk-data-admission-source-proof.json'
DOC = 'docs/disk-init-brk-data-admission.md'
EXPORT = 'native_disk_init_brk_data_admission'
ROUTE = 'native_disk_init_brk_data_syscall'
COPY_NAMES = ('mm_policy_observations_validate', 'mm_policy_payload_format_validate',
              'mm_policy_read_word', 'mm_policy_brk_valid_state', 'brk_read_word')

ENTRY = '''fn native_disk_init_brk_data_admission(policy:readbuf,context:readbuf) -> (u32) effects(read,trap) entry(start)
block start(policy:readbuf,context:readbuf)
  policy_length:usize = buffer.len(policy)
  context_length:usize = buffer.len(context)
  policy_size:usize = const() {"value":192}
  context_size:usize = const() {"value":40960}
  policy_exact:bool = compare.eq(policy_length,policy_size)
  context_exact:bool = compare.eq(context_length,context_size)
  roots_exact:bool = bool.and(policy_exact,context_exact)
  branch roots_exact format(policy,context) bad_shape()
block format(format_policy:readbuf,format_context:readbuf)
  format_base:usize = const() {"value":0}
  format_status:u32 = call(format_policy,format_base) {"function":"mm_policy_payload_format_validate"}
  format_zero:u32 = const() {"value":0}
  format_ok:bool = compare.eq(format_status,format_zero)
  branch format_ok profile(format_policy,format_context) return_format(format_status)
block profile(profile_policy:readbuf,profile_context:readbuf)
  profile_ok:bool = call(profile_context) {"function":"brk_data_context_profile"}
  branch profile_ok phase(profile_policy,profile_context) bad_context()
block phase(phase_policy:readbuf,phase_context:readbuf)
  phase_at:usize = const() {"value":384}
  phase_value:u64 = call(phase_context,phase_at) {"function":"brk_read_word"}
  phase_zero:u64 = const() {"value":0}
  phase_ok:bool = compare.eq(phase_value,phase_zero)
  branch phase_ok number(phase_policy,phase_context) bad_phase()
block number(number_policy:readbuf,number_context:readbuf)
  number_at:usize = const() {"value":392}
  number_value:u64 = call(number_context,number_at) {"function":"brk_read_word"}
  number_brk:u64 = const() {"value":12}
  number_ok:bool = compare.eq(number_value,number_brk)
  branch number_ok binding(number_policy,number_context) bad_number()
block binding(binding_policy:readbuf,binding_context:readbuf)
  binding_ok:bool = call(binding_policy,binding_context) {"function":"brk_data_payload_bound"}
  branch binding_ok numeric(binding_policy,binding_context) stale()
block numeric(numeric_policy:readbuf,numeric_context:readbuf)
  requested_at:usize = const() {"value":400}
  minimum_at:usize = const() {"value":72}
  start_brk_at:usize = const() {"value":32}
  end_data_at:usize = const() {"value":24}
  start_data_at:usize = const() {"value":16}
  soft_at:usize = const() {"value":112}
  requested:u64 = call(numeric_context,requested_at) {"function":"brk_read_word"}
  minimum:u64 = call(numeric_policy,minimum_at) {"function":"brk_read_word"}
  start_brk:u64 = call(numeric_policy,start_brk_at) {"function":"brk_read_word"}
  end_data:u64 = call(numeric_policy,end_data_at) {"function":"brk_read_word"}
  start_data:u64 = call(numeric_policy,start_data_at) {"function":"brk_read_word"}
  soft:u64 = call(numeric_policy,soft_at) {"function":"brk_read_word"}
  admitted:u64 = call(requested,minimum,start_brk,end_data,start_data,soft) {"function":"native_linux_brk_preflight"}
  numeric_one:u64 = const() {"value":1}
  allowed:bool = compare.eq(admitted,numeric_one)
  allowed_status:u32 = const() {"value":0}
  refused_status:u32 = const() {"value":1}
  decision:u32 = select(allowed,allowed_status,refused_status)
  ret(decision)
block return_format(original_format_status:u32)
  ret(original_format_status)
block bad_shape()
  shape_status:u32 = const() {"value":128}
  ret(shape_status)
block stale()
  stale_status:u32 = const() {"value":134}
  ret(stale_status)
block bad_context()
  context_status:u32 = const() {"value":135}
  ret(context_status)
block bad_phase()
  phase_status:u32 = const() {"value":136}
  ret(phase_status)
block bad_number()
  number_status:u32 = const() {"value":137}
  ret(number_status)
end
'''

BINDING = '''fn brk_data_payload_bound(policy:readbuf,context:readbuf) -> (bool) effects(read,trap) entry(start)
block start(policy:readbuf,context:readbuf)
  first:usize = const() {"value":0}
  jump state(policy,context,first)
block state(state_policy:readbuf,state_context:readbuf,state_index:usize)
  state_bytes:usize = const() {"value":64}
  state_more:bool = compare.lt(state_index,state_bytes)
  branch state_more word(state_policy,state_context,state_index) tuple(state_policy,state_context)
block word(word_policy:readbuf,word_context:readbuf,word_index:usize)
  policy_base:usize = const() {"value":48}
  context_base:usize = const() {"value":752}
  policy_at:usize = int.add.wrap(policy_base,word_index)
  context_at:usize = int.add.wrap(context_base,word_index)
  policy_word:u64 = call(word_policy,policy_at) {"function":"brk_read_word"}
  context_word:u64 = call(word_context,context_at) {"function":"brk_read_word"}
  word_matches:bool = compare.eq(policy_word,context_word)
  word_bytes:usize = const() {"value":8}
  next_word:usize = int.add.wrap(word_index,word_bytes)
  branch word_matches state(word_policy,word_context,next_word) mismatch()
block tuple(tuple_policy:readbuf,tuple_context:readbuf)
__TUPLE_CHECKS__
  tuple_current_at:usize = const() {"value":80}
  tuple_start_at:usize = const() {"value":32}
  tuple_live_at:usize = const() {"value":368}
  tuple_current:u64 = call(tuple_policy,tuple_current_at) {"function":"brk_read_word"}
  tuple_start:u64 = call(tuple_policy,tuple_start_at) {"function":"brk_read_word"}
  tuple_live:u64 = call(tuple_context,tuple_live_at) {"function":"brk_read_word"}
  heap_span:u64 = int.sub.wrap(tuple_current,tuple_start)
  page_tail:u64 = const() {"value":4095}
  rounded_span:u64 = int.add.wrap(heap_span,page_tail)
  page_shift:u64 = const() {"value":12}
  expected_live:u64 = int.shr.checked(rounded_span,page_shift)
  live_matches:bool = compare.eq(tuple_live,expected_live)
  all_bound:bool = bool.and(tuple_all_4,live_matches)
  ret(all_bound)
block mismatch()
  differs:bool = const() {"value":false}
  ret(differs)
end
'''

ROUTE_BODY = '''fn native_disk_init_brk_data_syscall(policy:readbuf,system:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(policy:readbuf,system:mutbuf)
  system_length:usize = buffer.len(system)
  system_size:usize = const() {"value":65600}
  system_exact:bool = compare.eq(system_length,system_size)
  branch system_exact admission(policy,system) invalid()
block admission(admission_policy:readbuf,admission_system:mutbuf)
  context_offset:usize = const() {"value":0}
  context_size:usize = const() {"value":40960}
  context_view:readbuf = borrow.read_range(admission_system,context_offset,context_size)
  admission_status:u32 = call(admission_policy,context_view) {"function":"native_disk_init_brk_data_admission"}
  _ = loan.end(context_view)
  admission_zero:u32 = const() {"value":0}
  admission_ok:bool = compare.eq(admission_status,admission_zero)
  branch admission_ok invoke(admission_system) classify(admission_system,admission_status)
block classify(classify_system:mutbuf,classify_status:u32)
  policy_refusal:u32 = const() {"value":1}
  refused:bool = compare.eq(classify_status,policy_refusal)
  branch refused original_break(classify_system) transport(classify_status)
block original_break(original_system:mutbuf)
  current_offset:u64 = const() {"value":784}
  current_break:u64 = call(original_system,current_offset) {"function":"ac_work_read"}
  ret(current_break)
block transport(transport_status:u32)
  shape_code:u32 = const() {"value":128}
  context_code:u32 = const() {"value":135}
  phase_code:u32 = const() {"value":136}
  shape_bad:bool = compare.eq(transport_status,shape_code)
  context_bad:bool = compare.eq(transport_status,context_code)
  phase_bad:bool = compare.eq(transport_status,phase_code)
  first_invalid:bool = bool.or(shape_bad,context_bad)
  any_invalid:bool = bool.or(first_invalid,phase_bad)
  branch any_invalid invalid() number_error(transport_status)
block number_error(error_status:u32)
  wrong_number_code:u32 = const() {"value":137}
  wrong_number:bool = compare.eq(error_status,wrong_number_code)
  branch wrong_number enosys() untrusted()
block invoke(invoke_system:mutbuf)
  pool_offset:usize = const() {"value":40960}
  pool_size:usize = const() {"value":12288}
  pool_view:readbuf = borrow.read_range(invoke_system,pool_offset,pool_size)
  claim_offset:usize = const() {"value":53312}
  claim_size:usize = const() {"value":12288}
  claim_view:readbuf = borrow.read_range(invoke_system,claim_offset,claim_size)
  owner_offset:usize = const() {"value":0}
  owner_size:usize = const() {"value":40960}
  owner_view:mutbuf = borrow.mut_range(invoke_system,owner_offset,owner_size)
  provider_result:u64 = call(pool_view,claim_view,owner_view) {"function":"native_disk_init_brk_syscall"}
  _ = loan.end(owner_view)
  _ = loan.end(claim_view)
  _ = loan.end(pool_view)
  ret(provider_result)
block invalid()
  invalid_result:u64 = const() {"value":18446744073709551594}
  ret(invalid_result)
block untrusted()
  untrusted_result:u64 = const() {"value":18446744073709551611}
  ret(untrusted_result)
block enosys()
  enosys_result:u64 = const() {"value":18446744073709551578}
  ret(enosys_result)
end
'''


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def function_bodies(raw):
    found = list(re.finditer(rb'^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n', raw, re.M | re.S))
    names = [m.group(1).decode() for m in found]
    need(len(names) == len(set(names)), 'duplicate function')
    return {name: m.group(0) for name, m in zip(names, found)}


def load_model(raw):
    need(identity(raw) == PINS['tools/check_mm_policy_source_model.py'], 'fixed original source interpreter')
    name = '_fixed_brk_data_source_parser'
    module = types.ModuleType(name)
    module.__file__ = '<verified-original-17640-source-bytes>'
    sys.modules[name] = module
    exec(compile(raw, module.__file__, 'exec'), module.__dict__)
    return module


def context_profile():
    constants = [(0, int.from_bytes(b'HKVMC002', 'little')), (8, 2), (184, 752), (192, 8736),
                 (200, 16928), (208, 2048), (216, 24576), (224, 1073774592), (232, 1074036736),
                 (240, 5184), (248, 0), (256, int.from_bytes(b'HKVMR002', 'little')), (264, 2), (376, 0)]
    lines = ['fn brk_data_context_profile(context:readbuf) -> (bool) effects(read,trap) entry(start)',
             'block start(context:readbuf)']
    for i, (at, value) in enumerate(constants):
        lines.extend([f'  profile_at_{i}:usize = const() {{"value":{at}}}',
                      f'  profile_word_{i}:u64 = call(context,profile_at_{i}) {{"function":"brk_read_word"}}',
                      f'  profile_expected_{i}:u64 = const() {{"value":{value}}}',
                      f'  profile_matches_{i}:bool = compare.eq(profile_word_{i},profile_expected_{i})'])
        if i:
            previous = 'profile_matches_0' if i == 1 else f'profile_all_{i-1}'
            lines.append(f'  profile_all_{i}:bool = bool.and({previous},profile_matches_{i})')
    lines += [f'  ret(profile_all_{len(constants)-1})', 'end']
    return '\n'.join(lines) + '\n', constants


def binding_body():
    mapping = [(144, 360), (152, 272), (152, 8208), (160, 8752), (168, 280)]
    lines = []
    for i, (p, c) in enumerate(mapping):
        lines.extend([f'  tuple_policy_at_{i}:usize = const() {{"value":{p}}}',
                      f'  tuple_context_at_{i}:usize = const() {{"value":{c}}}',
                      f'  tuple_policy_word_{i}:u64 = call(tuple_policy,tuple_policy_at_{i}) {{"function":"brk_read_word"}}',
                      f'  tuple_context_word_{i}:u64 = call(tuple_context,tuple_context_at_{i}) {{"function":"brk_read_word"}}',
                      f'  tuple_matches_{i}:bool = compare.eq(tuple_policy_word_{i},tuple_context_word_{i})'])
        if i:
            previous = 'tuple_matches_0' if i == 1 else f'tuple_all_{i-1}'
            lines.append(f'  tuple_all_{i}:bool = bool.and({previous},tuple_matches_{i})')
    return BINDING.replace('__TUPLE_CHECKS__', '\n'.join(lines)), mapping


def source_structure(raw):
    text = raw.decode('ascii')
    need(text.endswith('\n') and '\r' not in text and '\0' not in text
         and all(line and line.strip() for line in text.splitlines()), 'canonical source lines')
    bodies = function_bodies(raw)
    imports = re.findall(r'^import (\w+)\(', text, re.M)
    exports = text.splitlines()[1][len('exports('):-1].split(',')
    calls = re.findall(r'\{"function":"(\w+)"\}', text)
    need(set(calls) <= set(bodies) | set(imports) and set(exports) <= set(bodies), 'closed declared source calls')
    return {'functions': len(bodies), 'blocks': len(re.findall(r'^block ', text, re.M)),
            'value_instructions': len(re.findall(r'^  \w+:\w+ = ', text, re.M)),
            'calls': len(calls), 'imports': len(imports), 'exports': len(exports),
            'external_call_sites': sum(name in imports for name in calls),
            'source_export_order': exports, 'source_import_order': imports,
            'buffer_stores': text.count(' = buffer.store(')}


def compose(inputs):
    payload = function_bodies(inputs['src/disk_init_mm_policy_payload.hepta'])
    preflight = function_bodies(inputs['src/linux_brk_preflight.hepta'])['native_linux_brk_preflight']
    profile, profile_constants = context_profile()
    binding, mapping = binding_body()
    copied = b''.join(payload[name] for name in COPY_NAMES) + preflight
    extra = ENTRY.encode() + profile.encode() + binding.encode() + copied
    ordinary = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(' + EXPORT.encode() + b')\n' + extra
    old = inputs['src/disk_init_shared_vm_frame.hepta']
    lines = old.splitlines(keepends=True)
    original_exports = lines[1]
    need(original_exports.startswith(b'exports(') and original_exports.endswith(b')\n'), 'original export header')
    new_exports = original_exports[:-2] + b',' + ROUTE.encode() + b')\n'
    prefix = lines[0] + new_exports + b''.join(lines[2:])
    composed = prefix + extra + ROUTE_BODY.encode()
    need(prefix.replace(new_exports, original_exports, 1) == old, 'complete original VM inverse')
    old_bodies, new_bodies = function_bodies(old), function_bodies(composed)
    need(len(old_bodies) == 71 and all(new_bodies[name] == body for name, body in old_bodies.items()), 'all original VM function bodies')
    need(not set(function_bodies(extra)) & set(old_bodies), 'new helper collision')
    ordinary_counts, vm_counts = source_structure(ordinary), source_structure(composed)
    need(ordinary_counts['buffer_stores'] == 0 and ordinary_counts['imports'] == 0, 'closed read-only prefix')
    need(vm_counts['source_import_order'] == source_structure(old)['source_import_order']
         and vm_counts['external_call_sites'] == 19, 'unchanged original imported graph')
    model = load_model(inputs['tools/check_mm_policy_source_model.py'])
    parsed = model.parse_program(ordinary)
    need(parsed.exports == (EXPORT,), 'closed source parser export')
    for name in COPY_NAMES:
        need(function_bodies(ordinary)[name] == payload[name] == new_bodies[name], 'retained formatter body')
    need(function_bodies(ordinary)['native_linux_brk_preflight'] == preflight == new_bodies['native_linux_brk_preflight'], 'retained exact preflight body')
    abi = {
        'schema': 'heptakernel.disk-init-brk-data-admission-abi.v1', 'source': ORDINARY,
        'source_sha256': identity(ordinary)['sha256'], 'profile': 'hepta.hia.program.link-views.v1',
        'export': EXPORT, 'parameters': ['readbuf', 'readbuf'], 'root_bytes': [192, 40960],
        'result': 'u32', 'effects': ['read', 'trap'], 'machine_argument_words': 4, 'imports': [],
        'status_codes': {'0': 'only raw minimum/data-limit check admitted', '1': 'raw minimum or finite data-limit refused',
                         '128': 'root shape', '129': 'retained brk format', '130': 'retained limit-pair ordering',
                         '131': 'retained VM epoch/parity format', '132': 'retained locked-flag encoding',
                         '133': 'retained ELF accounting format', '134': 'payload/current-context mismatch',
                         '135': 'v2 context format words', '136': 'normalized request phase is not zero',
                         '137': 'normalized syscall number is not exactly 12'},
        'validation_order': ['exact roots', 'retained complete payload formatter', 'v2 context words',
                             'phase', 'syscall number', 'complete brk64 and mapping projection',
                             'unchanged native_linux_brk_preflight on raw requested bytes'],
        'context_profile_words': profile_constants, 'brk_state_binding': [[48, 752, 64]],
        'policy_context_word_bindings': mapping, 'heap_live_binding': {'context_offset': 368, 'expression': 'ceil((policy[80]-policy[32])/4096)'},
        'numeric_inputs': {'new_brk': ['context', 400], 'min_brk': ['policy', 72], 'start_brk': ['policy', 32],
                           'end_data': ['policy', 24], 'start_data': ['policy', 16], 'rlim': ['policy', 112]},
        'metadata': {'section': '.hia.abi', 'magic': 'HIALVW01', 'version': 1, 'contract': 1,
                     'records': 1, 'expected_bytes': 352, 'export': {'parameters': [6, 6], 'result': 3, 'effects': 10, 'call_sites': 0},
                     'native_observed': False},
        'caller_preconditions': ['Both roots are fully allocated, readable, stable for the call, and within the pinned model/native ABI bounds.',
                                 'Readonly roots may overlap; this does not confer policy authenticity.',
                                 'An eventual real caller must pin the same current MM and real limits under the required stable exclusive lifetime/lock discipline.',
                                 'The fixed profile selects min_brk=start_brk; CONFIG_COMPAT_BRK alternatives and ASLR selection are not acquired here.'],
        'all_paths_write_zero_bytes': True, 'current_context_fully_authenticated': False,
        'source_counts': ordinary_counts, 'interpreter_structure': parsed.structure,
        'retained_function_bodies': {name: identity(new_bodies[name]) for name in (*COPY_NAMES, 'native_linux_brk_preflight')},
        'mlock_check_performed': False, 'native_compiled': False, 'native_entries_executed': 0,
        'runtime_activation': False, 'active_old_route_still_bypasses_this_check': True,
        'full_linux_acceptance': 'HOLD', 'source_inputs': PINS}
    old_abi = json.loads(inputs['compatibility/disk-init-shared-vm-frame-abi.json'])
    metadata = json.loads(json.dumps(old_abi['metadata']))
    metadata['exports'][ROUTE] = {'parameters': [6, 7], 'result': 1, 'effects': 30, 'call_sites': 0}
    metadata['source_export_order'].append(ROUTE)
    metadata['records'] += 1
    metadata['expected_metadata_bytes'] += 320
    vm_abi = {'schema': 'heptakernel.disk-init-brk-data-vm-frame-abi.v1', 'source': COMPOSED,
              'source_sha256': identity(composed)['sha256'], 'profile': 'hepta.hia.program.vmviews.v1',
              'exports': vm_counts['source_export_order'], 'new_export': ROUTE, 'parameters': ['readbuf', 'mutbuf'],
              'root_bytes': [192, 65600], 'result': 'u64', 'effects': ['privilege', 'read', 'write', 'trap'],
              'machine_argument_words': 4, 'metadata': metadata,
              'original_provider': 'native_disk_init_brk_syscall', 'provider_local_same_object': True,
              'provider_calls_only_after_status_zero': True, 'provider_result_full_u64_unchanged': True,
              'policy_refusal_result': 'original current break read at system+784; no stores or provider call',
              'transport_results_u64': {'shape_context_phase': str((1 << 64) - 22), 'stale_or_bad_payload': str((1 << 64) - 5), 'wrong_number': str((1 << 64) - 38)},
              'borrowed_roots': {'admission_readonly': [0, 40960], 'pool': [40960, 12288], 'claim': [53312, 12288], 'coordinator': [0, 40960]},
              'caller_preconditions': ['policy192 must be disjoint from the entire mutable system65600 and active stack.',
                                       'All bytes and the current-MM/limit facts must remain stable under a real guard across admission and the original provider.',
                                       'Both roots must be fully allocated, accessible and owned with the declared permissions.',
                                       'All unchanged original coordinator and privileged-provider preconditions still apply.'],
              'original_vm_source': PINS['src/disk_init_shared_vm_frame.hepta'], 'original_vm_abi': PINS['compatibility/disk-init-shared-vm-frame-abi.json'],
              'retained_original_functions': {name: identity(body) for name, body in old_bodies.items()},
              'complete_original_VM_recovered_by_removing_append_and_export': True,
              'original_imports_effects_allowlists_and_validators_unchanged': True, 'source_counts': vm_counts,
              'active_original_entries_changed': False, 'native_compiled': False, 'native_entries_executed': 0,
              'native_prelink_or_provider_entries': 0, 'runtime_activation': False,
              'actual_boot_callback_currenttask_limit_binding': False, 'full_integrated_stack_proved': False,
              'mlock_and_later_Linux_checks_completed': False, 'full_linux_acceptance': 'HOLD'}
    proof = {'schema': 'heptakernel.disk-init-brk-data-admission-source-proof.v1',
             'sources': {ORDINARY: identity(ordinary), COMPOSED: identity(composed)},
             'abis': {ABI: identity(json_bytes(abi)), VM_ABI: identity(json_bytes(vm_abi))},
             'method': 'Exact function-body retention, complete inverse composition, bounded read offsets, and direct control-flow/unsigned arithmetic reasoning. Not a machine-code proof.',
             'linux_basis': json.loads(inputs['compatibility/linux-brk-preflight-abi.json'])['linux_basis'],
             'read_domains': {'policy': [0, 192], 'context': [0, 40960]},
             'largest_explicit_context_word': [8752, 8], 'ordinary_stores': 0,
             'source_numeric_relation': 'new < minimum refuses first; otherwise soft==UINT64_MAX permits this check, else ((new-start_brk)+(end_data-start_data)) mod 2^64 <= soft',
             'boundary_reasoning': [
                 'The unchanged six-u64 preflight body keeps all four mutually exclusive source paths, unsigned comparisons and modulo-2^64 arithmetic.',
                 'No PAGE_ALIGN, ceiling subtraction, same-page shortcut, shrink shortcut, saturation or new overflow refusal precedes or replaces the raw byte relation.',
                 'The soft limit at payload112 is a byte count; the absolute ceiling at payload88 is preserved in the exact brk64 binding and remains a separate original-provider condition.',
                 'ELF end_data at payload24 is the original file-backed data end; payload40 is memory end and is not substituted. Fixed BSS/initial heap geometry remains in the original accounting/brk contract.',
                 'The retained formatter implies current>=start_brk and current-start_brk<=262144. Only the heap-live projection adds4095; this bounded addition cannot overflow and shifts by12<64.',
                 'All ordinary functions are internal, use only read/trap or empty effects, and contain no store instruction. Every status preserves every input byte.',
                 'The composed wrapper releases the readonly context loan before any parent access. Only status0 reaches invoke.',
                 'The invoke subviews [0,40960),[40960,53248),[53312,65600) are disjoint. All three loans end before returning.',
                 'Status1 returns the original current_break as u64 without invoking any provider; other metadata refusals return explicit full-width transport errno values.',
                 'On admission the original local provider is called once and its u64 result is returned directly, without a cast, mask, fabricated outcome or replacement provider.',
                 'All71 old VM function bodies and all original external signatures/call sites survive byte-for-byte; the old exposed brk path is still present and can bypass this new inactive entry.'
             ],
             'source_interpreter_parsed_ordinary_only': True, 'source_model_calls_by_author': 0,
             'native_compiler_calls': 0, 'linker_calls': 0, 'native_entries': 0, 'guest_executions': 0,
             'remaining_obligations': ['Real same-MM payload and current resource-limit producers; identity and lifetime authentication.',
                                       'Real mmap synchronization and CONFIG_COMPAT_BRK/randomization minimum selection.',
                                       'Pinned Linux get_unmapped_area, mlock/capability/locked-page accounting and later VMA checks.',
                                       'Fresh unchanged-compiler admission, whole object/link bindings and whole caller stack bounds.',
                                       'Explicit boot/callback/active syscall route selection; no active route is changed here.',
                                       'Original physical allocator/zero/publisher semantics and architectural return qualification.'],
             'full_linux_acceptance': 'HOLD'}
    outputs = {ORDINARY: ordinary, COMPOSED: composed, ABI: json_bytes(abi), VM_ABI: json_bytes(vm_abi), PROOF: json_bytes(proof)}
    outputs[DOC] = documentation(abi, vm_abi).encode()
    return outputs, {'ordinary': ordinary_counts, 'composed': vm_counts, 'original_VM_inverse': True,
                     'retained_VM_function_bodies': 71, 'retained_policy_functions': 5, 'retained_preflight_functions': 1,
                     'source_model_calls': 0, 'compiler_calls': 0, 'linker_calls': 0, 'native_entries': 0}


def documentation(abi, vm_abi):
    return f'''# Inactive brk data-limit admission

This source increment adds the existing Linux minimum/RLIMIT_DATA relation before an explicit new call to the retained shared brk provider. It does not change the active runtime, the old exported brk entry, the VM/compiler allowlist, or any old validator. The old entry still bypasses this newly authored prefix. The RLIMIT_DATA runtime blocker is therefore not closed.

## Actual missing path and the new sources

The frozen VM source975bce3a calls bc_receipt_begin then bc_plan after its existing root/configuration/ownership/state/table/phase/number checks. Its64-byte HIABRK01 state supplies an absolute address ceiling. That ceiling is not the process RLIMIT_DATA byte count. There is no use of linux_brk_preflight or the ELF accounting/data-limit payload in the original path.

`{ORDINARY}` is a closed read-only component. `{EXPORT}(policy:readbuf[192], context:readbuf[40960]) -> u32` validates the existing192-byte metadata format, confirms the v2 context marker words, normalized phase0/number12, all64 current brk-state bytes, mapping epoch/generations/parity and heap-live projection. It then calls the exact retained six-u64 `native_linux_brk_preflight` body. It neither modifies a root nor calls a provider. Its measured authored source contains{abi['source_counts']['functions']} functions and{abi['source_counts']['blocks']} blocks.

`{COMPOSED}` recovers the complete frozen219748-byte VM source by removing only its appended functions and one export name. All71 original function bodies remain identical. The new `{ROUTE}(policy:readbuf[192], system:mutbuf[65600]) -> u64` is an additional inactive entry; the original stable VM/initializer and existing brk exports remain available. It releases the read-only admission loan before borrowing the original pool12288, claim12288 and coordinator40960 ranges and invoking the original local brk provider. Its{return_word(vm_abi)} result is returned directly. No provider has been substituted and the original11 imported signatures and19 external call sites remain unchanged.

## Exact early relation

For x86_64 LP64, with M=2^64, the retained operation refuses when `new_brk < min_brk`, or when `soft < M-1` and `((new_brk-start_brk)+(end_data-start_data)) mod M > soft`. Equality permits this check; UINT64_MAX is the infinity shortcut. There is no new overflow rejection, saturating arithmetic, page rounding or conversion of the byte limit into an address ceiling.

The minimum and data limit precede Linux PAGE_ALIGN, same-page handling and the shrink branch in pinned Linux7595a62d `mm/mmap.c` lines132–155. A request within the same page or below the current break still undergoes this raw byte check. If it refuses, the new wrapper returns the saved/current break at system+784 as a full u64, and performs zero stores or provider calls. A request of0 therefore returns the current break through the minimum-refusal path. No scratch receipt is written on this new refusal path.

The existing payload selects `start_data` at16, file-backed `end_data` at24, `start_brk` at32, minimum at72 and soft limit at112. Memory end at40 and the absolute ceiling at88 are different fields. BSS and fixed initial-heap geometry retain their existing accounting contracts. This fixed profile uses min_brk=start_brk; it does not implement CONFIG_COMPAT_BRK or acquire an ASLR choice.

## Status and ownership boundary

Ordinary status0 means only this early numeric check passed;1 means minimum/data-limit refusal. Existing128–133 format statuses are retained. New134 reports a stale brk/mapping projection,135 a v2 marker/geometry mismatch,136 a nonzero normalized phase and137 a non-brk number. The composed wrapper converts128/135/136 to full-u64 -EINVAL,137 to -ENOSYS, and other malformed/stale metadata to -EIO. It does not reinterpret these transport statuses as a Linux data-limit errno.

Readonly roots may overlap in the closed component. The composed wrapper requires policy192 to be disjoint from the entire mutable system65600 and the live stack. Both calls require fully allocated accessible roots. A real caller must keep the same MM, payload, current limits and mutable context stable under a real ownership/lifetime and synchronization mechanism throughout admission and the retained provider call. Matching bytes and generation numbers do not authenticate a current task or grant that authority.

The context projection is not the full old PMM/owner/table validator. Every original provider validation remains unchanged and is reached after a successful prefix. A prefix refusal performs no physical validation or effect. Both successes and refusals of the closed component are read-only.

## Qualification still required

The author only generates sources and parses the closed ordinary program using exact unmodified source-model core17640f77. It does not interpret HIA entries, compile, link, load a library or enter a native provider. Separate future ordinary source-model results must be recorded as model evidence, not native qualification. The composed privileged route is not interpreted with a provider double.

The existing `native_linux_mlock_future_ok` component is not wired here: capability authority, current locked-page accounting and the preceding Linux get_unmapped_area decision are not supplied. Later VMA checks, physical effects, actual boot/callback dispatch, whole caller stack and architectural return remain unqualified. A payload with default_locked=1 is still merely metadata; this early data check cannot establish that a full brk transaction is legal. No active brk entry or callback is changed. Full Linux acceptance remains HOLD.
'''


def return_word(vm_abi):
    return ' full-u64'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output-root', type=Path, required=True)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--receipt', type=Path)
    args = parser.parse_args()
    inputs = {}
    for name, expected in PINS.items():
        p = args.root / name
        need(p.is_file() and not p.is_symlink(), 'regular pinned input: ' + name)
        raw = p.read_bytes()
        need(identity(raw) == expected, 'pinned input differs: ' + name)
        inputs[name] = raw
    own = Path(__file__).read_bytes()
    outputs, checks = compose(inputs)
    for name, raw in outputs.items():
        p = args.output_root / name
        if args.check:
            need(p.is_file() and not p.is_symlink() and p.read_bytes() == raw, 'generated bytes differ: ' + name)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open('xb') as stream:
                stream.write(raw)
            p.chmod(0o600)
            need(p.read_bytes() == raw, 'generated self-read: ' + name)
    for name, raw in inputs.items():
        need((args.root / name).read_bytes() == raw, 'input changed during authoring')
    need(Path(__file__).read_bytes() == own, 'author changed during authoring')
    receipt = {'schema': 'heptakernel.brk-data-admission-source-author.v1', 'status': 'PASS',
               'mode': 'check' if args.check else 'write', 'author': identity(own),
               'inputs': PINS, 'outputs': {name: identity(raw) for name, raw in outputs.items()},
               'checks': checks, 'all_input_and_output_bytes_reread': True,
               'native_compiler_calls': 0, 'linker_calls': 0, 'native_entries': 0,
               'source_model_calls': 0, 'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    raw = json_bytes(receipt)
    if args.receipt:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        with args.receipt.open('xb') as stream:
            stream.write(raw)
        args.receipt.chmod(0o600)
        if args.receipt.read_bytes() != raw:
            args.receipt.unlink()
            raise ValueError('receipt self-read')
    print(raw.decode(), end='')


if __name__ == '__main__':
    main()
