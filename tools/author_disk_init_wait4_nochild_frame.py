#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the default single-process wait4 entry without changing old providers.

The no-child premise is a property of the bound default image, not a property
inferred from arbitrary caller bytes.  The separate closure check binds that
image and refuses child-capable providers.  This source does not implement a
child registry, event consumption, rusage synthesis, or usercopy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_wait4_nochild_frame.hepta'
ABI = ROOT / 'compatibility/disk-init-wait4-nochild-frame-abi.json'
EXPORT = 'native_disk_init_wait4_nochild_frame'
PREDECESSOR = 'native_disk_init_usercopy_frame'
RETAINED = 'wait4_nochild_retained_frame'
PROFILE = 'hepta.hia.program.userviews.v1'
BASE_COMMIT = '0956416dfd9789696ed1ccac06ba23f29cd96f2f'
ADAPTER = 'src/x86_vfs_syscall_frame.hepta'
PINS = {
    ADAPTER: '4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326',
    'src/disk_init_usercopy_frame.hepta': 'd337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e',
    'compatibility/disk-init-usercopy-frame-abi.json': 'b03ee44342ff27c70595e7bcf9756e733812b7257193ce77eb3e40c0edc19661',
    'src/disk_init_vm_frame.hepta': '58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774',
    'src/x86_vfs_frame_bridge.hepta': '25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6',
    'src/x86_linux_vfs_dispatch.hepta': '0e071e8b6bd18c86141df76ac9543ce178fed96fb295acebb47f9581dc434bbc',
    'arch/x86_64/disk_init_callback_dispatch_boot.S': '06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8',
    'tools/build_disk_init_runtime.py': '18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4',
    'src/task_wait4_plan.hepta': '33b4038fd566b8e9ea2111796ee91c4f508b553cdfc3ba7f62248ad6c9150efa',
}
PRIVATE_NAMES = {
    'f0': 'uc_frame_adapter',
    'read_req': 'uc_frame_read_req',
    'read_frame': 'uc_frame_read_frame',
    'write_word': 'uc_frame_write_word',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def inputs():
    result = {}
    for name, expected in PINS.items():
        raw = (ROOT / name).read_bytes()
        require(sha(raw) == expected, 'Pinned predecessor changed: ' + name)
        result[name] = dict(bytes=len(raw), sha256=expected)
    return result


def adapter_body():
    raw = (ROOT / ADAPTER).read_bytes()
    header, body = raw.split(b'\n', 1)
    require(header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf', 'Adapter profile changed')
    require(set(re.findall(rb'^fn ([A-Za-z0-9_]+)\(', body, re.M)) ==
            {name.encode() for name in PRIVATE_NAMES}, 'Adapter function inventory changed')
    for old, new in PRIVATE_NAMES.items():
        body = body.replace(('fn ' + old + '(').encode(), ('fn ' + new + '(').encode())
        body = body.replace(('"function":"' + old + '"').encode(),
                            ('"function":"' + new + '"').encode())
    return body


WRAPPER = '''fn native_disk_init_wait4_nochild_frame(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u32) effects(privilege,read,write,trap) entry(start)
block start(raw:mutbuf,user:mutbuf,context:mutbuf)
  raw_len:usize = buffer.len(raw)
  user_len:usize = buffer.len(user)
  context_len:usize = buffer.len(context)
  raw_size:usize = const() {"value":160}
  user_size:usize = const() {"value":4096}
  context_size:usize = const() {"value":122880}
  raw_ok:bool = compare.eq(raw_len,raw_size)
  user_ok:bool = compare.eq(user_len,user_size)
  context_ok:bool = compare.eq(context_len,context_size)
  roots_ok:bool = bool.and(raw_ok,user_ok)
  shape_ok:bool = bool.and(roots_ok,context_ok)
  branch shape_ok number(raw,user,context) invalid()
block number(number_raw:mutbuf,number_user:mutbuf,number_context:mutbuf)
  nr_at:usize = const() {"value":112}
  nr_full:u64 = call(number_raw,nr_at) {"function":"wait4_nochild_read_frame"}
  nr_mask:u64 = const() {"value":4294967295}
  nr:u64 = bit.and(nr_full,nr_mask)
  wait4_nr:u64 = const() {"value":61}
  is_wait4:bool = compare.eq(nr,wait4_nr)
  branch is_wait4 process(number_raw,number_context) predecessor(number_raw,number_user,number_context)
block predecessor(old_raw:mutbuf,old_user:mutbuf,old_context:mutbuf)
  old_result:u32 = call(old_raw,old_user,old_context) {"function":"native_disk_init_usercopy_frame"}
  ret(old_result)
block process(process_raw:mutbuf,process_context:mutbuf)
  process_at:usize = const() {"value":79280}
  status_at:usize = const() {"value":79288}
  exit_nr_at:usize = const() {"value":79296}
  cleanup_at:usize = const() {"value":79304}
  state:u64 = call(process_context,process_at) {"function":"wait4_nochild_read_frame"}
  status:u64 = call(process_context,status_at) {"function":"wait4_nochild_read_frame"}
  exit_nr:u64 = call(process_context,exit_nr_at) {"function":"wait4_nochild_read_frame"}
  cleanup:u64 = call(process_context,cleanup_at) {"function":"wait4_nochild_read_frame"}
  zero_state:u64 = const() {"value":0}
  active:bool = compare.eq(state,zero_state)
  no_status:bool = compare.eq(status,zero_state)
  no_exit:bool = compare.eq(exit_nr,zero_state)
  no_cleanup:bool = compare.eq(cleanup,zero_state)
  state_left:bool = bool.and(active,no_status)
  state_right:bool = bool.and(no_exit,no_cleanup)
  state_ok:bool = bool.and(state_left,state_right)
  branch state_ok initialize(process_raw,process_context) stopped()
block initialize(init_raw:mutbuf,init_context:mutbuf)
  capture_op_at:usize = const() {"value":79264}
  capture_result_at:usize = const() {"value":79272}
  capture_zero:u64 = const() {"value":0}
  init_op:u32 = call(init_context,capture_op_at,capture_zero) {"function":"wait4_nochild_write_word"}
  init_result:u32 = call(init_context,capture_result_at,capture_zero) {"function":"wait4_nochild_write_word"}
  capture_status:u32 = call(init_raw,init_context) {"function":"wait4_nochild_adapter_apply"}
  status_zero:u32 = const() {"value":0}
  captured:bool = compare.eq(capture_status,status_zero)
  branch captured options(init_raw,init_context) returned(capture_status)
block options(options_raw:mutbuf,options_context:mutbuf)
  options_at:usize = const() {"value":79176}
  options_full:u64 = call(options_context,options_at) {"function":"wait4_nochild_read_frame"}
  options_mask:u64 = const() {"value":4294967295}
  options32:u64 = bit.and(options_full,options_mask)
  illegal_mask:u64 = const() {"value":536870900}
  illegal_options:u64 = bit.and(options32,illegal_mask)
  options_zero:u64 = const() {"value":0}
  options_valid:bool = compare.eq(illegal_options,options_zero)
  einval:u64 = const() {"value":18446744073709551594}
  branch options_valid selector(options_raw,options_context) result(options_raw,options_context,einval)
block selector(selector_raw:mutbuf,selector_context:mutbuf)
  pid_at:usize = const() {"value":79160}
  pid_full:u64 = call(selector_context,pid_at) {"function":"wait4_nochild_read_frame"}
  pid_mask:u64 = const() {"value":4294967295}
  pid32:u64 = bit.and(pid_full,pid_mask)
  int_min:u64 = const() {"value":2147483648}
  is_int_min:bool = compare.eq(pid32,int_min)
  esrch:u64 = const() {"value":18446744073709551613}
  echild:u64 = const() {"value":18446744073709551606}
  linux_result:u64 = select(is_int_min,esrch,echild)
  jump result(selector_raw,selector_context,linux_result)
block result(result_raw:mutbuf,result_context:mutbuf,result_value:u64)
  publish_op_at:usize = const() {"value":79264}
  publish_value_at:usize = const() {"value":79272}
  publish_one:u64 = const() {"value":1}
  written_op:u32 = call(result_context,publish_op_at,publish_one) {"function":"wait4_nochild_write_word"}
  written_result:u32 = call(result_context,publish_value_at,result_value) {"function":"wait4_nochild_write_word"}
  publish_status:u32 = call(result_raw,result_context) {"function":"wait4_nochild_adapter_apply"}
  ret(publish_status)
block returned(return_status:u32)
  ret(return_status)
block stopped()
  stopped_status:u32 = const() {"value":17}
  ret(stopped_status)
block invalid()
  invalid_status:u32 = const() {"value":1}
  ret(invalid_status)
end
fn wait4_nochild_adapter_apply(apply_raw:mutbuf,apply_context:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(apply_raw:mutbuf,apply_context:mutbuf)
  request_at:usize = const() {"value":79264}
  request_size:usize = const() {"value":16}
  request:readbuf = borrow.read_range(apply_context,request_at,request_size)
  saved_at:usize = const() {"value":79136}
  saved_size:usize = const() {"value":128}
  saved:mutbuf = borrow.mut_range(apply_context,saved_at,saved_size)
  applied:u32 = call(request,saved,apply_raw) {"function":"wait4_nochild_adapter"}
  _ = loan.end(saved)
  _ = loan.end(request)
  ret(applied)
end
'''


def retained_body():
    """Keep the entire admitted source, with only its public entry made private.

    The released User-view compiler admits only its exact two privileged
    imports. Retaining this body preserves that original privilege policy.
    """
    raw = (ROOT / 'src/disk_init_usercopy_frame.hepta').read_bytes()
    old_export = ('exports(' + PREDECESSOR + ')\n').encode()
    new_export = ('exports(' + EXPORT + ')\n').encode()
    old_fn = ('fn ' + PREDECESSOR + '(').encode()
    new_fn = ('fn ' + RETAINED + '(').encode()
    names = re.findall(rb'^fn (\w+)\(', raw, re.M)
    require(len(names) == len(set(names)), 'Original function names collide')
    require(EXPORT.encode() not in names and RETAINED.encode() not in names,
            'New entry collides with an original private function')
    require(raw.count(old_export) == raw.count(old_fn) == 1, 'Predecessor entry inventory changed')
    result = raw.replace(old_export, new_export, 1).replace(old_fn, new_fn, 1)
    require(result.replace(new_export, old_export, 1).replace(new_fn, old_fn, 1) == raw,
            'Complete predecessor inverse differs')
    require(result.count(adapter_body()) == 1, 'Complete original frame adapter differs')
    return result


def wrapper_body():
    wrapper, unused_adapter = WRAPPER.split('fn wait4_nochild_adapter_apply(', 1)
    require(unused_adapter.endswith('end\n'), 'Wrapper helper boundary differs')
    for old, new in (('wait4_nochild_read_frame', 'uc_frame_read_frame'),
                     ('wait4_nochild_write_word', 'uc_frame_write_word'),
                     ('wait4_nochild_adapter_apply', 'uc_frame_adapter_apply'),
                     (PREDECESSOR, RETAINED)):
        wrapper = wrapper.replace('"function":"' + old + '"', '"function":"' + new + '"')
    return wrapper.encode()


def import_contract():
    raw = (ROOT / 'src/disk_init_usercopy_frame.hepta').read_text()
    types = {'u64': 1, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
    effects = {'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}
    result = {}
    for name, parameters, returned, names in re.findall(
            r'^import (\w+)\((.*?)\) -> \((\w+)\) effects\((.*?)\)$', raw, re.M):
        result[name] = dict(parameters=[types[value] for value in parameters.split(',')],
                            result=types[returned], effects=sum(effects[value] for value in names.split(',')),
                            calls=raw.count('"function":"' + name + '"'))
    require(len(result) == 19 and sum(row['calls'] for row in result.values()) == 35,
            'Original import or call inventory differs')
    return result


def compose():
    inputs()
    result = retained_body() + wrapper_body()
    names = re.findall(rb'^fn (\w+)\(', result, re.M)
    imports = re.findall(rb'^import (\w+)\(', result, re.M)
    calls = re.findall(rb'"function":"(\w+)"', result)
    require(len(names) == len(set(names)) and not set(names) & set(imports),
            'Final private, public or imported names collide')
    require(set(calls) <= set(names) | set(imports), 'Final source has an unresolved call')
    return result


def contract():
    generated = compose()
    return dict(
        schema='heptakernel.disk-init-wait4-nochild-frame-abi.v1',
        baseline_commit=BASE_COMMIT, profile=PROFILE, export=EXPORT,
        parameters=['mutbuf', 'mutbuf', 'mutbuf'], result='u32',
        effects=['privilege', 'read', 'write', 'trap'], root_bytes=[160, 4096, 122880],
        source=dict(path=SOURCE.relative_to(ROOT).as_posix(), bytes=len(generated), sha256=sha(generated)),
        pinned_inputs=inputs(),
        external_imports=import_contract(),
        predecessor=dict(original_export=PREDECESSOR, retained_private_entry=RETAINED,
                         source='src/disk_init_usercopy_frame.hepta',
                         complete_inverse_byte_identical=True,
                         original_privileged_import_whitelist_unchanged=True,
                         original_provider_object_retained=True),
        helper_derivation=dict(source=ADAPTER, function_renames=PRIVATE_NAMES,
                               body_bytes= len(adapter_body()), body_sha256=sha(adapter_body()),
                               original_guards_and_capture_order_preserved=True),
        syscall=dict(number=61, number_mask=0xffffffff, pid_mask=0xffffffff,
                     options_mask=0xffffffff, legal_options_mask=0xe000000b,
                     illegal_options_mask=0x1ffffff4,
                     error_precedence=['invalid_options:-EINVAL', 'pid_INT_MIN:-ESRCH',
                                       'bound_empty_child_universe:-ECHILD'],
                     valid_options_combinations=64, nohang_no_children_result=-10,
                     linux_completed=True, status_usercopy=False, rusage_usercopy=False),
        linux_reference=dict(repository='gregkh/linux',
                             commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
                             path='kernel/exit.c', git_blob='25a68e1a960529dbeb2dd3f966d81a21f8fe1399',
                             sha256='f544201997253c81d5446dec93eba74aa588efacacb05d3415ddf736d2642a68',
                             functions=['kernel_wait4', 'do_wait', 'SYSCALL_DEFINE4(wait4)']),
        context_regions=dict(saved=[79136, 128], adapter_request=[79264, 16], process=[79280, 32]),
        frame=dict(number_and_result=112, pid=72, status_pointer=80, options=88,
                   rusage_pointer=40, rip=120, cs=128, rflags=136, rsp=144, ss=152,
                   saved_source_offsets=[112,104,64,72,80,88,56,48,40,24,16,8,0,96,32,144]),
        mutations=dict(success=['raw[112:120]', 'context[79136:79280]'],
                       invalid_shape=[], invalid_process=[],
                       invalid_frame=['context[79264:79280] cleared before capture'],
                       page_unchanged_for_wait4=True,
                       all_non_wait4_delegated_before_any_write=True),
        private_errors=dict(shape=1, stopped_process=17, selectors=3, geometry=4,
                            flags=5, syscall_register_binding=6),
        scope=dict(default_single_initial_process_only=True,
                   requires_exact_default_callgraph_binding=True,
                   caller_bytes_do_not_prove_no_children=True,
                   fork_or_clone=False, child_event_wait=False, scheduler_extension=False,
                   rusage_synthesis=False, copied_user_pointers=False,
                   task_pair_candidate_integrated=False,
                   native_execution_claimed=False, guest_execution_claimed=False,
                   full_linux_acceptance='HOLD'))


def check():
    expected = compose()
    require(SOURCE.read_bytes() == expected, 'HIA source differs from complete derivation')
    expected_contract = contract()
    require(ABI.read_bytes() == encoded(expected_contract), 'ABI differs from complete derivation')
    require(expected.count(('"function":"' + RETAINED + '"').encode()) == 1,
            'Predecessor call inventory changed')
    require(not any(token in expected for token in (b'x86.', b'buffer.address', b'borrow.address')),
            'No-child source acquired a privileged address operation')
    return expected_contract


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args(argv)
    require(not sys.flags.optimize and __debug__, 'Source checks require assertions enabled')
    if args.write:
        SOURCE.parent.mkdir(parents=True, exist_ok=True)
        ABI.parent.mkdir(parents=True, exist_ok=True)
        SOURCE.write_bytes(compose())
        ABI.write_bytes(encoded(contract()))
    result = check()
    print(json.dumps(dict(status='SOURCE_CHECK_PASS', source=result['source'],
                          native_calls=0, guest_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()
