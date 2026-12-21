"""Derive a distinct ordinary-HIA fixed-root getcwd owned-buffer candidate."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import author_disk_init_usercopy_frame as predecessor
import author_x86_vfs_getcwd as getcwd


SOURCE = ROOT / 'src/disk_init_getcwd_owned_frame.hepta'
ABI = ROOT / 'compatibility/disk-init-getcwd-owned-frame-abi.json'
EXPORT = 'native_disk_init_getcwd_owned_frame'
RETAINED = 'getcwd_owned_retained_frame'
PROFILE = predecessor.PROFILE
MASK = (1 << 64) - 1
PINS = {
    'src/disk_init_usercopy_frame.hepta':
        'd337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e',
    'src/x86_vfs_getcwd.hepta':
        '725710b924ec4413d9c1dbe38a11583b5802d6ad0fcec12855bdbea9b999d671',
    'src/disk_init_usercopy_plan.hepta':
        '0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe',
    'src/disk_init_usercopy_transfer.hepta':
        'b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(content):
    return hashlib.sha256(content).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def identity(path):
    path = Path(path).resolve()
    content = path.read_bytes()
    return dict(path=path.relative_to(ROOT).as_posix(), bytes=len(content), sha256=sha(content))


def wrapper_body():
    text = predecessor.Text()
    text.line('fn ' + EXPORT + '(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u32) effects(privilege,read,write,trap) entry(start)')
    text.line('block start(raw:mutbuf,user:mutbuf,context:mutbuf)')
    checks = [text.op('bool', 'compare.eq', text.op('usize', 'buffer.len', root), text.c(extent))
              for root, extent in (('raw', 160), ('user', 4096), ('context', predecessor.CONTEXT_BYTES))]
    valid = text.op('bool', 'bool.and', text.op('bool', 'bool.and', checks[0], checks[1]), checks[2])
    text.line('  branch ' + valid + ' select(raw,user,context) invalid()')

    text.line('block select(raw:mutbuf,user:mutbuf,context:mutbuf)')
    number = text.op('u64', 'bit.and', text.read('raw', 112), text.c(0xffffffff, 'u64'))
    selected = text.op('bool', 'compare.eq', number, text.c(79, 'u64'))
    text.line('  branch ' + selected + ' process(raw,user,context) predecessor(raw,user,context)')

    text.line('block predecessor(raw:mutbuf,user:mutbuf,context:mutbuf)')
    status = text.call('u32', RETAINED, 'raw', 'user', 'context')
    text.line('  ret(' + status + ')')

    text.line('block process(raw:mutbuf,user:mutbuf,context:mutbuf)')
    checks = [text.op('bool', 'compare.eq', text.read('context', predecessor.PROCESS_AT + offset),
                      text.c(0, 'u64')) for offset in (0, 8, 16, 24)]
    valid = text.op('bool', 'bool.and', text.op('bool', 'bool.and', checks[0], checks[1]),
                    text.op('bool', 'bool.and', checks[2], checks[3]))
    text.line('  branch ' + valid + ' initialize(raw,user,context) stopped()')

    text.line('block initialize(raw:mutbuf,user:mutbuf,context:mutbuf)')
    zero = text.c(0, 'u64')
    text.write('context', predecessor.ADAPTER_AT, zero)
    text.write('context', predecessor.ADAPTER_AT + 8, zero)
    status = text.call('u32', 'uc_frame_adapter_apply', 'raw', 'context')
    valid = text.op('bool', 'compare.eq', status, text.c(0, 'u32'))
    text.line('  branch ' + valid + ' capacity(raw,user,context) returned(' + status + ')')

    text.line('block capacity(raw:mutbuf,user:mutbuf,context:mutbuf)')
    text.call('u32', 'uc_frame_snapshot', 'context')
    capacity = text.read('context', predecessor.REQUEST_AT + 32)
    sufficient = text.op('bool', 'compare.ge', capacity, text.c(2, 'u64'))
    text.line('  branch ' + sufficient + ' destination(raw,user,context) result(raw,context,' +
              text.c((-34) & MASK, 'u64') + ')')

    text.line('block destination(raw:mutbuf,user:mutbuf,context:mutbuf)')
    address = text.read('context', predecessor.REQUEST_AT + 24)
    legacy = text.op('bool', 'bool.and',
                     text.op('bool', 'compare.ge', address, text.c(predecessor.LEGACY_START, 'u64')),
                     text.op('bool', 'compare.lt', address, text.c(predecessor.LEGACY_END, 'u64')))
    text.line('  branch ' + legacy + ' legacy(raw,user,context) owned_stage(raw,context,' + address + ')')

    text.line('block legacy(raw:mutbuf,user:mutbuf,context:mutbuf)')
    request = text.borrow('readbuf', 'context', predecessor.REQUEST_AT, 128)
    result = text.call('u64', getcwd.EXPORT, request, 'user')
    text.end(request)
    text.line('  jump result(raw,context,' + result + ')')

    text.line('block owned_stage(raw:mutbuf,context:mutbuf,address:u64)')
    text.write('context', predecessor.REQUEST_AT + 24, text.c(predecessor.LEGACY_START, 'u64'))
    request = text.borrow('readbuf', 'context', predecessor.REQUEST_AT, 128)
    stage = text.borrow('mutbuf', 'context', predecessor.STAGE_AT, predecessor.STAGE_BYTES)
    result = text.call('u64', getcwd.EXPORT, request, stage)
    text.end(request, stage)
    text.write('context', predecessor.REQUEST_AT + 24, 'address')
    valid = text.op('bool', 'compare.eq', result, text.c(2, 'u64'))
    text.line('  branch ' + valid + ' plan_request(raw,context,address) result(raw,context,' + result + ')')

    text.line('block plan_request(raw:mutbuf,context:mutbuf,address:u64)')
    fields = (text.c(predecessor.REQUEST_MAGIC, 'u64'), text.c(1, 'u64'), text.c(1, 'u64'),
              'address', text.c(2, 'u64'), text.c(0, 'u64'), text.c(0, 'u64'), text.c(0, 'u64'))
    for index, value in enumerate(fields):
        text.write('context', predecessor.PLAN_REQUEST_AT + index * 8, value)
    request = text.borrow('readbuf', 'context', predecessor.PLAN_REQUEST_AT, predecessor.PLAN_REQUEST_BYTES)
    owners = text.borrow('readbuf', 'context', 0, predecessor.OWNER_BYTES)
    plan = text.borrow('mutbuf', 'context', predecessor.PLAN_AT, predecessor.PLAN_BYTES)
    result = text.call('u64', 'native_disk_init_usercopy_plan', request, owners, plan)
    text.end(request, owners, plan)
    valid = text.op('bool', 'compare.eq', result, text.c(0, 'u64'))
    text.line('  branch ' + valid + ' complete_plan(raw,context) plan_error(raw,context,' + result + ')')

    text.line('block plan_error(raw:mutbuf,context:mutbuf,error:u64)')
    recognized = [text.op('bool', 'compare.eq', 'error', text.c((-code) & MASK, 'u64'))
                  for code in (22, 5, 14)]
    known = text.op('bool', 'bool.or', text.op('bool', 'bool.or', recognized[0], recognized[1]),
                    recognized[2])
    result = text.op('u64', 'select', known, 'error', text.c((-5) & MASK, 'u64'))
    text.line('  jump result(raw,context,' + result + ')')

    text.line('block complete_plan(raw:mutbuf,context:mutbuf)')
    planned = text.read('context', predecessor.PLAN_AT + 40)
    bounded = text.op('bool', 'compare.le', planned, text.c(2, 'u64'))
    text.line('  branch ' + bounded + ' admitted(raw,context,' + planned + ') result(raw,context,' +
              text.c((-5) & MASK, 'u64') + ')')

    text.line('block admitted(raw:mutbuf,context:mutbuf,planned:u64)')
    complete = text.op('bool', 'compare.eq', 'planned', text.c(2, 'u64'))
    text.line('  branch ' + complete + ' transfer(raw,context) result(raw,context,' +
              text.c((-14) & MASK, 'u64') + ')')

    text.line('block transfer(raw:mutbuf,context:mutbuf)')
    plan = text.borrow('readbuf', 'context', predecessor.PLAN_AT, predecessor.PLAN_BYTES)
    owners = text.borrow('readbuf', 'context', 0, predecessor.OWNER_BYTES)
    stage = text.borrow('mutbuf', 'context', predecessor.STAGE_AT, predecessor.STAGE_BYTES)
    copied = text.call('u64', 'native_disk_init_usercopy', plan, owners, stage)
    text.end(plan, owners, stage)
    text.line('  jump copied(raw,context,' + copied + ')')

    text.line('block copied(raw:mutbuf,context:mutbuf,copied:u64)')
    complete = text.op('bool', 'compare.eq', 'copied', text.c(2, 'u64'))
    result = text.op('u64', 'select', complete, text.c(2, 'u64'), text.c((-5) & MASK, 'u64'))
    text.line('  jump result(raw,context,' + result + ')')

    text.line('block result(raw:mutbuf,context:mutbuf,result:u64)')
    text.write('context', predecessor.ADAPTER_AT, text.c(1, 'u64'))
    text.write('context', predecessor.ADAPTER_AT + 8, 'result')
    status = text.call('u32', 'uc_frame_adapter_apply', 'raw', 'context')
    text.line('  ret(' + status + ')')
    text.line('block returned(status:u32)')
    text.line('  ret(status)')
    text.line('block stopped()')
    text.line('  ret(' + text.c(17, 'u32') + ')')
    text.line('block invalid()')
    text.line('  ret(' + text.c(1, 'u32') + ')')
    text.line('end')
    return predecessor.unique_block_parameters(text.text()).encode()


def checked_inputs():
    require(not sys.flags.optimize and __debug__, 'Predecessor checks require Python assertions')
    for relative, expected in PINS.items():
        require(sha((ROOT / relative).read_bytes()) == expected, 'Pinned source changed: ' + relative)
    previous_source, previous_contract = predecessor.compose()
    require(previous_source == predecessor.SOURCE.read_bytes(), 'Predecessor source derivation differs')
    require(encoded(previous_contract) == predecessor.ABI.read_bytes(), 'Predecessor ABI derivation differs')
    getcwd_contract = getcwd.check()
    for stem, source_path in (('plan', 'src/disk_init_usercopy_plan.hepta'),
                              ('transfer', 'src/disk_init_usercopy_transfer.hepta')):
        contract = json.loads((ROOT / ('compatibility/disk-init-usercopy-' + stem + '-abi.json')).read_bytes())
        require(contract['source'] == source_path and contract['source_sha256'] == PINS[source_path],
                'Usercopy provider binding differs: ' + stem)
    return previous_source, previous_contract, getcwd_contract


def compose():
    previous_source, previous_contract, getcwd_contract = checked_inputs()
    old_header = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + predecessor.EXPORT + ')\n').encode()
    new_header = ('hia-asm.v1 ' + PROFILE + ' selfhost_elf\nexports(' + EXPORT + ')\n').encode()
    require(previous_source.startswith(old_header), 'Unexpected predecessor header')
    old_declaration = ('fn ' + predecessor.EXPORT + '(').encode()
    new_declaration = ('fn ' + RETAINED + '(').encode()
    require(previous_source.count(old_declaration) == 1, 'Predecessor declaration is not unique')
    require(('"function":"' + predecessor.EXPORT + '"').encode() not in previous_source,
            'Predecessor has a recursive or private call to its public name')
    retained = previous_source[len(old_header):].replace(old_declaration, new_declaration, 1)
    component_header = ('hia-asm.v1 ' + getcwd.PROFILE + ' selfhost_elf\nexports(' + getcwd.EXPORT + ')\n').encode()
    component_source = getcwd.SOURCE.read_bytes()
    require(component_source.startswith(component_header), 'Unexpected getcwd component header')
    component = component_source[len(component_header):]
    wrapper = wrapper_body()
    source = new_header + retained + component + wrapper
    functions = re.findall(rb'^fn ([A-Za-z0-9_]+)\(', source, re.M)
    require(len(functions) == len(set(functions)), 'Duplicate candidate function names')
    require(old_header + retained.replace(new_declaration, old_declaration, 1) == previous_source,
            'Complete predecessor inverse derivation differs')
    paths = {predecessor.SOURCE, predecessor.ABI, predecessor.ADAPTER,
             Path(predecessor.__file__), Path(predecessor.iovec.__file__),
             Path(predecessor.iovec.piov2.__file__), ROOT / 'tools/author_disk_init_vm_frame.py',
             getcwd.SOURCE, getcwd.ABI, Path(getcwd.__file__), Path(__file__),
             ROOT / 'src/disk_init_vm_frame.hepta', ROOT / 'compatibility/disk-init-vm-frame-abi.json'}
    paths.update(ROOT / relative for relative in predecessor.PROVIDERS.values())
    for stem in ('plan', 'transfer'):
        paths.add(ROOT / ('src/disk_init_usercopy_' + stem + '.hepta'))
        paths.add(ROOT / ('compatibility/disk-init-usercopy-' + stem + '-abi.json'))
    imports = re.findall(rb'^import [^\n]+\n', previous_source, re.M)
    require(re.findall(rb'^import [^\n]+\n', source, re.M) == imports,
            'Candidate changed the predecessor import contracts')
    contract = dict(
        schema='heptakernel.disk-init-getcwd-owned-frame-abi.v1',
        source=SOURCE.relative_to(ROOT).as_posix(), source_sha256=sha(source),
        profile=PROFILE, export=EXPORT, parameters=['mutbuf', 'mutbuf', 'mutbuf'],
        result='u32', effects=['privilege', 'read', 'write', 'trap'],
        root_bytes=previous_contract['root_bytes'], regions=previous_contract['regions'],
        inputs=[identity(path) for path in sorted(paths)], pins=PINS,
        predecessor=dict(source=identity(predecessor.SOURCE), abi=identity(predecessor.ABI),
                         original_export=predecessor.EXPORT, private_export=RETAINED,
                         complete_inverse_byte_identical=True, retained_bytes=len(retained),
                         retained_sha256=sha(retained), import_declarations=[line.decode().rstrip('\n') for line in imports],
                         all_function_bodies_unchanged_except_entry_name=True,
                         all_other_syscalls_delegate_with_original_roots=True,
                         all_contract_fields_retained=previous_contract),
        component=dict(source=identity(getcwd.SOURCE), abi=identity(getcwd.ABI),
                       body_sha256=sha(component), body_bytes=len(component),
                       all_function_bodies_byte_identical=True, embedded_export_private=True,
                       contract=getcwd_contract),
        wrapper_sha256=sha(wrapper), wrapper_bytes=len(wrapper),
        getcwd=dict(number_low32=79, number_mask=0xffffffff, fixed_path_hex='2f00',
                    result_bytes=2, result_raw_offset=112, result_width_bits=64,
                    destination_raw_offset=72, destination_saved_offset=24,
                    capacity_raw_offset=80, capacity_saved_offset=32,
                    destination_and_capacity_full_width=True,
                    process_words=[predecessor.PROCESS_AT + offset for offset in (0, 8, 16, 24)],
                    shape_status=1, stopped_status=17, adapter_refusals_unchanged=True,
                    capacity_less_than_two_errno=-34,
                    legacy_interval=[predecessor.LEGACY_START, predecessor.LEGACY_END],
                    legacy_complete_interval_inclusive=[predecessor.LEGACY_START, predecessor.LEGACY_END - 2],
                    legacy_incomplete_errno=-14, legacy_stage_unchanged=True,
                    saved_and_original_private_request_preserved=True,
                    private_owned_destination_normalized_to=predecessor.LEGACY_START,
                    private_owned_destination_restored_before_planning=True,
                    stage_changed_bytes=2, stage_tail_preserved=True,
                    planner='native_disk_init_usercopy_plan', planner_root_bytes=[64, 65600, 192],
                    planner_request_words=[predecessor.REQUEST_MAGIC, 1, 1, 'original full-width destination', 2, 0, 0, 0],
                    caller_capacity_never_used_as_transfer_count=True,
                    planner_errors=[-22, -5, -14], unexpected_planner_errno=-5,
                    complete_plan_required_before_transfer=True, incomplete_plan_errno=-14,
                    oversized_plan_errno=-5, transfer='native_disk_init_usercopy',
                    transfer_root_bytes=[192, 65600, 4096], transfer_required_count=2,
                    unexpected_transfer_errno=-5, no_partial_plan_transfer=True,
                    no_vfs_state_or_owner_writes=True, no_vfs_commit=True,
                    check_order=['exact root extents', 'low32 syscall selection',
                                 'all four process admission words', 'unchanged frame adapter capture',
                                 'complete saved-register snapshot', 'full-width capacity at least two',
                                 'full-width destination selects legacy or owned transport',
                                 'unchanged fixed-root component', 'private request restoration',
                                 'unchanged checked planner for exactly two bytes',
                                 'complete two-byte plan before native copy',
                                 'native copy result exactly two', 'unchanged full-width result adapter']),
        preconditions=['All roots are physically disjoint stable resident allocations.',
                       'Existing single-BSP process, owner, mapping and lifetime admission applies.',
                       'The planner and native copy endpoint remain the original checked providers.',
                       'Existing transfer alignment, identity mapping, CR3 and IF/DF requirements apply.',
                       'The current directory is the existing immutable resident root.'],
        scope=dict(candidate_only=True, default_runtime_integrated=False,
                   runtime_qualified=False, native_compile_qualified=False,
                   native_prelink_gate=False, native_calls=0, privileged_calls=0, guest_executions=0,
                   host_python_runtime=False, added_external_imports=0, new_privileged_intrinsics=False,
                   ordinary_hia_coordinator=True, process_specific_cwd=False,
                   chdir=False, mounts=False, general_page_fault_recovery=False,
                   transfer_failure_rollback_claimed=False, full_linux_acceptance='HOLD'),
        evidence='Deterministic source binding and offline source/oracle tests only; native and guest qualification are separate.')
    return source, contract


def validate(source, contract):
    expected_source, expected_contract = compose()
    require(source == expected_source, 'Candidate source differs from exact derivation')
    require(contract == expected_contract, 'Candidate ABI differs from exact derivation')
    return expected_contract


def check():
    source, contract = compose()
    for path, expected in ((SOURCE, source), (ABI, encoded(contract))):
        require(path.is_file() and path.read_bytes() == expected,
                path.relative_to(ROOT).as_posix() + ' differs from exact derivation')
    return contract


def write_with_patch(source, contract):
    patch = ['*** Begin Patch']
    for path, content in ((SOURCE, source), (ABI, encoded(contract))):
        previous = path.read_bytes() if path.exists() else None
        if previous == content:
            continue
        relative = path.relative_to(ROOT).as_posix()
        if previous is None:
            patch.append('*** Add File: ' + relative)
        else:
            patch.extend(('*** Update File: ' + relative, '@@'))
            patch.extend('-' + line for line in previous.decode().splitlines())
        patch.extend('+' + line for line in content.decode().splitlines())
    if len(patch) > 1:
        patch.append('*** End Patch')
        subprocess.run(['/usr/local/bin/apply_patch'], input='\n'.join(patch) + '\n',
                       text=True, cwd=ROOT, capture_output=True, check=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='check both candidate files without writes')
    options = parser.parse_args(argv)
    source, contract = compose()
    if not options.check:
        write_with_patch(source, contract)
    check()
    print(json.dumps(dict(status='PASS', source_bytes=len(source), source_sha256=sha(source),
                          abi_sha256=sha(encoded(contract)), default_runtime_integrated=False,
                          runtime_qualified=False), sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
