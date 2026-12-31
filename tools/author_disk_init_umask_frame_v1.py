#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add the boot-owned singleton umask route to the complete retained dispatcher."""
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path
import author_disk_init_usercopy_frame as base
import author_disk_init_fs_umask_boot_v1 as boot

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path('src/disk_init_umask_frame_v1.hepta')
ABI = Path('compatibility/disk-init-umask-frame-v1-abi.json')
EXPORT = 'native_disk_init_umask_frame_v1'
PROVIDER = 'native_fs_umask_frame_v1'
PROVIDER_SOURCE = Path('src/fs_umask_frame_v1.hepta')
PROVIDER_SHA = boot.HELPER_SHA
BASE_SHA = 'd337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e'
BASE_ABI_SHA = 'b03ee44342ff27c70595e7bcf9756e733812b7257193ce77eb3e40c0edc19661'
IMPORT = 'import ' + PROVIDER + '(mutbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n'
OLD_EDGE = ' legacy(ucb_ioctl_select_io_raw,ucb_ioctl_select_io_user,ucb_ioctl_select_io_context)\n'
NEW_EDGE = ' umask_select(ucb_ioctl_select_io_raw,ucb_ioctl_select_io_user,ucb_ioctl_select_io_context)\n'
ANCHOR = 'block legacy(ucb_legacy_lraw:mutbuf,ucb_legacy_luser:mutbuf,ucb_legacy_lcontext:mutbuf)\n'
sha = lambda raw: hashlib.sha256(raw).hexdigest()

def blocks():
    t = base.Text(); t.serial = 200000
    t.line('block umask_select(raw:mutbuf,user:mutbuf,context:mutbuf)')
    nr = t.op('u64', 'bit.and', t.read('raw', 112), t.c(0xffffffff, 'u64'))
    selected = t.op('bool', 'compare.eq', nr, t.c(95, 'u64'))
    t.line('  branch ' + selected + ' umask_process(raw,user,context) legacy(raw,user,context)')
    t.line('block umask_process(raw:mutbuf,user:mutbuf,context:mutbuf)')
    checks = [t.op('bool', 'compare.eq', t.read('context', base.PROCESS_AT + 8 * i), t.c(0, 'u64')) for i in range(4)]
    active = t.op('bool', 'bool.and', t.op('bool', 'bool.and', checks[0], checks[1]), t.op('bool', 'bool.and', checks[2], checks[3]))
    t.line('  branch ' + active + ' umask_binding(raw,user,context) stopped()')
    t.line('block umask_binding(raw:mutbuf,user:mutbuf,context:mutbuf)')
    checks = []
    for offset, value in ((0, boot.MAGIC), (8, 1), (16, 1), (24, 1)):
        checks.append(t.op('bool', 'compare.eq', t.read('context', boot.OWNER_AT + offset), t.c(value, 'u64')))
    checks.append(t.op('bool', 'compare.ne', t.read('context', boot.OWNER_AT + 32), t.c(0, 'u64')))
    checks.append(t.op('bool', 'compare.le', t.read('context', boot.OWNER_AT + 40), t.c(511, 'u64')))
    for offset in (0, 8, 16):
        checks.append(t.op('bool', 'compare.eq', t.read('context', boot.ADAPTER_AT + offset), t.c(1, 'u64')))
    admitted = checks[0]
    for check in checks[1:]: admitted = t.op('bool', 'bool.and', admitted, check)
    t.line('  branch ' + admitted + ' umask_capture(raw,user,context) umask_refused()')
    t.line('block umask_capture(raw:mutbuf,user:mutbuf,context:mutbuf)')
    t.write('context', base.ADAPTER_AT, t.c(0, 'u64'))
    t.write('context', base.ADAPTER_AT + 8, t.c(0, 'u64'))
    status = t.call('u32', 'uc_frame_adapter_apply', 'raw', 'context')
    valid = t.op('bool', 'compare.eq', status, t.c(0, 'u32'))
    t.line('  branch ' + valid + ' umask_exchange(raw,user,context) umask_refused()')
    t.line('block umask_exchange(raw:mutbuf,user:mutbuf,context:mutbuf)')
    t.call('u32', 'uc_frame_snapshot', 'context')
    live_revision = t.read('context', boot.OWNER_AT + 32)
    t.write('context', boot.ADAPTER_AT + 24, live_revision)
    owner = t.borrow('mutbuf', 'context', boot.OWNER_AT, boot.OWNER_BYTES)
    adapter = t.borrow('mutbuf', 'context', boot.ADAPTER_AT, boot.ADAPTER_BYTES)
    status = t.call('u64', PROVIDER, 'raw', owner, adapter)
    t.end(owner, adapter)
    success = t.op('bool', 'compare.eq', status, t.c(0, 'u64'))
    t.line('  branch ' + success + ' umask_done() umask_refused()')
    t.line('block umask_done()')
    t.line('  ret(' + t.c(0, 'u32') + ')')
    t.line('block umask_refused()')
    t.line('  ret(' + t.c(1, 'u32') + ')')
    return base.unique_block_parameters(t.text())

def retained_footprint(source, contract):
    """Bind the reviewed old writers and their declared subview boundaries."""
    functions = re.split(r'(?m)(?=^fn )', source.decode())
    stores, constant_writes, dynamic_writes, loans = {}, [], [], []
    for body in functions:
        if not body.startswith('fn '): continue
        name = body.split('(', 1)[0][3:]
        if any(op in body for op in ('buffer.store', 'buffer.copy', 'buffer.fill')):
            stores[name] = sha(body.encode())
        constants = {name: json.loads(value)['value'] for name, value in re.findall(
            r'(?m)^  (\w+):\w+ = const\(\) (\{.*\})$', body)}
        for args in re.findall(r'call\(([^)]*)\) \{"function":"uc_frame_write_word"\}', body):
            root, offset, value = args.split(',')
            if offset in constants: constant_writes.append((name, constants[offset]))
            else: dynamic_writes.append((name, offset))
        for root, offset, length in re.findall(r'borrow\.mut_range\((\w+),(\w+),(\w+)\)', body):
            loans.append((name, root, constants.get(offset), constants.get(length)))
    expected = {'uc_frame_write_word', base.EXPORT, 'uc_frame_copy_legacy', 'uc_frame_store_legacy',
                'uc_iovec_copy', 'uc_iovec_memcpy', 'uc_rwf_fault_hole'}
    assert set(stores) == expected
    assert len(constant_writes) == 159 and max(offset + 8 for _, offset in constant_writes) == 114936
    assert len(dynamic_writes) == 2 and {name for name, _ in dynamic_writes} == {'uc_rwf_fault_hole'}
    unknown = [row for row in loans if row[2] is None or row[3] is None]
    assert unknown == [('uc_rwf_publish_exact', 'flat', 0, None)]
    assert all(offset + length <= 119032 for _, _, offset, length in loans if offset is not None and length is not None)
    assert len(loans) == 61
    assert max(row['offset'] + row['bytes'] for row in contract['regions'].values()) == 119032
    assert boot.OWNER_AT >= 119032 and boot.RESERVED_END <= base.CONTEXT_BYTES
    return dict(original_source_sha256=sha(source), declared_mutable_extent_end=119032,
        new_reserved_extent=[boot.OWNER_AT, boot.RESERVED_END],
        complete_direct_writer_functions=stores, constant_word_write_sites=159,
        maximum_constant_word_write_end=114936, mutable_subview_sites=61,
        dynamic_word_writes=dict(function='uc_rwf_fault_hole', sites=2,
            admitted_inode_ids=[1, 2], inode_base=70880, inode_stride=4112, maximum_inode_extent_end=79104),
        variable_child_view=dict(function='uc_rwf_publish_exact', root='flat',
            caller_region=[66016, 4096], bound='count is bounded by the existing 4096-byte stage'),
        reviewed_direct_copy_destinations=[[66016, 4096], [81920, 16384], [98304, 4096], [114936, 4096]],
        actual_native_preservation_observed_here=False,
        final_image_must_exclude_user_aliases_of_complete_context=True,
        retained_route_guest_preservation_required=True)

def generated(root=ROOT):
    root = Path(root)
    original = (root / 'src/disk_init_usercopy_frame.hepta').read_bytes()
    old_abi = (root / 'compatibility/disk-init-usercopy-frame-abi.json').read_bytes()
    assert sha(original) == BASE_SHA and sha(old_abi) == BASE_ABI_SHA
    assert sha((root / PROVIDER_SOURCE).read_bytes()) == PROVIDER_SHA
    init_source, init_abi = boot.generated(root)
    assert (root / boot.SOURCE).read_bytes() == init_source and (root / boot.ABI).read_bytes() == init_abi
    previous = json.loads(old_abi)
    assert previous['root_bytes'] == [160, 4096, 122880] and previous['export'] == base.EXPORT
    old = original.decode(); added = blocks()
    assert 'umask_select' not in old and old.count(OLD_EDGE) == old.count(ANCHOR) == 1
    assert old.count('exports(' + base.EXPORT + ')\n') == old.count('fn ' + base.EXPORT + '(') == 1
    new = old.replace('exports(' + base.EXPORT + ')\n', 'exports(' + EXPORT + ')\n' + IMPORT, 1)
    new = new.replace('fn ' + base.EXPORT + '(', 'fn ' + EXPORT + '(', 1)
    new = new.replace(OLD_EDGE, NEW_EDGE, 1).replace(ANCHOR, added + ANCHOR, 1)
    restored = new.replace(added + ANCHOR, ANCHOR, 1).replace(NEW_EDGE, OLD_EDGE, 1)
    restored = restored.replace(IMPORT, '', 1).replace('exports(' + EXPORT + ')', 'exports(' + base.EXPORT + ')', 1)
    restored = restored.replace('fn ' + EXPORT + '(', 'fn ' + base.EXPORT + '(', 1)
    assert restored.encode() == original
    source = new.encode(); imports = re.findall(r'(?m)^import (\w+)\(', new)
    calls = {name: new.count('"function":"' + name + '"') for name in imports}
    assert len(imports) == 20 and calls[PROVIDER] == 1 and sum(calls.values()) == 36
    contract = dict(schema='heptakernel.disk-init-umask-frame-abi.v1', source=str(SOURCE),
        source_sha256=sha(source), export=EXPORT, profile=base.PROFILE,
        parameters=['mutbuf', 'mutbuf', 'mutbuf'], root_bytes=[160, 4096, 122880], result='u32',
        effects=['privilege', 'read', 'write', 'trap'], machine_argument_words=6,
        retained=dict(source='src/disk_init_usercopy_frame.hepta', source_sha256=BASE_SHA,
            abi='compatibility/disk-init-usercopy-frame-abi.json', abi_sha256=BASE_ABI_SHA,
            exact_inverse_reconstruction=True, original_routes_literal_bytes_preserved=True),
        original_regions=previous['regions'],
        fs_regions=dict(owner=[boot.OWNER_AT, boot.OWNER_BYTES], adapter=[boot.ADAPTER_AT, boot.ADAPTER_BYTES]),
        initializer=dict(source=str(boot.SOURCE), source_sha256=sha(init_source), export=boot.EXPORT,
                         abi=str(boot.ABI), abi_sha256=sha(init_abi), before_first_user_entry_required=True),
        provider=dict(source=str(PROVIDER_SOURCE), source_sha256=PROVIDER_SHA, export=PROVIDER),
        dispatch=dict(syscall_number_low32=95, process32_offset=base.PROCESS_AT,
            all_four_active_words_zero=True, other_numbers_delegate_original_routes=True,
            original_canonical_frame_adapter_before_exchange=True, private_status_bits=64,
            exact_private_zero_bridge_status=0, private_nonzero_bridge_status=1,
            process_stopped_status=17, shape_status=1, private_error_never_published_to_rax=True),
        binding=dict(fs_context_identity=1, fs_incarnation=1,
            owner_canonical_before_capture=True, adapter_version_and_identity_checked=True,
            adapter_cached_revision_is_not_authority=True, live_revision_captured_before_call=True,
            stable_exclusive_single_active_entry_required=True, current_task_resolved_by_boot_image=False),
        retained_footprint=retained_footprint(original, previous),
        metadata=dict(records=len(imports)+1, imports=len(imports), exports=1,
                      external_call_sites=sum(calls.values()), import_call_sites=calls),
        native_route_host_execution_permitted=False, real_guest_route_required=True,
        integration=dict(actual_boot_transport_qualified=False, runtime105_receipt_qualifies_new_graph=False,
            general_current_fs=False, fork_clone_unshare=False, creation_permission_consumer=False,
            default_runtime_adopted=False, full_linux_acceptance='HOLD'))
    return source, (json.dumps(contract, indent=2, sort_keys=True) + '\n').encode()

def main():
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('--check', action='store_true')
    args = p.parse_args(); source, abi = generated()
    for path, raw in ((SOURCE, source), (ABI, abi)):
        if args.check: assert (ROOT / path).read_bytes() == raw, path
        else: (ROOT / path).write_bytes(raw)
    print(json.dumps(dict(status='SOURCE_CHECK_PASS', source=str(SOURCE), source_sha256=sha(source),
                         abi_sha256=sha(abi), exact_inverse=True, native_calls=0)))

if __name__ == '__main__': main()
