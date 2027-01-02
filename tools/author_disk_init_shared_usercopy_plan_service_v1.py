#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose shared-v2 planning through the public name with no extra call frame."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Shared usercopy service derivation requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_shared_usercopy_plan_service_v1.hepta'
ABI = ROOT / 'compatibility/disk-init-shared-usercopy-plan-service-v1-abi.json'
EXPORT = 'native_disk_init_usercopy_plan'
PROVIDER = 'native_disk_init_shared_usercopy_plan'
PINS = {
    'src/disk_init_shared_usercopy_plan.hepta': 'a76e3966110e00040d961524ab7372038572de58c4ea9843d5f2d00db5a90383',
    'compatibility/disk-init-shared-usercopy-plan-abi.json': '4ef2c6b43c4fe0aa6896f2a938053e700c3b5f7050a63a0579f9519e24a0eb17',
    'src/disk_init_shared_usercopy_transfer.hepta': '77e6828a99ef052b560fe746ed076ad2bc283ac4235e53e7172a0a7ff9432aad',
    'compatibility/disk-init-shared-usercopy-transfer-abi.json': '170c3f1b96c84a5ebb9afe0edeb7257411b844778dffc83ac06b5277067e88ea',
    'src/disk_init_combined_ownership.hepta': '5561a20eec3497de93d0173e88493459f11b5da7ee161dac5f995c0db45ed837',
    'compatibility/disk-init-combined-ownership-abi.json': 'eb15fe839b4ee57f8f21dd19dc491b5613710e824d783ffbeb0374e5bce21845',
}
OWNER = 'native_disk_init_combined_ownership'


def generated():
    inputs = {}
    for relative, digest in PINS.items():
        raw = (ROOT / relative).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest, relative
        inputs[relative] = dict(bytes=len(raw), sha256=digest)
    planner = json.loads((ROOT / 'compatibility/disk-init-shared-usercopy-plan-abi.json').read_bytes())
    transfer = json.loads((ROOT / 'compatibility/disk-init-shared-usercopy-transfer-abi.json').read_bytes())
    assert planner['export'] == PROVIDER and planner['root_bytes'] == [64, 65600, 192]
    assert planner['plan']['magic_ascii'] == transfer['plan_magic_ascii'] == 'HKUCP002'
    assert planner['plan']['version'] == transfer['plan_version'] == 2
    assert planner['publication_v2']['global_mapping_epoch_offset'] == transfer['generation_offsets']['publication'] == 360
    assert planner['plan']['owner_kinds'] == transfer['owner_kinds'] == dict(
        initial_claim=0, anonymous_book=1, heap_book=2)
    original = (ROOT / 'src/disk_init_shared_usercopy_plan.hepta').read_bytes()
    assert original.count(PROVIDER.encode()) == 2 and EXPORT.encode() not in original
    assert original.count(('exports(' + PROVIDER + ')').encode()) == 1
    assert original.count(('fn ' + PROVIDER + '(').encode()) == 1
    source = original.replace(PROVIDER.encode(), EXPORT.encode())
    assert source.count(EXPORT.encode()) == 2
    assert source.replace(EXPORT.encode(), PROVIDER.encode()) == original
    assert source.split(b'\n', 4)[4] == original.split(b'\n', 4)[4]
    contract = dict(schema='heptakernel.disk-init-shared-usercopy-plan-service-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_bytes=len(source),
        source_sha256=hashlib.sha256(source).hexdigest(),
        profile='hepta.hia.program.disjoint.v1', export=EXPORT,
        parameters=['readbuf', 'readbuf', 'mutbuf'], parameter_codes=[6, 6, 7],
        result='u64', result_code=1, effect_bits=14, contract=1, machine_argument_words=6,
        root_bytes=[64, 65600, 192],
        imports=[dict(name=OWNER, parameter_codes=[6, 6, 6], result_code=1,
                      effect_bits=10, contract=1, calls=1)],
        unchanged_inputs=inputs,
        service=dict(original_public_name_and_signature=True,
            original_shared_provider_source_unchanged=True, original_combined_owner_unchanged=True,
            conversion_sites=['exports declaration', 'public function declaration'],
            complete_reverse_source_binding=True, statement_changes=0,
            additional_calls=0, additional_native_frames=0,
            all_function_bodies_unchanged_after_public_name_restoration=True,
            native_text_must_equal_original_shared_planner=True,
            full_u64_status_and_complete_plan_semantics_preserved=True),
        plan=dict(magic='HKUCP002', version=2, bytes=192, global_epoch_offset=56,
                  owner_kinds=planner['plan']['owner_kinds'],
                  rejection_preserves_all_output_bytes=True),
        epoch=dict(expression='anonymous_generation + (heap_generation - 1)',
                   overflow_refused=True, publication_offset=360,
                   anonymous_parity='(anonymous_generation - 1) & 1',
                   byte_only_break_changes_preserve_mapping_epoch=True),
        ordinary_graph=dict(objects=2, abi_records=3, external_call_relocations=1,
                            native_gate_capacity=24, unchanged_gate=True),
        required_transfer=dict(source='src/disk_init_shared_usercopy_transfer.hepta',
            public_export='native_disk_init_usercopy', profile='hepta.hia.program.kernel-tlb.v1',
            machine_argument_words=6, root_bytes=[192, 65600, 4096],
            selected_heap_leaf='original PT0 at slot 8 + heap_slot',
            epoch_rechecked_before_first_store=True, all_segments_checked_before_first_store=True),
        replacement_contract=[
            'Replace the old public planner object with this name-only derived shared-v2 service and its exact combined-ownership provider.',
            'Select the shared-v2 physical transfer for the same owner allocation and plan; the anonymous-only transfer is incompatible.',
            'Preserve all existing caller bounds, stable owner roots, nonaliasing, and exclusive execution obligations.',
            'Bind the complete final graph, real privileged consumers and outer stack debt before runtime adoption.',
        ],
        qualification=dict(source_only=True, native_subject_calls=0, physical_transfer_calls=0,
                           guest_executions=0, default_runtime_adopted=False),
        full_linux_acceptance='HOLD')
    return source, (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    rows = []
    for path, raw in zip((SOURCE, ABI), generated(), strict=True):
        if args.check:
            assert path.read_bytes() == raw
        else:
            assert not path.exists(), path
            path.write_bytes(raw)
        rows.append(dict(path=str(path.relative_to(ROOT)), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
    print(json.dumps(dict(status='SOURCE_BINDING_PASS' if args.check else 'AUTHORED', files=rows,
                         native_subject_calls=0, guest_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()
