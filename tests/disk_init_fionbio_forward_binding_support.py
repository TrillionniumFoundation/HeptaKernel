#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict complete106 admission before retained boot/TLS test projections."""
from __future__ import annotations
from pathlib import Path


def read_preserved_nonblock(current):
    import disk_init_fionbio_runtime_build_support as native
    assert current['schema']==native.SCHEMA and current['status']=='COMPILED'
    assert current['linked_object_count']==len(current['object_paths'])==len(current['object_sha256'])==106
    assert len(set(current['object_paths']))==106
    previous=native.read_preserved_runtime(current)
    assert previous['schema']=='heptakernel.disk-init-nonblock-runtime-native-build.v1'
    assert previous['status']=='COMPILED' and previous['linked_object_count']==105
    assert current['object_paths'][:105]==previous['object_paths']
    assert current['object_sha256'][:105]==previous['object_sha256']
    caller=current['fionbio']['native']
    assert current['object_paths'][105:]==[caller['path']]
    assert current['object_sha256'][105:]==[caller['object_sha256']]
    assert current['fionbio_retained_current_prefix_objects']==current['fionbio_owner_object_index']==105
    assert current['fionbio_user_view_contract']==4 and current['fionbio_metadata_records']==5
    assert current['fionbio_root_bytes']==[160,8192,122880]
    assert current['fionbio_private_decline_u32']==0xffffffa1 and current['fionbio_argument_bytes']==4
    return previous


def bind_complete_inventory(images,inventory):
    """Read both real images and all raw106 objects before selecting a prefix."""
    import disk_init_bootcall_runtime_binding_support as boot
    assert len(images)==2 and [image['bits'] for image in images]==[64,32]
    assert set(inventory)=={'kind','object_paths','object_sha256','callers',
        'tls_frame','tls_get_copyout','nonblock','fionbio'}
    assert inventory['kind']==boot.FIONBIO_KIND
    assert len(inventory['object_paths'])==len(inventory['object_sha256'])==106
    first=boot.bind_inventory(images[0],inventory)
    second=boot.bind_inventory(images[1],inventory)
    assert first==second
    assert first['kind']==boot.FIONBIO_KIND and first['native_object_count']==106
    assert first['all_106_raw_objects_reread'] and first['all_106_complete_original_texts_bound']
    assert first['all_103_raw_objects_reread'] and first['all_97_raw_objects_reread']
    assert first['userviews_owner_object_indices']==[75,103,105]
    assert first['userviews_metadata_bytes']==9376
    assert first['userviews_metadata_offsets']==[0,6432,7744]
    assert first['userviews_metadata_member_bytes']==[6432,1312,1632]
    complete=first['complete_runtime_metadata_inventory']
    assert complete['kind']==boot.FIONBIO_KIND and complete['native_object_count']==106
    assert complete['all_complete_sections_bound'] is True
    ordinary=complete['sections']['.hia.abi']
    assert [row['object_index'] for row in ordinary['members'] if row['object_index']>96]==[98,99,104]
    user=complete['sections']['.hia.uabi']
    assert [row['object_index'] for row in user['members']]==[75,103,105]
    assert user['bytes']==9376 and user['complete_ordered_raw_concatenation']
    added=first['fionbio_binding']
    assert added['object_index']==105 and added['original_prefix_objects']==105
    assert added['added_native_objects']==1 and added['added_userviews_records']==5
    assert added['added_direct_external_relocations']==2 and added['external_call_count']==3
    assert added['full106_metadata_and_export_ledger_required'] and added['full106_complete_texts_required']
    assert not added['kernel_usercopy_typed_metadata_invented'] and not added['mixed_profile_native_gate_claimed']
    assert first['fionbio_object']==added['object']
    return first


def verify_current(built):
    import build_disk_init_fionbio_runtime as runtime
    native=built['native']
    assert built['schema']=='heptakernel.disk-init-fionbio-runtime-build.v1' and built['status']=='BUILT'
    assert built['native_linked_object_count']==106 and built['runtime_qualified'] is False
    previous=read_preserved_nonblock(native)
    inventory=runtime.native.metadata_inventory(native)
    images=[runtime.elf(Path(built['executable'][key]['path']).read_bytes()) for key in ('linked','image')]
    metadata=bind_complete_inventory(images,inventory)
    binding=built['executable']['executable_binding']
    assert metadata==binding['bootcall_metadata_inventory']==binding['stop_start_metadata_inventory_binding']
    complete=metadata['complete_runtime_metadata_inventory']
    assert complete==binding['fionbio_complete_metadata_inventory']
    assert complete==binding['nonblock_complete_metadata_inventory']==binding['tls_complete_metadata_inventory']
    assert metadata['fionbio_binding']==binding['fionbio_binding']
    assert binding['fionbio_retained_current_prefix_objects']==105
    assert binding['fionbio_complete_added_text_bound'] and binding['fionbio_complete_added_metadata_bound']
    assert binding['nonblock_retained_current_prefix_objects']==104
    assert binding['nonblock_complete_added_metadata_bound']
    for image in binding['images']:
        assert len(image['native'])==106
        assert [row['path'] for row in image['native'][:105]]==previous['object_paths']
        assert [row['object_sha256'] for row in image['native'][:105]]==previous['object_sha256']
        assert image['native'][105]==metadata['fionbio_object']
    return metadata
