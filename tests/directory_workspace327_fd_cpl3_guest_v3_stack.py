#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep original stack policies and add the complete native device caller phase."""
from __future__ import annotations
import ast
from pathlib import Path
import directory_workspace327_fd_cpl3_guest_v1_stack as original
import directory_workspace327_fd_cpl3_guest_v3_support as build

def derived_source():
    path=Path(original.__file__);raw=path.read_bytes();tree=ast.parse(raw)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='prove')
    source=ast.get_source_segment(raw.decode(),node)
    old="      ('setup','directory327_fd_cpl3_main','directory_guest_call','directory_guest_return',"
    new=("      ('device','directory327_device_snapshot_v3','device_guest_call','device_guest_return',\n"
         "       'directory_stack_bottom','directory_stack_top',262144),\n"+old)
    assert source.count(old)==1
    changed=source.replace(old,new,1);assert changed.replace(new,old,1)==source
    return changed,dict(original=build.identity(path),only_added_complete_phase=True,
       original_65536_policy_unchanged=True,cpl3_262144_policy_unchanged=True,
       capacity_factor=3,stack_reserve=4096,derived_sha256=build.sha(changed.encode()))

def prove(image,binding,graph,decoder):
    source,relation=derived_source();namespace=dict(vars(original))
    exec(compile(source,str(Path(__file__))+'#device-phase','exec'),namespace)
    result=namespace['prove'](image,binding,graph,decoder)
    assert set(result['phases'])=={'original','device','setup','capture_callback'}
    expected={name for row in graph['rows'] if row['kind'] not in ('capture','iret') for name in row['exports']}
    assert set(result['native_exports'])==expected
    result['device_phase_source_relation']=relation
    result['device_native_entry_bound']=build.DEVICE_ENTRY in result['native_exports']
    assert result['device_native_entry_bound']
    return result
