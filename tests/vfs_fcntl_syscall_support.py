#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact closed-source binding for the F_SETFD register adapter."""
from __future__ import annotations
import hashlib
from pathlib import Path
from vfs_scalar_syscall_support import ROOT,bodies,exact,binding as scalar_binding
SOURCE=ROOT/'src/x86_vfs_fcntl_syscalls.hepta'
SCALAR=ROOT/'src/x86_vfs_scalar_syscalls.hepta'
SCALAR_SHA='d654486edcc474ad000e7c2f051cebae82c1285d28364393985d3162ede0dc64'


def setter_adapter():
    scalar=SCALAR.read_bytes();assert hashlib.sha256(scalar).hexdigest()==SCALAR_SHA
    setter=bodies(scalar.decode())['vf_fd_flags']
    edits=(('fn vf_fd_flags(', 'fn fc_setfd('),
           ('saved_op:u64 = const() {"value":0}', 'saved_op:u64 = const() {"value":1}'),
           ('saved_arg:u64 = const() {"value":0}',
            'setfd_arg_at:usize = const() {"value":40}\n  saved_arg:u64 = call(dq,setfd_arg_at) {"function":"vf_read_request_u64"}'))
    for old,new in edits:setter=exact(setter,old,new)
    return setter,edits


def binding():
    original=SCALAR.read_text().split('\n',1)[1];text=SOURCE.read_text()
    setter,edits=setter_adapter();original_binding=scalar_binding()
    functions=bodies(text);previous=bodies(original)
    assert text.count(original)==1
    assert all(functions[name]==body for name,body in previous.items())
    assert functions['fc_setfd']==setter
    assert set(functions)==set(previous)|{'vfs_fcntl_syscalls','fc_setfd'}
    return dict(scalar_source_sha256=SCALAR_SHA,original_scalar_binding=original_binding,
                inherited_functions=len(previous),new_functions=2,
                setter_entry_edits=[dict(old=old,new=new)for old,new in edits],
                original_helpers_unchanged=True,source_sha256=hashlib.sha256(text.encode()).hexdigest(),
                function_count=len(functions),block_count=sum(body.count('\nblock ')for body in functions.values()))
