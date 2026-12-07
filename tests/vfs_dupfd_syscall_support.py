#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact frozen scalar/lifecycle closures and constant-dup publication adapter."""
from __future__ import annotations
import hashlib
from pathlib import Path
from vfs_fcntl_syscall_support import binding as fcntl_binding
from vfs_lifecycle_syscall_support import binding as lifecycle_binding
from vfs_scalar_syscall_support import bodies,exact
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/x86_vfs_dupfd_syscalls.hepta'
FCNTL=ROOT/'src/x86_vfs_fcntl_syscalls.hepta'
LIFECYCLE=ROOT/'src/x86_vfs_lifecycle_syscalls.hepta'
FCNTL_SHA='344b6408e86688fbb1bec70ad94ec3c006a7d3469b09fcd8917a5b1921e1a2dc'
LIFECYCLE_SHA='f51734d4dfca90a4302460a3d6b2da5b9728b434764ebb4d3abbb9a3beb44f3a'


def publisher_adapter():
    data=LIFECYCLE.read_bytes();assert hashlib.sha256(data).hexdigest()==LIFECYCLE_SHA
    publisher=bodies(data.decode())['lc_publish_owner']
    edits=(('fn lc_publish_owner(','fn df_publish('),
        ('start_op:u64 = call(start_q) {"function":"lc_operation"}','start_op:u64 = const() {"value":1}'),
        ('fields_op:u64 = call(fields_q) {"function":"lc_operation"}','fields_op:u64 = const() {"value":1}'))
    for old,new in edits:publisher=exact(publisher,old,new)
    return publisher,edits


def binding():
    text=SOURCE.read_text();functions=bodies(text);previous={}
    for path,digest in ((FCNTL,FCNTL_SHA),(LIFECYCLE,LIFECYCLE_SHA)):
        data=path.read_bytes();assert hashlib.sha256(data).hexdigest()==digest
        payload=data.decode().split('\n',1)[1]
        assert text.count(payload)==1,(path,'full frozen payload')
        for name,body in bodies(payload).items():
            assert name not in previous and functions[name]==body,name
            previous[name]=body
    publisher,edits=publisher_adapter();assert functions['df_publish']==publisher
    assert set(functions)==set(previous)|{'vfs_dupfd_syscalls','df_plan','df_find_free','df_publish'}
    assert len(functions)<128 and text.count('\nblock ')<1536
    return dict(source_sha256=hashlib.sha256(text.encode()).hexdigest(),function_count=len(functions),
        block_count=text.count('\nblock '),source_bytes=len(text.encode()),new_functions=4,
        fcntl_source_sha256=FCNTL_SHA,lifecycle_source_sha256=LIFECYCLE_SHA,
        fcntl_binding=fcntl_binding(),lifecycle_binding=lifecycle_binding(),
        publisher_edits=[dict(old=a,new=b)for a,b in edits],original_helpers_unchanged=True,
        publisher_operation_is_explicit_constant_dup=True)
