#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the one-call openat closure to existing canonical and path helpers."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_open_syscalls.hepta'
MARKER = 'fn op_state_valid('


def bodies(text):
    return {name: body for body, name in re.findall(r'^(fn ([A-Za-z_0-9]+)\(.*?^end\n)', text, re.M | re.S)}


def adapters():
    owner = (ROOT / 'src/vfs_open_owner.hepta').read_text()
    path = (ROOT / 'src/vfs_open_existing_path.hepta').read_text()
    execute = (ROOT / 'src/vfs_exec_image.hepta').read_text()
    original = bodies(owner)
    selected = {'state_valid', 'find_free', 'put_ofd', 'request_at', 'state_at', 'put', 'inode_base'}
    while True:
        calls = {name for parent in selected for name in re.findall(r'"function":"([A-Za-z_0-9]+)"', original[parent])}
        if calls <= selected:
            break
        selected |= calls
    chunks = []
    for name, body in original.items():
        if name not in selected:
            continue
        for target in sorted(selected, key=len, reverse=True):
            body = body.replace('fn ' + target + '(', 'fn op_' + target + '(')
            body = body.replace('"function":"' + target + '"', '"function":"op_' + target + '"')
        chunks.append(body)
    namespace = bodies(path)['directory_valid']
    namespace = namespace.replace('fn directory_valid(', 'fn op_directory_valid(').replace(':mutbuf', ':readbuf')
    namespace = namespace.replace('"function":"read_table_u64"', '"function":"op_ns_u64"')
    namespace, count = re.subn(r'buffer\.load\((\w+),(\w+)\)', r'call(\1,\2) {"function":"op_ns_byte"}', namespace)
    assert count == 3
    chunks.append(namespace)
    component = bodies(path)['component_supported']
    component = component.replace('fn component_supported(', 'fn op_component_supported(').replace(':readbuf', ':mutbuf')
    old = 'byte_header:u64 = const() {"value":32}'
    assert component.count(old) == 1
    component = component.replace(old, 'byte_header:u64 = const() {"value":0}')
    chunks.append(component)
    pin = bodies(execute)['exec_pin_valid']
    pin = pin.replace('fn exec_pin_valid(', 'fn op_exec_pin_valid(')
    pin = re.sub(r'(\w+_s):u64', r'\1:mutbuf', pin)
    pin = pin.replace('effects(privilege,atomic,read,write,trap)', 'effects(read,trap)')
    for name in ('state_at', 'inode_base'):
        pin = pin.replace('"function":"' + name + '"', '"function":"op_' + name + '"')
    chunks.append(pin)
    result = ''.join(chunks)
    return result, {
        'owner_source_sha256': hashlib.sha256(owner.encode()).hexdigest(),
        'path_source_sha256': hashlib.sha256(path.encode()).hexdigest(),
        'exec_source_sha256': hashlib.sha256(execute.encode()).hexdigest(),
        'unchanged_owner_functions': [name for name in original if name in selected],
        'namespace_adapter': 'same complete directory validation; immutable readbuf and namespace-relative readers add the saved-register prefix of 128 bytes',
        'component_adapter': 'same component admission; read-only user mutbuf and removed copied-request header of 32 bytes',
        'pin_adapter': 'same pin validity body; bounded state view replaces the raw address and uses the unchanged canonical state/inode readers',
        'adapters_sha256': hashlib.sha256(result.encode()).hexdigest(),
    }


def binding():
    source = SOURCE.read_text()
    tail, record = adapters()
    assert source.count(MARKER) == 1 and source[source.index(MARKER):] == tail
    record.update(source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                  source_bytes=len(source.encode()), functions=len(bodies(source)),
                  blocks=len(re.findall(r'^block ', source, re.M)),
                  operation_and_terminator_lines=len(re.findall(r'^  ', source, re.M)))
    assert record['functions'] < 128 and record['blocks'] < 1536
    assert record['operation_and_terminator_lines'] < 8192 and record['source_bytes'] < 1048576
    return record
