#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resolve source paths inside one immutable Git tree, without filesystem I/O.

Git mode120000 blobs contain link bytes. They are never host paths and are not
dereferenced with pathlib/open/readlink. Only supplied immutable tree entries
and SHA1-verified blobs participate in resolution. This is source provenance,
not syscall implementation or runtime filesystem behavior.
"""
from __future__ import annotations

import base64
from collections import deque
import hashlib
from typing import Callable, Mapping


def encoded_path(path: bytes) -> dict:
    try:
        decoded = path.decode('utf-8')
    except UnicodeDecodeError:
        decoded = None
    return {'path': decoded, 'path_b64': base64.b64encode(path).decode('ascii')}


class GitBlobResolver:
    """One fixed tree namespace and a reader accepting immutable blob OIDs."""

    def __init__(self, entries: Mapping[bytes, dict], directories: Mapping[bytes, dict],
                 read_blob: Callable[[str], bytes], *, max_symlinks: int = 128):
        if not isinstance(max_symlinks, int) or max_symlinks < 1:
            raise ValueError('symlink expansion bound must be positive')
        self.nodes = {**directories, **entries}
        if len(self.nodes) != len(entries) + len(directories):
            raise ValueError('duplicate tree directory/leaf identity')
        for path in self.nodes:
            if (not isinstance(path, bytes) or not path or b'\0' in path or
                    any(part in (b'', b'.', b'..') for part in path.split(b'/'))):
                raise ValueError('noncanonical immutable Git path')
        self.read_blob = read_blob
        self.max_symlinks = max_symlinks
        self.cache: dict[str, bytes] = {}

    def blob(self, record: dict) -> bytes:
        if record['type'] != 'blob':
            raise ValueError('non-blob object requested as content')
        oid = record['oid']
        if oid not in self.cache:
            data = self.read_blob(oid)
            if not isinstance(data, bytes):
                raise ValueError('Git blob reader must return exact bytes')
            header = b'blob ' + str(len(data)).encode('ascii') + b'\0'
            if hashlib.sha1(header + data).hexdigest() != oid:
                raise ValueError('immutable Git blob hash mismatch')
            self.cache[oid] = data
        data = self.cache[oid]
        if len(data) != record['size']:
            raise ValueError('immutable Git blob size mismatch')
        return data

    def resolve(self, source_path: bytes) -> dict:
        if source_path not in self.nodes:
            raise ValueError('source path is absent from immutable Git tree')
        source = dict(self.nodes[source_path])
        result = {'source': source, 'hops': []}
        # An end marker retires a link after its target components resolve.
        # This distinguishes recursion from legal repeated traversal such as
        # dirlink/../dirlink/table.tbl; a global visited-link set would not.
        pending = deque(source_path.split(b'/'))
        resolved: list[bytes] = []
        active: set[bytes] = set()
        expansions = 0

        def finish(status: str, **details) -> dict:
            return {**result, 'status': status, **details}

        while pending:
            component = pending.popleft()
            if isinstance(component, tuple):
                active.remove(component[0])
                continue
            parent = b'/'.join(resolved)
            if parent and self.nodes[parent]['type'] != 'tree':
                return finish('NOT_DIRECTORY', stopped_at=encoded_path(parent))
            if component in (b'', b'.'):
                continue
            if component == b'..':
                if not resolved:
                    return finish('REPOSITORY_ESCAPE', reason='parent escapes root')
                resolved.pop()
                continue
            candidate = b'/'.join([*resolved, component])
            node = self.nodes.get(candidate)
            if node is None:
                return finish('MISSING_TARGET', missing=encoded_path(candidate))
            if node['mode'] != '120000':
                resolved.append(component)
                continue
            if candidate in active:
                return finish('CYCLE', repeated_link=encoded_path(candidate))
            if expansions >= self.max_symlinks:
                return finish('RESOLUTION_LIMIT', max_symlinks=self.max_symlinks)
            target = self.blob(node)
            result['hops'].append({'link': dict(node),
                                   'target_b64': base64.b64encode(target).decode('ascii')})
            expansions += 1
            if not target or b'\0' in target:
                return finish('INVALID_TARGET', reason='empty or NUL-containing link bytes')
            if target.startswith(b'/'):
                return finish('REPOSITORY_ESCAPE', reason='absolute link target')
            active.add(candidate)
            pending.appendleft((candidate,))
            pending.extendleft(reversed(target.split(b'/')))

        path = b'/'.join(resolved)
        node = self.nodes.get(path)
        if node is None or node['mode'] not in ('100644', '100755') or node['type'] != 'blob':
            return finish('NOT_REGULAR_TARGET', target=encoded_path(path) if node is None else dict(node))
        self.blob(node)
        return finish('RESOLVED', target=dict(node))

    def resolved_blob(self, resolution: dict) -> bytes:
        if resolution['status'] != 'RESOLVED':
            raise ValueError('unresolved Git path has no regular blob')
        return self.blob(resolution['target'])

