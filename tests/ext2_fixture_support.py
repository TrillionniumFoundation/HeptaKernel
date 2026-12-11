#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent e2fsprogs fixtures shared by native host and virtio qualification.

All disk images are ordinary disposable files beneath the requested output
directory. No mount, loop device, privileged host block access or network is used.
Expected file contents come from newly authored bytes and debugfs dump, not from
the parser being qualified.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import struct
import subprocess
import time


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def executable(name: str) -> Path:
    candidate = os.environ.get(name.upper(), name)
    path = Path(shutil.which(candidate) or candidate).resolve()
    if not path.is_file():
        raise RuntimeError("Required ext2 fixture tool is unavailable: " + candidate)
    return path


def _quote(value: str | Path) -> str:
    value = str(value)
    if any(c in value for c in ('\n', '\r', '\x00')):
        raise ValueError("Unsupported control character in debugfs path")
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def command(output: Path, label: str, argv, records: list, *, env=None,
            accepted=(0,), timeout=90) -> bytes:
    argv = list(map(str, argv))
    result = subprocess.run(argv, capture_output=True, env=env, timeout=timeout)
    stdout, stderr = output / (label + '.stdout'), output / (label + '.stderr')
    stdout.write_bytes(result.stdout)
    stderr.write_bytes(result.stderr)
    record = dict(argv=argv, exit=result.returncode,
                  stdout=str(stdout), stdout_sha256=sha(result.stdout),
                  stderr=str(stderr), stderr_sha256=sha(result.stderr))
    if env is not None:
        record['environment_overrides'] = {
            key: env[key] for key in ('LC_ALL', 'MKE2FS_CONFIG') if key in env}
    records.append(record)
    (output / 'commands.json').write_text(json.dumps(records, indent=2) + '\n')
    if result.returncode not in accepted:
        raise RuntimeError('Fixture command failed: ' + json.dumps(record))
    return result.stdout


def debugfs_metadata(text: str, block_size: int) -> list[int]:
    def field(pattern):
        match = re.search(pattern, text)
        if match is None:
            raise AssertionError((pattern, text))
        return match.group(1)
    inode = int(field(r'\bInode:\s*(\d+)'))
    kind = field(r'\bType:\s*(\S+)')
    permissions = int(field(r'\bMode:\s*([0-7]+)'), 8)
    type_bits = {'regular': stat.S_IFREG, 'directory': stat.S_IFDIR,
                 'symlink': stat.S_IFLNK}[kind]
    size = int(field(r'\bSize:\s*(\d+)'))
    blocks = int(field(r'\bBlockcount:\s*(\d+)'))
    links = int(field(r'\bLinks:\s*(\d+)'))
    return [inode, type_bits | permissions, size, block_size, blocks, links]


def generate_image(output: Path, block_size=1024, inode_size=128, revision=1,
                   *, block_count=4096, frozen_monotonic_ns=None,
                   compact=False) -> dict:
    """Create and independently read a genuine ext2 image after code is frozen.

    Return paths rather than live byte arrays so the manifest is directly
    serializable. ``files[path]['payload_path']`` contains the independently
    verified expected bytes; ``metadata[path]`` contains the six stat ABI words.
    ``compact`` omits the bulk inode-group and double-indirect workloads.
    """
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    if block_size not in (1024, 2048, 4096) or revision not in (0, 1):
        raise ValueError('Unsupported test geometry')
    if revision == 0 and inode_size != 128:
        raise ValueError('Revision zero uses 128-byte inodes')
    if block_count < 1024:
        raise ValueError('Fixture needs at least 1024 blocks')
    created = time.monotonic_ns()
    if frozen_monotonic_ns is not None and created <= frozen_monotonic_ns:
        raise AssertionError('Fixture bytes predate the frozen native objects')
    records = []
    tools = {name: executable(name) for name in ('mke2fs', 'debugfs', 'e2fsck')}
    tool_identities = {name: {'path': str(path), 'sha256': sha(path.read_bytes())}
                       for name, path in tools.items()}
    env = {**os.environ, 'LC_ALL': 'C', 'MKE2FS_CONFIG': '/dev/null'}
    command(output, 'mke2fs-version', [tools['mke2fs'], '-V'], records, env=env)
    version_text = (output / 'mke2fs-version.stderr').read_text()
    version_match = re.search(r'mke2fs (\d+)\.(\d+)\.(\d+)', version_text)
    if version_match is None:
        raise RuntimeError('Unrecognized mke2fs version: ' + version_text)
    version = tuple(map(int, version_match.groups()))
    # e2fsprogs 1.47.2 already rejects -r 0.  This includes Debian trixie's
    # 1.47.2 package used by CI; the replacement is an extended option.
    revision_args = [] if version >= (1, 47, 2) else ['-r', revision]
    extended = ('revision=' + str(revision) + ',' if version >= (1, 47, 2) else '')
    extended += 'lazy_itable_init=0'
    image = output / 'ext2.img'
    with image.open('xb') as handle:
        handle.truncate(block_count * block_size)
    feature_args = [] if revision == 0 else ['-O', 'none,filetype,sparse_super,large_file']
    command(output, 'mke2fs', [tools['mke2fs'], '-F', '-q', '-t', 'ext2',
            '-b', block_size, '-I', inode_size, '-N', 128, '-g', 1024,
            *revision_args, '-m', 0, *feature_args,
            '-E', extended, image, block_count], records, env=env)
    seed = secrets.token_bytes(32)
    (output / 'payload-seed.bin').write_bytes(seed)

    def payload(label, length):
        return hashlib.shake_256(seed + label.encode('ascii')).digest(length)

    originals = {
        '/nested/deeper/payload.bin': payload('ordinary', 23 * block_size + 73),
        '/sparse.bin': payload('sparse', 18 * block_size + 29),
        '/tiny.txt': b'HIA ext2 independent fixture\n' + seed.hex().encode() + b'\n',
        '/empty': b'',
    }
    if not compact:
        originals['/double.bin'] = payload('double', (13 + block_size // 4) * block_size + 17)
    operations = ['mkdir /nested', 'mkdir /nested/deeper']
    files = {}
    for index, (path, data) in enumerate(originals.items()):
        host_path = output / ('authored-' + str(index) + '.bin')
        host_path.write_bytes(data)
        host_path.chmod(0o644)
        operations.append('write ' + _quote(host_path) + ' ' + _quote(path))
        files[path] = {'authored_path': str(host_path)}
    operations += ['punch /sparse.bin 3 4',
                   'symlink /link /nested/deeper/payload.bin']
    expected_sparse = bytearray(originals['/sparse.bin'])
    expected_sparse[3 * block_size:5 * block_size] = bytes(2 * block_size)
    originals['/sparse.bin'] = bytes(expected_sparse)
    directories = ['/', '/nested', '/nested/deeper']
    if not compact:
        operations.append('mkdir /bulk')
        directories.append('/bulk')
        empty_path = Path(files['/empty']['authored_path'])
        for index in range(80):
            path = '/bulk/file' + str(index).zfill(3)
            operations.append('write ' + _quote(empty_path) + ' ' + _quote(path))
            if index in (0, 79):
                originals[path] = b''
                files[path] = {'authored_path': str(empty_path)}
    script = output / 'populate.debugfs'
    script.write_text('\n'.join(operations) + '\n')
    command(output, 'populate', [tools['debugfs'], '-w', '-f', script, image], records, env=env)
    command(output, 'e2fsck', [tools['e2fsck'], '-fn', image], records, env=env)
    metadata = {}
    for index, path in enumerate(directories + list(originals) + ['/link']):
        raw = command(output, 'stat-' + str(index), [tools['debugfs'], '-R',
                      'stat ' + _quote(path), image], records, env=env)
        metadata[path] = debugfs_metadata(raw.decode(), block_size)
    for index, (path, expected) in enumerate(originals.items()):
        dumped = output / ('dump-' + str(index) + '.bin')
        command(output, 'dump-' + str(index), [tools['debugfs'], '-R',
                'dump ' + _quote(path) + ' ' + _quote(dumped), image], records, env=env)
        observed = dumped.read_bytes()
        if observed != expected:
            raise AssertionError(('Independent debugfs content mismatch', path))
        files[path].update(payload_path=str(dumped), size=len(observed),
                           sha256=sha(observed), metadata=metadata[path])
    raw = image.read_bytes()
    inodes_per_group = struct.unpack_from('<I', raw, 1024 + 40)[0]
    if not compact and metadata['/bulk/file079'][0] <= inodes_per_group:
        raise AssertionError('Bulk fixture did not cross an inode group')
    manifest = dict(schema='heptakernel.ext2-fixture.v1', image=str(image),
                    image_sha256=sha(raw), image_bytes=len(raw),
                    block_size=block_size, block_count=block_count,
                    inode_size=inode_size, revision=revision,
                    inodes_per_group=inodes_per_group,
                    created_monotonic_ns=created,
                    frozen_monotonic_ns=frozen_monotonic_ns,
                    compact=compact, tools=tool_identities,
                    files=files, metadata=metadata, commands=records,
                    independent_dump_verified=True, host_mounts=0)
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest
