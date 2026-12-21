#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged compact release validator in its complete frozen source tree.

The kernel's current stack checker is a consumer input. A released compiler's
historical checker is a different input, pinned by its existing release lock.
Neither source is substituted for the other, and no release check is skipped.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Compact release source validation requires assertions')

ROOT = Path(__file__).resolve().parents[1]
LOCK_NAME = 'compatibility/hia-compact/toolchain-lock.json'
LOCK = ROOT / LOCK_NAME
SCHEMA = 'heptakernel.qualified-compact-source.v1'
VALIDATOR = 'tools/bootstrap_hia_compact.py'
RELEASE_COMMIT = '58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07'
RELEASE_SOURCE_DIGEST = '7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2'
RELEASE_LOCK_SHA256 = '7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def source_map(compiler_directory):
    """Authenticate the complete public release map before importing its code."""
    lock_raw = LOCK.read_bytes()
    assert sha(lock_raw) == RELEASE_LOCK_SHA256
    lock = json.loads(lock_raw)
    report = json.loads((Path(compiler_directory) / 'report.json').read_bytes())
    assert lock['schema'] == 'heptakernel.hia-compact-toolchain-lock.v1'
    assert report['schema'] == 'heptakernel.hia-compact-bootstrap.v1'
    assert report['status'] == 'PASS' and report['released'] is True
    paths = report['source_inputs']
    assert isinstance(paths, dict) and len(paths) == 53
    assert VALIDATOR in paths and LOCK_NAME not in paths
    encoded = json.dumps(paths, sort_keys=True, separators=(',', ':')).encode()
    assert sha(encoded) == RELEASE_SOURCE_DIGEST == lock['source_inputs_sha256'] == report['source_inputs_sha256']
    for name, digest in paths.items():
        path = Path(name)
        assert not path.is_absolute() and '..' not in path.parts and name == path.as_posix()
        assert isinstance(digest, str) and len(digest) == 64
        assert all(c in '0123456789abcdef' for c in digest)
    return lock_raw, paths


def inspect(compiler_directory, source_root):
    source_root = Path(source_root).resolve()
    lock_raw, paths = source_map(compiler_directory)
    assert (source_root / LOCK_NAME).read_bytes() == lock_raw
    inputs = {}
    for name, digest in paths.items():
        path = source_root / name
        assert not path.is_symlink() and path.resolve().is_relative_to(source_root)
        row = identity(path)
        assert row['sha256'] == digest, ('compact release input changed', name)
        inputs[name] = row
    return dict(schema=SCHEMA, release_source_commit=RELEASE_COMMIT,
                source_root=str(source_root), source_inputs=inputs,
                lock=identity(source_root / LOCK_NAME), source_inputs_sha256=RELEASE_SOURCE_DIGEST)


def snapshot(compiler_directory, source_root, output):
    """Copy all authenticated release inputs; never overwrite the kernel tree."""
    source_root, output = Path(source_root).resolve(), Path(output).resolve()
    before = inspect(compiler_directory, source_root)
    assert output != ROOT and not ROOT.is_relative_to(output)
    output.mkdir(parents=True, exist_ok=False)
    for name, row in {**before['source_inputs'], LOCK_NAME: before['lock']}.items():
        raw = (source_root / name).read_bytes()
        assert (len(raw), sha(raw)) == (row['bytes'], row['sha256'])
        destination = output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
    assert inspect(compiler_directory, source_root) == before
    result = inspect(compiler_directory, output)
    return dict(origin=before, retained=result)


def validate_compiler(compiler_directory, source_root):
    """Run every original validator assertion in a separate Python interpreter."""
    compiler_directory, source_root = Path(compiler_directory).resolve(), Path(source_root).resolve()
    before = inspect(compiler_directory, source_root)
    # sys.path and modules belong solely to this subprocess. In particular, the
    # current runtime stack checker stays loaded in the consumer interpreter.
    program = (
        'import json,pathlib,sys\n'
        'root=pathlib.Path(sys.argv[1]).resolve()\n'
        'sys.path[:0]=[str(root/"tools"),str(root/"tests")]\n'
        'import bootstrap_hia_compact as original\n'
        'assert original.ROOT == root\n'
        'assert pathlib.Path(original.__file__).resolve() == root/"tools/bootstrap_hia_compact.py"\n'
        'print(json.dumps(original.validate_compiler(pathlib.Path(sys.argv[2])),sort_keys=True))\n'
    )
    command = [sys.executable, '-I', '-S', '-B', '-c', program,
               str(source_root), str(compiler_directory)]
    process = subprocess.run(command, capture_output=True, timeout=180)
    assert process.returncode == 0, process.stderr.decode(errors='replace')
    assert process.stderr == b''
    qualification = json.loads(process.stdout)
    assert qualification['directory'] == str(compiler_directory)
    assert qualification['released'] is True
    assert qualification['lock_sha256'] == sha(LOCK.read_bytes())
    assert inspect(compiler_directory, source_root) == before
    return qualification
