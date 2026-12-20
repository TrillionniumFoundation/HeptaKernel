#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay only the frozen import-start source checkpoint; execute no HIA."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Source checkpoint verification requires assertions')
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_build_support as native
import bootstrap_hia_compact as compact
import author_disk_init_import_start_compact as derivation


def identify(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    manifest = json.loads((HERE / 'manifest.json').read_bytes())
    for name, wanted in manifest['files'].items():
        assert identify((HERE / name).read_bytes()) == wanted, name
    report = json.loads((HERE / 'source-preflight.json').read_bytes())
    assert report['status'] == 'PASS_COMPACT_IMPORT_START_SOURCE_BINDING'
    assert report['native_compiles'] == report['native_entries'] == report['guest_executions'] == 0
    observed = {str(p.relative_to(ROOT)): identify(p.read_bytes()) for p in native.source_paths()}
    assert observed == report['inputs']
    assert len(observed) == report['source_files'] == 186
    binding = native.source_binding()
    assert identify(native.SOURCE.read_bytes()) == {
        k: report['source'][k] for k in ('bytes', 'sha256')}
    assert identify(native.ABI.read_bytes()) == {
        k: report['abi'][k] for k in ('bytes', 'sha256')}
    derived = derivation.verify(native.SOURCE.read_bytes())
    assert derived == json.loads((HERE / 'derivation.json').read_bytes())
    assert binding['source_derivation'] == derived
    mapping = compact.identities()
    assert len(mapping) == report['compact_frozen_source_count'] == 53
    digest = hashlib.sha256(json.dumps(mapping, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    assert digest == report['compact_frozen_source_digest']
    lock = json.loads(compact.LOCK.read_bytes())
    assert digest == lock['source_inputs_sha256']
    print(json.dumps(dict(status='PASS_SOURCE_CHECKPOINT_REPLAY', source_files=len(observed),
        frozen_compact_source_files=len(mapping), manifest_files=len(manifest['files']),
        native_compiles=0, native_entries=0, guest_executions=0, runtime_qualified=False), sort_keys=True))


if __name__ == '__main__':
    main()
