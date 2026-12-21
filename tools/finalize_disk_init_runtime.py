"""Repeat complete readback after a late temporary-directory quota failure."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime finalization requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime

SCHEMA = 'heptakernel.disk-init-runtime-build.v1'
RECOVERY_SCHEMA = 'heptakernel.disk-init-runtime-finalization.v1'
QUOTA_ERROR = "OSError(122, 'Disk quota exceeded')"
REQUIRED_FIELDS = (
    'native', 'executable', 'source_inputs', 'tools', 'physical_binding',
    'native_callback_dispatch_binding', 'boot_stack_proof', 'fault_stack_proof',
    'syscall_exit_stack_proof', 'callback_finish_stack_proof',
    'callback_finish_stack_proof_file',
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checked_path(path):
    absolute = Path(path).absolute()
    require(not any(part.is_symlink() for part in (absolute, *absolute.parents)),
            'symlink paths are not finalization inputs or destinations')
    return absolute.resolve()


def identity(path):
    path = checked_path(path)
    require(path.is_file(), 'identity requires an existing ordinary file')
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def unchanged(original_path, original_raw, finalizer_identity):
    require(checked_path(original_path) == original_path,
            'original report path changed during finalization')
    require(original_path.read_bytes() == original_raw,
            'original failed report changed during finalization')
    require(identity(__file__) == finalizer_identity,
            'finalizer source changed during finalization')


def publish_new(path, raw, check_inputs):
    descriptor, temporary_name = tempfile.mkstemp(
        prefix='.runtime-finalization-', suffix='.tmp', dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        check_inputs()
        require(checked_path(path.parent) == path.parent,
                'output directory changed during finalization')
        os.link(temporary_path, path, follow_symlinks=False)
        directory_descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
        require(path.read_bytes() == raw, 'published finalization report changed')
    finally:
        temporary_path.unlink(missing_ok=True)


def finalize(runtime_report, expected_sha256, output_report):
    original_path = checked_path(runtime_report)
    destination = checked_path(output_report)
    require(original_path.is_file(), 'saved failed report is missing')
    require(isinstance(expected_sha256, str) and len(expected_sha256) == 64
            and all(character in '0123456789abcdef' for character in expected_sha256),
            'expected SHA-256 must be a complete lowercase digest')
    original_raw = original_path.read_bytes()
    require(sha(original_raw) == expected_sha256, 'saved failed report digest differs')
    original = json.loads(original_raw)
    require(isinstance(original, dict), 'saved report must be a JSON object')
    require(original.get('schema') == SCHEMA and original.get('status') == 'FAIL',
            'only a recorded failed runtime build can be finalized')
    require(original.get('error') == QUOTA_ERROR,
            'only the recorded temporary-directory quota failure is supported')
    require(original.get('runtime_qualified') is False
            and original.get('full_linux_acceptance') == 'HOLD',
            'finalization cannot grant runtime or full Linux acceptance')
    require(type(original.get('native_linked_object_count')) is int
            and original['native_linked_object_count'] == 101,
            'finalization requires the complete runtime101 inventory')
    require(type(original.get('image_frozen_monotonic_ns')) is int
            and original['image_frozen_monotonic_ns'] > 0,
            'the image must already have been frozen')
    require(all(field in original for field in REQUIRED_FIELDS),
            'the saved report is missing a completed build or proof phase')
    require('artifact_manifest' not in original
            and 'all_sources_and_tools_reread' not in original
            and 'finalization_recovery' not in original,
            'this finalizer only accepts the pre-manifest failure stage')
    require(isinstance(original.get('output'), str) and bool(original['output']),
            'saved report requires an output directory path')
    output = checked_path(original['output'])
    require(output.is_dir() and original_path.parent == output,
            'saved report must belong to its recorded output directory')
    require(destination.parent == output and destination != original_path
            and destination.name not in ('report.json', 'artifact-manifest.json'),
            'new report must be a separate file in the original output directory')
    require(not destination.exists(), 'finalization never replaces an existing report')
    manifest_path = output / 'artifact-manifest.json'
    require(not manifest_path.exists() and not manifest_path.is_symlink(),
            'the root artifact manifest must not already exist')
    finalizer_identity = identity(__file__)
    candidate = copy.deepcopy(original)
    del candidate['error']
    candidate['status'] = 'BUILDING'
    candidate['finalization_recovery'] = dict(
        schema=RECOVERY_SCHEMA,
        original_failed_report=dict(path=str(original_path), bytes=len(original_raw),
                                    sha256=expected_sha256, error=original['error']),
        finalizer=finalizer_identity,
        original_failure_preserved=True,
        full_verification_repeated=True,
        rebuilt_objects=0,
        guest_executions=0,
    )
    check_inputs = lambda: unchanged(original_path, original_raw, finalizer_identity)
    runtime.verify_runtime(candidate)
    check_inputs()
    require(not manifest_path.exists() and not manifest_path.is_symlink(),
            'root artifact manifest appeared during verification')
    candidate.update(status='BUILT', all_sources_and_tools_reread=True,
                     artifact_manifest=runtime.artifact_manifest(output))
    runtime.verify_runtime(candidate)
    check_inputs()
    raw = (json.dumps(candidate, indent=2, sort_keys=True) + '\n').encode()
    publish_new(destination, raw, check_inputs)
    return candidate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--output-report', type=Path, required=True)
    arguments = parser.parse_args()
    report = finalize(arguments.runtime_report, arguments.expected_sha256,
                      arguments.output_report)
    print(json.dumps(dict(status=report['status'], report=str(arguments.output_report.resolve()),
                          original_failure_preserved=True, rebuilt_objects=0,
                          runtime_qualified=False, guest_executions=0,
                          full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    main()
