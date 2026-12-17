#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recover a previously observed exact report representation from original data.

No project module, compiler, model, object or linker is executed. The complete
recovered bytes must match all three original identities observed before reset.
"""
from pathlib import Path
import hashlib
import json

BASE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
OUT = BASE / 'vm-mapping-class-report-recovery-01'
STDOUT = BASE / 'vm-mapping-class-compile-work/run-01.stdout'
OBSERVER = BASE / 'vm-mapping-class-compile-work/tools/check_linux_vm_mapping_class_compile.py'
EXPECTED_STDOUT = (100204, '9aff9e208a7662cf2330ca676e4df12f3fe26f90',
                   'a2d6c025322f7673c707d35eadf01a2796a633ae70e044d1165db498423f5569')
EXPECTED_REPORT = (117340, '3a2d1a1e432743152490ca877cf2875b866d219c',
                   'd6efe79295c33d5aca3a904de5b77409abfef2aa465d6d7c6025e8cec6bd8556')
EXPECTED_OBSERVER = (31873, '9ded54671bf34a51363c945f7d6e005e72172f36',
                     'fcf9b655e69283bbe5a2186c78bb9e2badd800365d423e2a2700f93eb7efa973')


def ident(raw):
    return {'bytes': len(raw),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
            'sha256': hashlib.sha256(raw).hexdigest()}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate original JSON key')
        result[key] = value
    return result


def save(path, raw):
    created = False
    try:
        with path.open('xb') as stream:
            created = True
            need(stream.write(raw) == len(raw), 'complete write')
        path.chmod(0o600)
        need(path.read_bytes() == raw, 'whole-byte output readback')
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def main():
    need(STDOUT.is_file() and OBSERVER.is_file()
         and not STDOUT.is_symlink() and not OBSERVER.is_symlink(), 'regular fixed inputs')
    original_stdout, observer = STDOUT.read_bytes(), OBSERVER.read_bytes()
    need(tuple(ident(original_stdout).values()) == EXPECTED_STDOUT, 'fixed original stdout')
    need(tuple(ident(observer).values()) == EXPECTED_OBSERVER, 'fixed original observer as data')
    data = json.loads(original_stdout, object_pairs_hook=unique)
    need(data['schema'] == 'heptakernel.linux-vm-mapping-class-compile.v1'
         and data['status'] == 'PASS' and data['native_compilations'] == 4,
         'original actual completed receipt')
    # The original write_receipt format. Python preserves all u64 integers.
    # This is representation recovery, with no recomputation of result fields.
    recovered = (json.dumps(data, indent=2, sort_keys=True) + '\n').encode('utf-8')
    need(tuple(ident(recovered).values()) == EXPECTED_REPORT, 'all three prior recorded report identities')
    need(not OUT.exists() and not OUT.is_symlink(), 'fresh recovery directory')
    OUT.mkdir()
    save(OUT / 'recovered-original-report.json', recovered)
    save(OUT / 'original-stdout', original_stdout)
    save(OUT / 'original-observer.py', observer)
    own = Path(__file__).read_bytes()
    save(OUT / 'restorer.py', own)
    need(STDOUT.read_bytes() == original_stdout and OBSERVER.read_bytes() == observer,
         'unchanged original inputs')
    record = {
        'schema': 'heptakernel.mapping-class-exact-report-recovery.v1',
        'status': 'EXACT_RECORDED_REPORT_BYTES_RECOVERED',
        'original_stdout': ident(original_stdout), 'original_observer_source': ident(observer),
        'recovered_report': ident(recovered), 'restorer_source': ident(own),
        'all_three_prior_original_report_identities_match': True,
        'method': 'Apply the original observer write_receipt JSON representation to its retained complete stdout; require the previously observed complete report identity.',
        'original_stdout_bytes_preserved': True,
        'Python_integer_values_retained_exactly': True,
        'original_project_module_imported_or_executed': False,
        'original_tmp_report_file_survived_reset': False,
        'report_bytes_recovered_from_separate_original_representation': True,
        'original_binary_objects_recovered': False,
        'complete_original_82_artifacts_recovered': False,
        'prior_independent_review_output_recovered': False,
        'new_compiler_calls': 0, 'new_model_calls': 0, 'linker_calls': 0,
        'native_subject_provider_library_guest_entries': 0,
        'recorded_original_compiler_calls': 4,
        'complete_original_output_qualification': 'HOLD_MISSING_ORIGINAL_OBJECT_BYTES',
        'prior_source_write_attempt': 'The initial apply_patch could not create its directory while the workspace was full; no recovery code was written or executed by that failed attempt.',
    }
    save(OUT / 'recovery.json', (json.dumps(record, sort_keys=True, indent=2) + '\n').encode())
    print(json.dumps({'status': record['status'], 'recovered_report': ident(recovered),
                      'new_compiler_calls': 0, 'original_binary_objects_recovered': False}, sort_keys=True))


if __name__ == '__main__':
    main()
