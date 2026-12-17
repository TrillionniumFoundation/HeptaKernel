#!/usr/bin/env python3
"""Preserve exact original compile files and static review evidence as data."""
from pathlib import Path
import base64
import hashlib
import json
import stat
import zipfile

BASE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
RUN = BASE / 'shared-frame-original-compile-01'
WORK = BASE / 'shared-frame-compile-evidence-work'
DEST = WORK / 'archive-v1'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def create(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    need(path.read_bytes() == raw, 'created file readback')


def main():
    need(not DEST.exists(), 'fresh archive destination required')
    original_report = (RUN / 'report.json').read_bytes()
    need(identity(original_report)['git_blob'] == '866723fbdcf630e87631e64ac2ba2677780a19f8', 'original report')
    report = json.loads(original_report)
    files = list(RUN.rglob('*'))
    need(not any(p.is_symlink() for p in files), 'original symlink')
    names = {p.relative_to(RUN).as_posix() for p in files if p.is_file()}
    need(names == set(report['artifacts']) | {'report.json'} and len(names) == 25, 'exact original file set')
    sources = {}
    originals = {}
    for name in sorted(names):
        p = RUN / name
        raw = p.read_bytes()
        mode = stat.S_IMODE(p.stat().st_mode)
        row = {**identity(raw), 'mode': mode}
        if name != 'report.json':
            need(row == report['artifacts'][name], 'original artifact changed')
        originals[name] = row
        sources['original-compile/' + name] = (p, raw, mode)
    extra = {
        'review/independent-object-review.json': WORK / 'independent-object-review.json',
        'review/review_shared_frame_objects.py': WORK / 'tools/review_shared_frame_objects.py',
        'review/review-attempts.json': WORK / 'review-attempts.json',
        'review/attempt-01/review_shared_frame_objects.py': WORK / 'attempt-01/review_shared_frame_objects.py',
        'review/attempt-01/combined-output.txt': WORK / 'attempt-01/combined-output.txt',
        'review/attempt-02.stdout': WORK / 'attempt-02.stdout',
        'review/attempt-02.stderr': WORK / 'attempt-02.stderr',
        'review/adapter-prior-full-review.json': Path('/tmp/heptakernel-8180/shared-frame-compile-adapter-independent-review.json'),
        'review/adapter-prior-recalculation.json': Path('/tmp/heptakernel-8180/frame-object-compile-adapter-static-recalculation.json'),
        'review/adapter-delta-review.json': BASE / 'frame-object-compile-work/shared-usercopy-role-adapter-delta-review.json',
        'review/adapter-delta-recalculation.json': BASE / 'frame-object-compile-work/shared-usercopy-role-adapter-delta-recalculation.json',
        'docs/disk-init-shared-frame-compilation.md': WORK / 'docs/disk-init-shared-frame-compilation.md',
        'tools/seal_shared_frame_compile_evidence.py': Path(__file__),
    }
    for name, p in extra.items():
        need(p.is_file() and not p.is_symlink(), 'regular additional evidence')
        sources[name] = (p, p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
    need(identity(sources['review/independent-object-review.json'][1])['git_blob'] == '79037212b15d35d518b5a305911dcd6bb560a723', 'exact independent review')
    DEST.mkdir(parents=True)
    archive = DEST / 'shared-frame-original-compile-v1.zip'
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, (_, raw, mode) in sorted(sources.items()):
            need(not name.startswith('/') and '..' not in Path(name).parts and '\\' not in name, 'safe archive path')
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    archive_raw = archive.read_bytes()
    member_inventory = {}
    with zipfile.ZipFile(archive) as z:
        need(z.namelist() == sorted(sources), 'exact archive member list')
        for name, (p, raw, mode) in sources.items():
            saved = z.read(name)
            need(saved == raw and stat.S_IMODE(z.getinfo(name).external_attr >> 16) == mode, 'archive member bytes/mode')
            need(p.read_bytes() == raw and stat.S_IMODE(p.stat().st_mode) == mode, 'source reread')
            member_inventory[name] = {'source_path': str(p), **identity(raw), 'mode': mode}
    need(archive.read_bytes() == archive_raw, 'complete archive reread')
    encoded = base64.b64encode(archive_raw)
    parts = []
    for offset in range(0, len(encoded), 1048576):
        chunk = encoded[offset:offset + 1048576]
        p = DEST / ('archive-part-' + str(len(parts)).zfill(3) + '.b64')
        create(p, chunk)
        parts.append({'index': len(parts), 'path': str(p), **identity(chunk)})
    joined = b''.join(Path(row['path']).read_bytes() for row in parts)
    need(joined == encoded and base64.b64decode(joined, validate=True) == archive_raw, 'complete base64 reconstruction')
    objects = {}
    for profile in ['vm', 'user']:
        raw = sources['original-compile/' + profile + '/original.o'][1]
        encoded_object = base64.b64encode(raw)
        p = DEST / (profile + '-original.o.b64')
        create(p, encoded_object)
        need(base64.b64decode(p.read_bytes(), validate=True) == raw, 'object transport readback')
        objects[profile] = {'original': identity(raw), 'transport': {'path': str(p), **identity(encoded_object)}}
    receipt = {'schema': 'heptakernel.shared-frame-original-compile-archive.v1', 'status': 'PASS',
               'archive': {'path': str(archive), **identity(archive_raw)}, 'member_count': len(sources),
               'original_compile_member_count': 25, 'original_compile_payload_bytes': sum(x['bytes'] for x in originals.values()),
               'additional_evidence_member_count': len(extra), 'members': member_inventory,
               'all_25_original_bytes_modes_and_paths_preserved': True,
               'all_archive_members_read_back_equal': True, 'all_inputs_reread_equal': True,
               'all_original_stdout_stderr_files_preserved': True,
               'outer_adapter_stdout_stderr_files_not_captured': True,
               'base64_transport': {'encoding': 'base64', 'join': 'concatenate the ordered raw ASCII part bytes without separators, then strict base64 decode',
                                    'encoded_bytes': len(encoded), 'parts': parts, 'full_decoded_bytes_equal_original_archive': True},
               'object_transports': objects,
               'upstream_release_files_not_duplicated_in_archive': {'vm': 555, 'user': 527, 'complete_fixed_inventory_is_in_original_report_and_selection': True,
                                                                   'both_actual_invoked_binary_copies_are_in_original_25_files': True},
               'sealing_operations': {'compiler_calls': 0, 'linker_calls': 0, 'objdump_calls': 0, 'subject_entries': 0,
                                      'native_library_loads': 0, 'native_prelink_entries': 0, 'guest_executions': 0},
               'binary_or_raw_report_reserialization': False, 'runtime_activation': False}
    receipt_raw = (json.dumps(receipt, indent=2, sort_keys=True) + '\n').encode()
    receipt_path = DEST / 'archive-receipt.json'
    create(receipt_path, receipt_raw)
    need((RUN / 'report.json').read_bytes() == original_report and archive.read_bytes() == archive_raw, 'final original/ZIP readback')
    print(json.dumps({'status': 'PASS', 'receipt': {'path': str(receipt_path), **identity(receipt_raw)},
                      'archive': receipt['archive'], 'members': len(sources), 'base64_parts': len(parts)}, sort_keys=True))


if __name__ == '__main__':
    main()
