#!/usr/bin/env python3
"""Split one retained archive and run one file-only restoration/readback CLI."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import time

SCHEMA = 'heptakernel.default104-v3.archive-parts.v1'
CHUNK = 8388480
RESTORER = '''#!/usr/bin/env python3
"""Restore the one original archive from ordered, checksum-bound parts."""
from pathlib import Path
import argparse,hashlib,json,os,stat

def require(ok,message):
    if not ok:raise ValueError(message)

def read_file(path):
    require(path.is_file() and not path.is_symlink(),'regular file required')
    raw=path.read_bytes()
    return raw,dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=stat.S_IMODE(path.stat().st_mode))

def same_bytes(actual,expected):
    return all(actual[k]==expected[k] for k in ('bytes','sha256'))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    d=a.directory.resolve(strict=True)
    m=json.loads((d/'parts.json').read_bytes())
    require(m['schema']=='heptakernel.default104-v3.archive-parts.v1' and m['chunk_size']==8388480,'parts schema')
    require(same_bytes(read_file(Path(__file__).resolve())[1],m['restorer']),'restorer identity')
    require(same_bytes(read_file(d/'manifest.json')[1],m['source_manifest']),'source manifest identity')
    require(m['archive_name']=='raw-evidence.tar.xz' and type(m['parts']) is list and m['parts'],'archive identity')
    require(a.output.is_absolute() and a.output.resolve()==a.output and not os.path.lexists(a.output),'fresh absolute output required')
    total=0
    digest=hashlib.sha256()
    with a.output.open('xb') as target:
        os.chmod(a.output,m['archive']['mode'])
        for i,part in enumerate(m['parts']):
            require(part['name']=='raw-evidence.tar.xz.part-'+str(i).zfill(3) and part['offset']==total,'part name/order/offset')
            raw,actual=read_file(d/part['name'])
            require(same_bytes(actual,part) and 0<len(raw)<=m['chunk_size'],'part bytes')
            require(i==len(m['parts'])-1 or len(raw)==m['chunk_size'],'non-final part length')
            target.write(raw)
            digest.update(raw)
            total+=len(raw)
        target.flush()
        os.fsync(target.fileno())
    require(total==m['archive']['bytes'] and digest.hexdigest()==m['archive']['sha256'],'whole archive stream')
    _,actual=read_file(a.output)
    require(same_bytes(actual,m['archive']) and actual['mode']==m['archive']['mode'],'whole output readback')
    print(json.dumps(dict(status='EXACT_ARCHIVE_RESTORED',output=str(a.output),archive=actual,parts=len(m['parts'])),sort_keys=True))

if __name__=='__main__':main()
'''


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and not path.is_symlink(), 'regular file '+str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require((before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode) ==
            (after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode), 'file changed')
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                mode=stat.S_IMODE(before.st_mode))


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    require(json.loads(path.read_bytes()) == value, 'JSON readback')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    args = parser.parse_args()
    require(__debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            'use original Python -I -S -B')
    directory = args.directory.resolve(strict=True)
    require(directory.is_relative_to('/home/qian-qi/heptakernel-0095-work') and
            not directory.is_relative_to('/home/qian-qi/heptakernel-0095-work/HeptaKernel'),
            'owned retention directory required')
    archive, manifest_path = directory/'raw-evidence.tar.xz', directory/'manifest.json'
    before, source_manifest = identity(archive), identity(manifest_path)
    retention = json.loads(manifest_path.read_bytes())
    require(retention['status'] == 'ALL_ARCHIVE_AND_ORIGINAL_BYTES_MODES_MATCH' and
            all(before[k] == retention['archive'][k] for k in ('bytes', 'sha256', 'mode')),
            'retained original archive differs')
    require(not any(directory.glob('raw-evidence.tar.xz.part-*')) and
            all(not os.path.lexists(directory/name) for name in
                ('restore.py', 'parts.json', 'assembly-readback.json',
                 'assembly-process.json', 'assembled-readback.tar.xz',
                 'assembly.stdout', 'assembly.stderr')), 'keep all prior splitting evidence')
    restorer = directory/'restore.py'
    with restorer.open('x') as stream:
        stream.write(RESTORER)
    os.chmod(restorer, 0o644)
    parts = []
    offset = 0
    with archive.open('rb') as stream:
        while True:
            raw = stream.read(CHUNK)
            if not raw:
                break
            name = 'raw-evidence.tar.xz.part-'+str(len(parts)).zfill(3)
            path = directory/name
            with path.open('xb') as target:
                target.write(raw)
                target.flush()
                os.fsync(target.fileno())
            os.chmod(path, 0o644)
            part = dict(name=name, offset=offset, **identity(path))
            require(part['bytes'] == len(raw) and part['sha256'] == hashlib.sha256(raw).hexdigest(),
                    'part whole-byte readback')
            parts.append(part)
            offset += len(raw)
    require(offset == before['bytes'] and identity(archive) == before and
            identity(manifest_path) == source_manifest, 'split changed an original')
    parts_manifest = dict(schema=SCHEMA, archive_name=archive.name, archive=before,
        chunk_size=CHUNK, parts=parts, source_manifest=dict(name='manifest.json', **source_manifest),
        restorer=dict(name='restore.py', **identity(restorer)),
        one_logical_archive=True, archive_repacked=False,
        publication_git_mode='100644',
        source_manifest_mode_is_retained_original_not_a_git_mode_constraint=True)
    save(directory/'parts.json', parts_manifest)
    restored = directory/'assembled-readback.tar.xz'
    argv = [str(Path(sys.executable).resolve()), '-I', '-S', '-B', str(restorer),
            '--directory', str(directory), '--output', str(restored)]
    command = dict(argv=argv, cwd=str(directory), pid=None, exit=None,
        timeout_seconds=300, started_monotonic_ns=time.monotonic_ns(),
        category='file-only-original-archive-restoration', start_new_session=False,
        inherited_supervisor_process_group=True, error=None, cleanup_errors=[])
    process = None
    failure = None
    stdout, stderr = directory/'assembly.stdout', directory/'assembly.stderr'
    try:
        with stdout.open('xb') as out, stderr.open('xb') as err:
            process = subprocess.Popen(argv, cwd=directory, stdout=out, stderr=err,
                                       start_new_session=False)
            command['pid'] = process.pid
            try:
                process.wait(timeout=300)
            except BaseException as error:
                failure = error
                try:
                    process.kill()
                    process.wait(timeout=10)
                except BaseException as cleanup:
                    command['cleanup_errors'].append(repr(cleanup))
    except BaseException as error:
        if failure is None:
            failure = error
    finally:
        command.update(exit=None if process is None else process.returncode,
            duration_monotonic_ns=time.monotonic_ns()-command['started_monotonic_ns'],
            error=None if failure is None else repr(failure),
            stdout=identity(stdout) if stdout.exists() else None,
            stderr=identity(stderr) if stderr.exists() else None)
        save(directory/'assembly-process.json', command)
    require(failure is None and command['exit'] == 0 and not command['cleanup_errors'],
            'actual restoration process failed')
    result = json.loads(stdout.read_bytes())
    require(result['status'] == 'EXACT_ARCHIVE_RESTORED' and
            result['archive'] == before and result['parts'] == len(parts), 'CLI result differs')
    compared = 0
    with archive.open('rb') as original, restored.open('rb') as copy:
        while True:
            left, right = original.read(65536), copy.read(65536)
            require(left == right, 'original/restored bytes differ')
            if not left:
                break
            compared += len(left)
    require(compared == before['bytes'] and identity(restored) == before and
            identity(archive) == before and identity(manifest_path) == source_manifest,
            'whole assembly or original identity differs')
    receipt = dict(schema='heptakernel.default104-v3.archive-assembly-readback.v1',
        status='EXACT_SPLIT_REASSEMBLY_READBACK_PASS', original_archive=before,
        restored_archive=identity(restored), compared_bytes=compared,
        parts_manifest=identity(directory/'parts.json'), source_manifest=source_manifest,
        actual_restore_command=command, actual_restore_result=result,
        splitter=identity(Path(__file__).resolve()), restorer=identity(restorer),
        part_count=len(parts), one_logical_archive=True, archive_repacked=False,
        new_make_invocations=0, new_native_calls=0, new_compilers=0, new_guest_boots=0,
        completed_qualification_not_repeated=True)
    save(directory/'assembly-readback.json', receipt)
    print(json.dumps(dict(status=receipt['status'], archive=before, parts=len(parts),
        parts_manifest=identity(directory/'parts.json'),
        assembly_receipt=identity(directory/'assembly-readback.json')), sort_keys=True))


if __name__ == '__main__':
    main()
