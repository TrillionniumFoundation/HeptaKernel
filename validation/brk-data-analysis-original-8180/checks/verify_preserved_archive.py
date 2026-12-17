#!/usr/bin/env python3
"""Read existing archive parts and every original byte; no component execution."""
from pathlib import Path
import base64
import hashlib
import io
import json
import tarfile

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180/brk-data-analysis-seal')


def ident(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def main():
    own = Path(__file__).read_bytes()
    mraw = (ROOT / 'export/archive-manifest.json').read_bytes()
    check(ident(mraw)['git_blob'] == '824603ea22bc640afb704323429703002116f6e3', 'fixed archive manifest')
    manifest = json.loads(mraw)
    chunks, offset = [], 0
    for p in manifest['parts']:
        raw = Path(p['local_path']).read_bytes()
        check(ident(raw) == {'bytes': p['bytes'], 'sha256': p['sha256'], 'git_blob': p['sha']}, 'transport whole bytes')
        check(raw.endswith(b'\n') and not raw.endswith(b'\n\n'), 'exact final LF')
        chunk = base64.b64decode(raw[:-1], validate=True)
        check(ident(chunk) == p['raw_chunk'] and p['raw_offset'] == offset, 'chunk byte identity/order')
        chunks.append(chunk); offset += len(chunk)
    archive = b''.join(chunks)
    check(ident(archive) == manifest['archive'] and archive == (ROOT / 'export/originals.tar.gz').read_bytes(), 'complete archive from transport')
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as t:
        members = t.getmembers()
        names = [m.name for m in members]
        check(len(names) == len(set(names)) == manifest['archive_members'] == 119, 'complete unique archive inventory')
        check(all(m.isfile() and m.mode == 0o600 and m.mtime == 0 for m in members), 'regular nonexecuting retained members')
        custody_raw = t.extractfile('custody.json').read()
        check(ident(custody_raw) == manifest['custody'], 'exact custody record')
        custody = json.loads(custody_raw)
        check(custody['original_files'] == manifest['files'] and len(manifest['files']) == 123, 'all logical path bindings')
        check(set(names) == {'custody.json'} | {r['archive_member'] for r in manifest['files']}, 'no unlisted archive member')
        for r in manifest['files']:
            raw = t.extractfile(r['archive_member']).read()
            expected = {k: r[k] for k in ('bytes', 'sha256', 'git_blob')}
            check(ident(raw) == expected and raw == Path(r['original_path']).read_bytes(), 'complete original bytes: ' + r['logical_path'])
        spec_raw = (ROOT / 'export-specification.json').read_bytes()
        check(ident(spec_raw) == custody['spec'], 'original export specification')
    check((ROOT / 'export/archive-manifest.json').read_bytes() == mraw and Path(__file__).read_bytes() == own, 'reader and metadata unchanged')
    result = {'schema': 'heptakernel.brk-data-analysis-post-transport-readback.v1', 'status': 'PASS',
              'reader': ident(own), 'archive_manifest': ident(mraw), 'archive': ident(archive),
              'transport_parts': 4, 'regular_archive_members': 119, 'original_logical_files': 123,
              'all_complete_original_and_member_bytes_equal': True, 'all_transport_bytes_decoded_and_compared': True,
              'all_archive_names_modes_and_custody_bindings_checked': True,
              'remote_part_equality': 'The orchestrator already fetched and compared every complete GitHub text blob with these exact local part bytes. This pass decodes those equal bytes and rereads every original file.',
              'original_JSON_reserialized': False, 'compiler_calls': 0, 'linker_calls': 0,
              'HIA_calls': 0, 'subject_calls': 0, 'provider_calls': 0, 'library_loads': 0, 'guest_calls': 0}
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    p = ROOT / 'post-remote-readback.json'
    with p.open('xb') as f:
        f.write(raw)
    check(p.read_bytes() == raw, 'exact readback receipt')
    print(json.dumps({'status': 'PASS', 'report': ident(raw), 'original_files': 123, 'members': 119}, sort_keys=True))


if __name__ == '__main__':
    main()
