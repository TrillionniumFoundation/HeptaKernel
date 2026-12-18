"""Read the complete saved failed CI artifact as data; never run its content."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import zipfile

ROOT = Path('/tmp/heptakernel-8180-vm-linked99-recovery')
ZIP_PATH = ROOT / 'original-artifact.zip'
PREFIX = '__w/_temp/heptakernel-vm-stat-account-linked99-graph/'
GRAPH = PREFIX + 'run/graph/'
EXPECTED_ZIP = {'bytes': 51183262, 'sha256': '153256ee952c3ccd46372f8b9075a0281908e4d388ef47386bfc18941f4564ed'}
MAX_MEMBER = 64 * 1024 * 1024
MAX_DECLARED = 128 * 1024 * 1024

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()}

def safe_name(name):
    p = PurePosixPath(name)
    need(isinstance(name, str) and name and name.isascii(), 'ASCII member name')
    need(not p.is_absolute() and name == p.as_posix() and '\\' not in name and ':' not in name, 'canonical relative member')
    need(all(part not in ('', '.', '..') for part in name.split('/')), 'ordinary path components')
    need(not any(ord(ch) < 32 or ord(ch) == 127 for ch in name), 'no control characters')
    return p

def chosen_target(name):
    if name.startswith(GRAPH):
        return ROOT / 'original-graph' / safe_name(name[len(GRAPH):])
    if name in {PREFIX + 'evidence.tar.gz', PREFIX + 'archive-manifest.json', PREFIX + 'export-failure.json'}:
        return ROOT / 'original-packet' / name.removeprefix(PREFIX)
    return None

def main():
    need(not (ROOT / 'original-graph').exists(), 'fresh graph destination')
    with ZIP_PATH.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    need(ZIP_PATH.stat().st_size == EXPECTED_ZIP['bytes'] and digest == EXPECTED_ZIP['sha256'], 'whole original ZIP identity')
    rows = []
    selected = []
    with zipfile.ZipFile(ZIP_PATH) as z:
        entries = z.infolist()
        need(len(entries) == 805, 'all805 original uploaded entries')
        need(len({e.filename for e in entries}) == len(entries), 'no duplicate names')
        declared = sum(e.file_size for e in entries)
        need(declared == 114730389 and declared <= MAX_DECLARED, 'complete observed declared payload bound')
        for e in entries:
            safe_name(e.filename)
            mode = e.external_attr >> 16
            need(not e.is_dir() and stat.S_IFMT(mode) == stat.S_IFREG, 'regular ZIP member')
            need(not e.flag_bits & 1, 'unencrypted ZIP member')
            need(0 <= e.file_size <= MAX_MEMBER and 0 <= e.compress_size <= ZIP_PATH.stat().st_size, 'member bounds')
            target = chosen_target(e.filename)
            out = None
            if target is not None:
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                out = target.open('xb')
                os.chmod(target, stat.S_IMODE(mode))
            sha256 = hashlib.sha256()
            git = hashlib.sha1(b'blob ' + str(e.file_size).encode('ascii') + b'\0')
            count = 0
            try:
                with z.open(e) as stream:
                    while True:
                        b = stream.read(1024 * 1024)
                        if not b:
                            break
                        count += len(b)
                        need(count <= e.file_size, 'decoded member bound')
                        sha256.update(b)
                        git.update(b)
                        if out is not None:
                            out.write(b)
            finally:
                if out is not None:
                    out.close()
            need(count == e.file_size, 'complete member length and ZIP CRC checked')
            row = {'path': e.filename, 'bytes': count, 'sha256': sha256.hexdigest(), 'git_blob': git.hexdigest(),
                   'mode': stat.S_IMODE(mode), 'ZIP_CRC32': e.CRC, 'compressed_bytes': e.compress_size}
            rows.append(row)
            if target is not None:
                got = identity(target.read_bytes())
                need(got == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}, 'saved selected member full readback')
                need(stat.S_IMODE(target.stat().st_mode) == row['mode'], 'saved selected member mode')
                selected.append({'original_path': e.filename, 'local_path': str(target.relative_to(ROOT)), **got, 'mode': row['mode']})
    graph = [r for r in selected if r['local_path'].startswith('original-graph/')]
    need(len(graph) == 159, 'complete original159 graph')
    image = next(r for r in graph if r['local_path'] == 'original-graph/analysis.elf')
    need(image['git_blob'] == 'b8540fb25aa8c9e55f21b937f87ad071447a2e28' and image['bytes'] == 2613680
         and image['sha256'] == '6042c1608fcd28adf42540fe6beea867c477bf0b4206d549d66ec54b0fdc9b35', 'original logged linked image')
    failed = json.loads((ROOT / 'original-packet/export-failure.json').read_bytes())
    need(failed['status'] == 'FAIL' and failed['raw_original_graph_result_verified'] is True, 'original failure preserved')
    need(failed['schema'] == 'heptakernel.vm-stat-account-linked99-artifact-only-ci-export-failure.v1', 'original failure schema')
    report = {'schema': 'heptakernel.linked99-original-ZIP-complete-byte-custody.v1',
              'status': 'COMPLETE_ORIGINAL_ZIP_BYTES_PASS_PARENT_CI_FAILURE_RETAINED',
              'artifact_id': 17179078862, 'run_id': 50187173430, 'job_id': 154774827867,
              'source_head': 'c9b51333296657d1e50afba03c9ca5eca6bd366f', 'ZIP': EXPECTED_ZIP,
              'original_CI_conclusion': 'failure', 'original_failure': identity((ROOT / 'original-packet/export-failure.json').read_bytes()),
              'member_count': len(rows), 'complete_member_payload_bytes': declared,
              'every_member_name_type_length_CRC_and_whole_SHA256_and_Git_identity_checked': True,
              'members': rows, 'saved_selected_members': selected, 'original_graph_files': len(graph),
              'graph_report': identity((ROOT / 'original-graph/report.json').read_bytes()), 'original_image': image,
              'archived_candidate_code_executed': False, 'compiler_invocations': 0, 'linker_invocations': 0,
              'Inspector_invocations': 0, 'Analyzer_invocations': 0, 'native_subject_entries': 0,
              'independent_ELF_image_review': None, 'runtime_activation': False, 'full_linux_acceptance': 'HOLD',
              'scope': 'Complete original ZIP custody and selected exact data restoration only. The original failed CI is unchanged.'}
    (ROOT / 'complete-zip-custody.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('status', 'member_count', 'complete_member_payload_bytes', 'original_graph_files', 'graph_report', 'original_image')}))

if __name__ == '__main__':
    main()
