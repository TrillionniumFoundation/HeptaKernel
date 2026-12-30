#!/usr/bin/env python3
"""Add the published CRC16 component to the existing CRC public Make group."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path('/tmp/heptakernel-0095-review')
PREP = Path(__file__).resolve().parent
QUAL = 'validation/native-linux-crc16-v1-20261230'
ENTRY = 'validation/native-linux-crc16-entry-v1-20261230'


def identity(path):
    raw = path.read_bytes()
    return dict(path=str(path.relative_to(ROOT)), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--component-commit', required=True)
    parser.add_argument('--expected-parent', required=True)
    args = parser.parse_args()
    for sha in (args.component_commit, args.expected_parent):
        assert len(sha) == 40 and all(c in '0123456789abcdef' for c in sha)
    assert git('rev-parse', 'HEAD').decode().strip() == args.expected_parent
    subprocess.run(['git', 'merge-base', '--is-ancestor', args.component_commit, 'HEAD'], cwd=ROOT, check=True)
    paths = ['Makefile', 'README.md', 'compatibility/coverage.json', 'tools/linux_crc_native_v1.mk', 'docs/native-linux-crc-make-v1.md']
    assert git('status', '--porcelain', '--', *paths) == b''
    for name in ('root-review.json', 'receipt.json', 'independent-readback.json'):
        assert git('show', args.component_commit + ':' + QUAL + '/' + name) == (ROOT / QUAL / name).read_bytes()
    assert json.loads((ROOT / QUAL / 'root-review.json').read_bytes())['status'] == 'PASS'
    assert json.loads((ROOT / QUAL / 'independent-readback.json').read_bytes())['status'] == 'PASS'
    qualified = json.loads((ROOT / QUAL / 'receipt.json').read_bytes())
    assert qualified['status'] == 'NATIVE_AND_AUDITED_REPLAY_PASS'
    assert qualified['hia_attempts'] == 4915 and qualified['original_c_attempts'] == 4534
    assert qualified['export_stack_proofs'] == 10 and qualified['maximum_export_stack_bytes'] == 8896
    assert qualified['deliberately_incorrect_hia_calls'] == 9
    assert qualified['replay_execution_audit']['static_decoder_subprocess_attempts'] == 30
    root_make = (ROOT / 'Makefile').read_bytes()
    assert root_make.count(b'include tools/linux_crc_native_v1.mk\n') == 1
    defaults = re.findall(r'^all: (production-kernel(?:-v2)?)$', root_make.decode(), re.M)
    assert len(defaults) == 1
    default_objects = 104 if defaults[0].endswith('-v2') else 102
    fragment = ROOT / 'tools/linux_crc_native_v1.mk'
    assert fragment.read_bytes() == (PREP / 'templates/linux_crc_native_v1.mk').read_bytes()
    assert (ROOT / 'docs/native-linux-crc-make-v1.md').read_bytes() == (PREP / 'templates/native-linux-crc-make-v1.md').read_bytes()
    assert (ROOT / 'validation/native-linux-crc8-entry-v1-20261230/source-review.json').is_file()
    entry = ROOT / ENTRY
    assert not entry.exists()
    before = {name:identity(ROOT / name) for name in paths}
    updates = {fragment:(PREP / 'linux_crc_native_v1.mk').read_text(),
               ROOT / 'docs/native-linux-crc-make-v1.md':(PREP / 'native-linux-crc-make-v1.md').read_text()}
    original_readme = (ROOT / 'README.md').read_text()
    lines = original_readme.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.startswith('| [CRC8 byte tables and checksums]')]
    assert len(matches) == 1 and not any(line.startswith('| [CRC16 readonly checksums]') for line in lines)
    description = ('4,915 native HIA calls and 4,534 original C calls preserve one readonly byte owner, '
        'real unsigned-short returns, full-width metadata and separately carried actual checksum results. '
        'All nine incorrect native subjects are detected; 10 export stack proofs pass, maximum 8,896 bytes. '
        'Audited saved replay passes.')
    row = '| [CRC16 readonly checksums](docs/native-linux-crc16-v1-qualification.md) | ' + description + ' | [Complete batch](' + QUAL + '/README.md) |\n'
    lines.insert(matches[0] + 1, row)
    old_paragraph = ('The [CRC Make entry](docs/native-linux-crc-make-v1.md) exposes the complete\n'
        '`qualify-linux-crc8-v1` and `replay-linux-crc8-v1` commands. The\n'
        '[entry evidence](validation/native-linux-crc8-entry-v1-20261230/README.md) records root/fragment routes and\n'
        'actual saved replay of the original CRC8 byte-owner campaign.\n\n')
    new_paragraph = ('The [CRC Make entry](docs/native-linux-crc-make-v1.md) exposes the complete\n'
        '`qualify-linux-crc8-v1` and `qualify-linux-crc16-v1` campaigns, plus\n'
        '`replay-linux-crc8-v1` and `replay-linux-crc16-v1` for saved observations.\n'
        'The [CRC8](validation/native-linux-crc8-entry-v1-20261230/README.md) and\n'
        '[CRC16](' + ENTRY + '/README.md) entry evidence records root/fragment routes\n'
        'and actual saved replay of each original campaign.\n\n')
    readme = ''.join(lines)
    assert readme.count(old_paragraph) == 1
    readme = readme.replace(old_paragraph, new_paragraph, 1)
    assert readme.replace(row, '', 1).replace(new_paragraph, old_paragraph, 1) == original_readme
    updates[ROOT / 'README.md'] = readme
    original = json.loads((ROOT / 'compatibility/coverage.json').read_bytes())
    coverage = copy.deepcopy(original)
    evidence = [{k:v for k, v in identity(ROOT / QUAL / name).items() if k != 'bytes'} for name in ('receipt.json', 'root-review.json')]
    coverage['progress_checkpoints'].append(dict(commit=args.component_commit, evidence=evidence,
        scope=description + ' This qualifies the selected crc16 function and readonly byte-view contract. Other lib/crc leaves, kernel caller integration and whole-Linux acceptance remain open.'))
    family = next(item for item in coverage['source_family_obligations']['lib'] if item['path'] == 'lib/crc')
    before_family = copy.deepcopy(family)
    assert family['status'] == 'IN_PROGRESS' and 'src/linux_crc8_v1.hepta' in family['implementation_paths']
    assert 'src/linux_crc16_v1.hepta' not in family['implementation_paths']
    family['implementation_paths'].append('src/linux_crc16_v1.hepta')
    family['evidence'].append(evidence[0])
    inverse = copy.deepcopy(coverage); inverse['progress_checkpoints'].pop()
    inverse['source_family_obligations']['lib'] = [before_family if item['path'] == 'lib/crc' else item for item in inverse['source_family_obligations']['lib']]
    assert inverse == original
    updates[ROOT / 'compatibility/coverage.json'] = json.dumps(coverage, sort_keys=True, indent=2) + '\n'
    assert git('rev-parse', 'HEAD').decode().strip() == args.expected_parent
    assert {name:identity(ROOT / name) for name in paths} == before
    for path, text in updates.items(): path.write_text(text)
    assert (ROOT / 'Makefile').read_bytes() == root_make
    entry.mkdir(parents=True)
    (entry / 'check-entry.py').write_bytes((PREP / 'check-entry.py').read_bytes())
    result = dict(status='ENTRY_SOURCE_INSTALLED_PENDING_ACTUAL_REPLAY', component_commit=args.component_commit,
        parent=args.expected_parent, source_files_before=before, source_files_after={name:identity(ROOT / name) for name in paths},
        root_makefile=before['Makefile'], default_target=defaults[0], default_runtime_objects=default_objects,
        readme_change=dict(row=row, old_paragraph=old_paragraph, new_paragraph=new_paragraph),
        coverage_before=len(original['progress_checkpoints']), coverage_after=len(coverage['progress_checkpoints']),
        source_family_before=before_family, qualification_source_changes=False, new_targets=0, new_compilers=0)
    (PREP / 'installation.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__': main()
