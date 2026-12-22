#!/usr/bin/env python3
"""Independently inspect the source-only packet; execute no candidate author/test/HIA."""
import ast
import hashlib
import json
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PACKET = ROOT.parent / 'publish-ai395-r1'

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob_sha': hashlib.sha1(b'blob ' + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()}

def blocks(raw):
    text = raw.decode()
    starts = list(re.finditer(r'(?m)^fn ([A-Za-z_][A-Za-z0-9_]*)\(', text))
    assert starts and len({m[1] for m in starts}) == len(starts)
    result = []
    for i, match in enumerate(starts):
        body = text[match.start():starts[i + 1].start() if i + 1 < len(starts) else len(text)]
        assert len(re.findall(r'(?m)^end$', body)) == 1 and body.rstrip('\n').endswith('\nend')
        result.append((match[1], body))
    prefix = text[:starts[0].start()]
    assert (prefix + ''.join(b for _, b in result)).encode() == raw
    return prefix, result

def replace_symbols(text, mapping):
    return re.sub(r'[A-Za-z_][A-Za-z0-9_]*', lambda m: mapping.get(m[0], m[0]), text)

def main():
    archive = (PACKET / 'raw-evidence.tar.xz').read_bytes()
    assert identity(archive) == {'bytes': 145144, 'sha256': 'f62f39dd88fd4408c463bf2cec55a69299cc258f1d652a948bf5a865b51bf34b', 'git_blob_sha': '0aa08ce0a5cd8976766630f91d715025c9dcfd78'}
    with tarfile.open(PACKET / 'raw-evidence.tar.xz', 'r:xz') as tf:
        members = tf.getmembers()
        assert len(members) == 48 and len({m.name for m in members}) == 48
        assert all(m.isfile() and not Path(m.name).is_absolute() and '..' not in Path(m.name).parts for m in members)
        payload = {m.name: tf.extractfile(m).read() for m in members}
        modes = {m.name: m.mode for m in members}
    manifest = json.loads(payload['manifest.json'])
    assert payload['manifest.json'] == (PACKET / 'manifest.json').read_bytes()
    assert set(payload) == set(manifest['members']) | {'manifest.json'}
    assert len(manifest['members']) == manifest['payload_members'] == 47
    assert sum(len(payload[n]) for n in manifest['members']) == manifest['payload_bytes'] == 1038014
    for path, row in manifest['members'].items():
        assert identity(payload[path]) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob_sha')}
        assert modes[path] == row['mode']
        assert (PACKET / 'unpacked' / path).read_bytes() == payload[path]
        assert ((PACKET / 'unpacked' / path).stat().st_mode & 0o7777) == row['mode']
    report = json.loads(payload['evidence/report.json'])
    assert payload['evidence/report.json'] == (PACKET / 'report.json').read_bytes()
    original = report['original_inputs_unchanged']
    binding = json.loads((ROOT / 'input-bindings.json').read_bytes())
    assert set(original) == {r['path'] for r in binding['sources']} and len(original) == 9
    for row in binding['sources']:
        data = payload['repo/' + row['path']]
        got = identity(data)
        assert got['git_blob_sha'] == row['git_blob']
        assert {k: got[k] for k in ('bytes', 'sha256')} == original[row['path']]
    source = payload['repo/tools/author_directory_workspace327.py']
    tree = ast.parse(source)
    node = next(n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'SPECS' for t in n.targets))
    assert isinstance(node.value, ast.Call) and isinstance(node.value.args[0], ast.Constant)
    specs = json.loads(node.value.args[0].value)
    inverse_rows = []
    total_functions = total_edits = edited_functions = 0
    for role, spec in specs.items():
        before = payload['repo/' + spec['source']]
        after = payload['repo/' + spec['target']]
        assert identity(before) == spec['original']
        old_prefix, old_blocks = blocks(before)
        new_prefix, new_blocks = blocks(after)
        assert [n for n, _ in old_blocks] == spec['function_names']
        renames = spec['renames']
        assert len(set(renames.values())) == len(renames)
        inverse = {v: k for k, v in renames.items()}
        assert [n for n, _ in new_blocks] == [renames.get(n, n) for n, _ in old_blocks]
        assert replace_symbols(new_prefix, inverse) == old_prefix
        recovered = []
        touched = set()
        for (old_name, old), (_, new) in zip(old_blocks, new_blocks):
            restored = replace_symbols(new, inverse)
            edits = [e for e in spec['edits'] if e['function'] == old_name]
            for edit in edits:
                assert before.decode().splitlines()[edit['original_line'] - 1] == edit['old_line']
                lines = restored.splitlines(keepends=True)
                assert lines.count(edit['new_line'] + '\n') == 1
                restored = ''.join(edit['old_line'] + '\n' if line == edit['new_line'] + '\n' else line for line in lines)
                touched.add(old_name)
            assert restored == old, (role, old_name)
            recovered.append(restored)
        assert (replace_symbols(new_prefix, inverse) + ''.join(recovered)).encode() == before
        assert touched == set(spec['edited_functions'])
        abi = json.loads(payload['repo/compatibility/directory-workspace327-' + role + '-abi.json'])
        assert abi['status'] == 'SOURCE_ONLY' and abi['source_identity'] == identity(after)
        assert abi['derivation']['exact_allowed_literal_edits'] == spec['edits']
        assert abi['derivation']['symbol_renames'] == renames
        assert abi['derivation']['complete_inverse']['complete_source_inverse_equal'] is True
        q = abi['qualification']
        assert [q[k] for k in ('actual_hia_compiler_processes', 'actual_native_calls', 'actual_guest_executions')] == [0, 0, 0]
        assert q['default_runtime_integrated'] is False and q['compiler_locks_modified'] is False
        g = abi['geometry']
        assert (g['logical_owner_bytes'] + 4095) // 4096 == g['payload_pages'] == 327
        assert g['logical_owner_bytes'] == 1336192
        assert g['payload_base'] == 0x620000 and g['payload_end'] == 0x767000
        assert g['payload_bytes'] == 327 * 4096 == 1339392
        assert g['reservation_base'] == 0x61f000 and g['reservation_end'] == 0x768000
        assert g['reservation_pages'] == 329 and g['tail_padding_bytes'] == 3200
        assert g['global_payload_words'] == [1568, 1895] and g['global_guard_words'] == [1567, 1895]
        assert g['low_pt_payload'] == [32, 359] and g['low_pt_guards'] == [31, 359]
        assert any('cannot be directly chained' in text for text in abi['remaining_obligations'])
        total_functions += len(old_blocks)
        total_edits += len(spec['edits'])
        edited_functions += len(touched)
        inverse_rows.append({'role': role, 'original': identity(before), 'candidate': identity(after),
                             'functions': len(old_blocks), 'literal_edits': len(spec['edits']),
                             'full_inverse_equal': True})
    assert (total_functions, total_edits, edited_functions) == (73, 22, 14)
    for name in ('author-write', 'inverse-tests'):
        command = json.loads(payload['source-controls-r1/' + name + '.command.json'])
        assert command['returncode'] == 0 and command['timed_out'] is False and command['elapsed_seconds'] > 0
        for stream in ('stdout', 'stderr'):
            data = payload['source-controls-r1/' + name + '.' + stream]
            assert {k: identity(data)[k] for k in ('bytes', 'sha256')} == {k: command[stream][k] for k in ('bytes', 'sha256')}
    stderr = payload['source-controls-r1/inverse-tests.stderr'].decode()
    assert len(re.findall(r'(?m)^test_.* \.\.\. ok$', stderr)) == 16
    assert re.search(r'Ran 16 tests in [0-9.]+s\s+OK\s*$', stderr)
    candidates = json.loads((PACKET / 'candidate-files.json').read_bytes())['files']
    assert len(candidates) == 16
    for row in candidates:
        relative = row['path']
        data = (PACKET / Path(relative).name).read_bytes() if relative.startswith('validation/') else payload['repo/' + relative]
        got = identity(data)
        assert got == {k: row[k] for k in ('bytes', 'sha256', 'git_blob_sha')} and got['git_blob_sha'] == row['sha']
        assert row['mode'] == '100644' and row['type'] == 'blob'
    result = {'schema': 'heptakernel.directory-workspace327-independent-root-review.v1', 'status': 'PASS',
              'archive': identity(archive), 'members': 48, 'payload_files': 47, 'payload_bytes': 1038014,
              'all_member_bytes_modes_and_expanded_copies_equal': True, 'original_git_bound_inputs': 9,
              'candidate_files': 16, 'new_source_files': 11, 'source_tests_originally_passed': 16,
              'source_control_commands_originally_completed': 2,
              'independent_full_function_inverses': total_functions, 'allowed_literal_edits': total_edits,
              'functions_with_literal_edits': edited_functions, 'modules': inverse_rows,
              'geometry': {'payload_base': '0x620000', 'payload_end': '0x767000', 'logical_owner_bytes': 1336192,
                           'payload_pages': 327, 'reservation_pages': 329, 'tail_padding_bytes': 3200},
              'mapping_preserves_loader_aliases_activation_requires_retirement': True,
              'new_candidate_source_test_executions': 0, 'new_hia_compilations': 0,
              'new_native_calls': 0, 'new_guest_executions': 0, 'default_runtime_adoption_claimed': False,
              'input_binding': identity((ROOT / 'input-bindings.json').read_bytes()),
              'reviewer': identity(Path(__file__).read_bytes())}
    encoded = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    (ROOT / 'report.json').write_bytes(encoded)
    print(json.dumps({'status': 'PASS', 'archive_members': 48, 'source_inputs': 9, 'functions': 73,
                      'literal_edits': 22, 'original_source_tests': 16, 'new_subject_executions': 0,
                      'report': identity(encoded)}, sort_keys=True))

if __name__ == '__main__':
    main()
