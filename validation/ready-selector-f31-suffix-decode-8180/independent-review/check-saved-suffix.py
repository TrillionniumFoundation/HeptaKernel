# SPDX-License-Identifier: MIT
"""New saved-data review only: no decoder, proof, imported project code or target."""
import hashlib
import json
import os
from pathlib import Path

ROOT = Path('/tmp/heptakernel-8180-f31-composition-independent-l-01')
AUTHOR = Path('/tmp/heptakernel-8180-f31-suffix-decode-k-01')

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(('blob ' + str(len(raw)) + '\0').encode() + raw).hexdigest()}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def read(path, blob):
    raw = path.read_bytes()
    require(identity(raw)['git_blob'] == blob, 'complete immutable identity: ' + str(path))
    return raw

def triple(row):
    return {key: row[key] for key in ('bytes', 'sha256', 'git_blob')}

def main():
    paths = {
        'source': (ROOT/'review-inputs/suffix-source.py.txt', '6a521ac96722ef354d09f2fbe154b505fe611ce3'),
        'record': (ROOT/'review-inputs/suffix-original-executions.json', 'b216d093c0a86939fa5bb07ceb98f3036660146b'),
        'ready': (ROOT/'review-inputs/suffix-author-READY.json', '489a2da3da52c9a8ff12fe117bcc67edf5d158fa'),
        'report': (AUTHOR/'data-01/suffix-decoded-report.json', '56d4f79be95acf4f6a8b1be56f6cf7e5b6260ba8'),
        'object': (AUTHOR/'inputs/stack-object.data', 'ee8035b0ebab314f02a2bfa7f262f80721dd24bd'),
        'prefix': (AUTHOR/'inputs/prefix-decoded-report.json', '9539d9afa5e2c395fa8d4f2f7863892bdcb3f520'),
        'stdout': (AUTHOR/'data-01.stdout', '6d8c4a44f983db3f4ba3ae02c19a29cd083fc84c'),
        'stderr': (AUTHOR/'data-01.stderr', 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391'),
    }
    raw = {role: read(path, blob) for role, (path, blob) in paths.items()}
    doc = {role: json.loads(raw[role]) for role in ('record', 'ready', 'report', 'prefix')}
    r, record, ready = doc['report'], doc['record'], doc['ready']
    require(record['schema'] == 'heptakernel.ready-selector-f31-suffix-original-executions.v1', 'original record schema')
    require(len(record['actual_attempts']) == 1, 'one preserved original decoder attempt')
    actual = record['actual_attempts'][0]
    require(actual['original_terminal']['chunk_id'] == 'b407b9' and actual['original_terminal']['exit_code'] == 0, 'original author terminal')
    require(actual['actual_decoder_invocations'] == 1 and actual['old_decoder_invocations'] == 0 and actual['target_invocations'] == 0, 'original invocation scope')
    require(actual['failure_marker_observed'] is False and actual['observed_output_directory_entries'] == ['suffix-decoded-report.json'], 'saved original output inventory, not a new filesystem provenance assertion')
    for role in ('report', 'stdout', 'stderr'):
        require(triple(actual['outputs'][role]) == identity(raw[role]), 'whole original ' + role)
    require(raw['stdout'].decode() == actual['original_stdout_complete'] and raw['stderr'] == b'', 'complete original streams')
    terminal = json.loads(raw['stdout'])
    require(terminal['report'] == identity(raw['report']) and terminal['postreads_equal'] is True, 'original stdout binding')
    require(ready['report'] == identity(raw['report']) and triple(ready['source']) == identity(raw['source']), 'ready complete source/report')
    require(r['complete_postreads_equal'] is True and r['instruction_count'] == 154, 'record completeness')
    require(r['text_section']['file_offset'] == 64 and r['text_section']['bytes'] == 72470, 'fixed text bounds')
    text = raw['object'][64:64+72470]
    require(identity(text) == triple(r['text_section']), 'complete saved text identity')
    rows = r['instructions']
    require(len(rows) == 154, 'all 154 saved rich rows')
    cursor = 57743
    for row in rows:
        b = bytes.fromhex(row['raw_hex'])
        require(row['text_offset'] == cursor and 1 <= len(b) <= 15, 'contiguous bounded raw row')
        require(row['size'] == len(b) and row['next_offset'] == cursor + len(b), 'independent raw length/extent')
        require(text[cursor:cursor+len(b)] == b, 'current object whole raw row')
        cursor += len(b)
    require(cursor == 58697 and identity(text[57743:58697]) == r['interval']['identity'], 'entire 954-byte suffix')
    prefix = [x for x in doc['prefix']['instructions'] if x['prefix'] == 'f31']
    require(len(prefix) == 177 and prefix[-1]['text_offset'] == 57738, 'complete original saved prefix')
    both = prefix + rows
    require(b''.join(bytes.fromhex(x['raw_hex']) for x in both) == text[56698:58697], 'all 331 saved raw rows cover complete current function')
    require(identity(text[56698:58697]) == r['saved_prefix_join']['complete_function_raw_identity'], 'complete saved function identity')
    special = [x for x in rows if x['mnemonic'] == 'or']
    require(len(special) == 1 and special[0]['text_offset'] == 58549 and special[0]['raw_hex'] == '4809c8', 'sole exact OR')
    require([(x['name'], x['width'], x['access']) for x in special[0]['operands']] == [('rax',64,'read_write'),('rcx',64,'read')], 'OR operand width/direction')
    f = special[0]['flags']
    require(f['constant'] == {'CF':0,'OF':0} and f['defined'] == ['PF','ZF','SF'] and f['undefined'] == ['AF'] and f['read'] == [] and f['preserved'] == [], 'OR logical flags')
    require([x['text_offset'] for x in rows if x['mnemonic'] == 'ret'] == [58656,58696], 'two explicit RETs')
    require([x['text_offset'] for x in rows if x['mnemonic'] == 'ud2'] == [58476], 'explicit UD2')
    require(len(r['graph']['edges']) == r['graph']['edge_count'] == 158, 'complete saved graph count')
    require([(x['predecessor_offset'],x['entry_offset']) for x in r['graph']['incoming_entries']] == [(57677,58657),(57738,57743)], 'two saved incoming interfaces')
    require(r['data_controls']['total_rejections'] == 160 and len(r['data_controls']['truncated_instruction_rejections']) == 154 and len(r['data_controls']['restricted_profile_and_boundary_rejections']) == 6, 'original controls retained only, not invoked')
    for role, (path, _) in paths.items():
        require(path.read_bytes() == raw[role], 'complete review input postread ' + role)
    result = {
        'schema':'heptakernel.f31-suffix-independent-saved-data-review.v1',
        'status':'COMPLETE_SAVED_BYTES_AND_ORIGINAL_TERMINAL_BINDING_PASS',
        'method':identity(Path(__file__).read_bytes()),
        'inputs':{role:identity(b) for role,b in raw.items()},
        'original_author_terminal':actual['original_terminal'],
        'reviewed_suffix_rows':154, 'reviewed_suffix_bytes':954,
        'saved_prefix_rows_joined':177, 'complete_function_bytes':1999,
        'saved_graph_edges':158, 'explicit_OR':58549, 'returns':[58656,58696], 'traps':[58476],
        'all_eight_inputs_postread_equal':True,
        'scope':{'source_function_calls':0,'decoder_calls':0,'author_proof_calls':0,'compiler_calls':0,'target_calls':0,'guest_boots':0},
        'limits':['Saved original terminal and inventory are bound as evidence; this review did not observe the author process itself.', 'The 160 author controls were not repeated.', 'Raw-byte coverage and narrow OR annotations are checked; no new CPU or full caller semantic proof follows.']
    }
    out = (json.dumps(result,indent=2)+'\n').encode()
    fd = os.open(ROOT/'suffix-saved-data-result.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(out)
    require((ROOT/'suffix-saved-data-result.json').read_bytes() == out, 'review result complete readback')
    print(json.dumps({'status':result['status'],'result':identity(out),'method':result['method'],'suffix_rows':154,'full_rows':331,'author_producer_calls':0},sort_keys=True))

if __name__ == '__main__':
    main()
