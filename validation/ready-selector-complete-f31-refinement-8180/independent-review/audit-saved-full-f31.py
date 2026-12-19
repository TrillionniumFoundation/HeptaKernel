# SPDX-License-Identifier: MIT
"""New read-only evidence audit. No author code, decoder, proof or target call."""
import hashlib
import json
import os
from pathlib import Path

ROOT = Path('/tmp/heptakernel-8180-f31-composition-independent-l-01')
AUTHOR = Path('/tmp/heptakernel-8180-full-f31-proof-r-01')
PIN_RESULT = '65e5bfdeeba1a6ced8c4911daa83ca8c6545cc05'
PIN_RECORD = '3a66c9c156aa6b3cfcd15fcbfbc97abaf7af7904'

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(('blob '+str(len(raw))+'\0').encode()+raw).hexdigest()}

def triple(row):
    return {key:row[key] for key in ('bytes','sha256','git_blob')}

def signature(row):
    out = {k:row[k] for k in ('kind','condition','assigned')}
    if row['kind'] == 'goto':
        out.update(target=row['target'],args=row['args'])
    elif row['kind'] == 'ret':
        out['value'] = row['value']
    return out

def main():
    observed = {}
    def read(path, blob):
        path = Path(path)
        require(path.is_absolute() and not path.is_symlink(), 'direct saved regular path')
        raw = path.read_bytes()
        require(len(raw) <= 8*1024*1024 and identity(raw)['git_blob'] == blob, 'whole pin '+str(path))
        observed[str(path)] = raw
        return raw
    result_raw = read(AUTHOR/'data-02/full-f31-proof-result.json', PIN_RESULT)
    record_raw = read(ROOT/'review-inputs/full-f31-original-executions.json', PIN_RECORD)
    r, record = json.loads(result_raw), json.loads(record_raw)
    require(r['schema'] == 'heptakernel.ready-selector-complete-f31-block-relation.v1' and r['status'] == 'CONDITIONAL_FIXED_COMPLETE_F31_REFINEMENT_PASS', 'complete conditional result schema')
    require(record['schema'] == 'heptakernel.complete-f31-refinement-original-executions.v1', 'original execution schema')
    require(len(record['attempts']) == 2, 'failed old version and first revised version retained')
    first, current = record['attempts']
    require(first['ordinal'] == 1 and first['original_terminal']['chunk_id'] == 'e0211c' and first['original_terminal']['exit_code'] == 1 and first['block_transfer_started'] is False, 'prior schema failure remains failed')
    require(current['ordinal'] == 2 and current['new_version_entry_invocations'] == 1 and current['original_initial']['chunk_id'] == 'd7810c' and current['original_initial']['session_id'] == 30491 and current['original_terminal']['chunk_id'] == 'cdb803' and current['original_terminal']['exit_code'] == 0, 'unique original revised observation')
    require(current['checker']['git_blob'] == '67586fcfbdeccd764d5949a23d3ca8f50bf7aeaf' and current['observer']['git_blob'] == '4663342ca6c8c91605b0bfb1aa286d6e3d8253b5', 'exact revised sources')
    require(triple(current['result']) == identity(result_raw), 'original whole result identity')
    for attempt in (first,current):
        for field in ('stdout','stderr'):
            d = attempt[field]
            b = read(AUTHOR/d['path'], d['git_blob'])
            require(identity(b) == triple(d), 'original stream identity')
        for field in ('checker','observer'):
            d = attempt[field]
            b = read(AUTHOR/d.get('path', d.get('name')), d['git_blob'])
            require(identity(b) == triple(d), 'original source identity')
    failure = read(AUTHOR/first['failure']['path'],first['failure']['git_blob'])
    require(failure == observed[str(AUTHOR/first['stderr']['path'])] and json.loads(failure)['error'] == 'same f31 caller/callee binding', 'complete original diagnostic retained')
    require(observed[str(AUTHOR/current['stderr']['path'])] == b'', 'current stderr empty')
    stdout = json.loads(observed[str(AUTHOR/current['stdout']['path'])])
    require(stdout['output'] == identity(result_raw) and stdout['status'] == r['status'] and stdout['complete_postreads_equal'] is True and stdout['target_execution'] == 0, 'complete original stdout binding')
    require(sorted(p.name for p in (AUTHOR/'data-02').iterdir()) == ['full-f31-proof-result.json'], 'no current failure marker')
    inputs = r['observer']['inputs']
    require(len(inputs) == 22, 'all 21 fixed inputs plus observer source')
    input_raw = {}
    for role, row in inputs.items():
        require(row['complete_postread_equal'] is True and Path(row['path']).is_relative_to(AUTHOR), 'fixed saved input receipt '+role)
        b = read(row['path'],row['git_blob'])
        require(identity(b) == triple(row), 'whole original input '+role)
        input_raw[role] = b
    require(inputs['checker']['git_blob'] == current['checker']['git_blob'] and inputs['self']['git_blob'] == current['observer']['git_blob'], 'current actual source relation')
    prefix, suffix = json.loads(input_raw['prefix']), json.loads(input_raw['suffix'])
    rows = [x for x in prefix['instructions'] if x['prefix'] == 'f31'] + suffix['instructions']
    text = input_raw['object'][64:64+72470]
    require(len(rows) == 331 and b''.join(bytes.fromhex(x['raw_hex']) for x in rows) == text[56698:58697], 'all 331 actual caller raw rows')
    require(r['instruction_count'] == 331 and r['bytes'] == 1999 and r['HIA_blocks'] == 6, 'complete function inventory')
    by_pc = {x['text_offset']:x for x in rows}
    block_names = ['start','choose','nopeer','comparepick','yes','invalid']
    require([x['name'] for x in r['blocks']] == block_names, 'all six blocks')
    instructions = [x['offset'] for x in r['entry']['trace']]
    pair_count = assigned_count = edge_values = 0
    trace_flags = []
    calls = []
    for block in r['blocks']:
        instructions.extend(block['instruction_offsets'])
        sp, mp, matches = block['source_paths'],block['machine_paths'],block['all_matches']
        require(len(sp) == len(mp) == len(matches), 'all local source and machine paths represented')
        require({x['source_path'] for x in matches} == set(range(len(sp))) and {x['machine_path'] for x in matches} == set(range(len(mp))), 'complete bijective local pairing')
        for match in matches:
            source, machine = sp[match['source_path']],mp[match['machine_path']]
            require(signature(source) == signature(machine), 'whole saved assignment/predicate/phi/result signature')
            pair_count += 1
            assigned_count += len(source['assigned'])
            edge_values += len(source.get('args',[]))
        for path_index, p in enumerate(mp):
            for t in p['trace']:
                raw = by_pc[t['offset']]
                normal_op = {'movabs':'mov','movzbl':'movzx','setb':'setcc','setbe':'setcc','sete':'setcc','setne':'setcc','jb':'jcc','je':'jcc'}.get(raw['mnemonic'],raw['mnemonic'])
                require(t['end'] == raw['next_offset'] and t['op'] == normal_op, 'saved trace tied to exact decoded instruction')
                for flag in t['flags_read']:
                    trace_flags.append({'function':'f31','block':block['name'],'path':path_index,'instruction':t['offset'],'flag':flag['flag'],'writer':flag['writer'],'value':flag['value']})
            if p['kind'] == 'ret':
                require([x['op'] for x in p['trace'][-2:]] == ['leave','ret'], 'actual epilogue boundary')
                require(p['value']['k'] == 'const' and p['value']['v'] in ('0','65'), 'literal caller result')
                require(sum(x['address']['region'] == 'output' for x in p['writes']) == 1, 'single external result write')
            if p['kind'] == 'trap':
                require(p['trace'][-1]['op'] == 'ud2', 'explicit exception boundary')
            calls.extend(p['callee_uses'])
    require(sorted(instructions) == sorted(by_pc) and len(instructions) == len(set(instructions)) == 331, 'complete disjoint instruction partition')
    require(pair_count == 17 and assigned_count == 177, 'complete local correspondence counts')
    require(trace_flags == r['flags_read_relations'] and len(trace_flags) == 66, 'all actual per-path flag read records')
    require(len(calls) == 2, 'same CALL represented on both choose local paths')
    for c in calls:
        require(c['offset'] == 57738 and c['target'] == 70373 and c['result'] == {'k':'call_f38','a':c['args'],'b':64}, 'exact symbolic helper term with full u64 result')
        require(c['contract']['cleared_registers'] == ['rax','rcx','rdx','rdi','rsi'] and c['contract']['cleared_flags'] == ['CF','ZF'] and c['contract']['result_written_only_to'] == {'k':'ptr','region':'frame','offset':-1072}, 'call clobber and output contract')
    def edge_key(x):
        return (x['from'],'return' if x['to'] == 'return_to_caller' else x['to'])
    raw_edges = next(x for x in prefix['graph']['prefixes'] if x['name'] == 'f31')['edges'] + suffix['graph']['edges']
    actual_edges = r['complete_CFG_edges']
    require(len(raw_edges) == len(actual_edges) == len({edge_key(x) for x in actual_edges}) == 343 and {edge_key(x) for x in raw_edges} == {edge_key(x) for x in actual_edges}, 'all 343 exact saved CFG edges')
    contract = r['callee_contract']
    require(contract['prior_helper_result'] == '3936f807a7b4217057fb47cd8006eef3a29215f6' and contract['prior_helper_terminal'] == '16cc19' and contract['prior_callsite_result'] == 'e37934c7f9205f8322307a1d0319294975a1342c' and contract['prior_callsite_terminal'] == '9451be', 'exact preexisting conditional contracts')
    fp = contract['footprint']
    require(fp['complete_helper_activation'] == [-3792,-1584] and fp['complete_caller_and_child_activation'] == [-3792,16], 'complete child and incoming control footprint')
    require(fp['argument_cells'] == [[-1584,-1576],[-1568,-1560],[-1552,-1544]] and fp['result_cell'] == [-1072,-1064], 'actual ABI cells')
    require(r['complete_activation_memory']['covered_span'] == [-3792,16] and r['complete_activation_memory']['caller_incoming_return'] == [8,16], 'read-only incoming RET is included')
    paths = r['entry_relation']['entry_to_terminal_paths']
    require(len(paths) == 9 and sum(x['kind'] == 'ret' for x in paths) == 7 and sum(x['kind'] == 'trap' for x in paths) == 2, 'saved conservative terminal inventory')
    require(len(r['entry_relation']['constant_excluded_paths']) == 7, 'only recorded excluded routes')
    expression_nodes = 0
    def inspect_expression(x):
        nonlocal expression_nodes
        expression_nodes += 1
        require(isinstance(x,dict) and 'k' in x and x['k'] not in ('ptr','unknown_reg','unobserved_flag'), 'no unknown in entry value expression')
        if x['k'] == 'var':
            require(x['name'] in ('f31.entry.packed','f31.entry.before') and x['b'] == 64, 'only original entry values remain')
        elif x['k'] == 'const':
            require(isinstance(x['v'],str) and x['v'].isdigit() and 0 <= int(x['v']) < 2**64 and x['b'] == int(x['v']).bit_length(), 'exact normalized constant text')
        else:
            require(isinstance(x.get('a'),list), 'complete expression children')
            for child in x['a']:
                inspect_expression(child)
            if x['k'] == 'call_f38':
                require(len(x['a']) == 3 and x['b'] == 64, 'unstrengthened helper output expression')
    for p in paths:
        require(p['route'][0] == 'start' and len(p['route']) == len(set(p['route'])) and [x['block'] for x in p['relations']] == p['route'], 'complete acyclic entry route')
        require(p['source_and_machine_equal'] is True and len(p['callee_uses']) <= 1, 'conditional saved correspondence')
        for x in p['condition']:
            inspect_expression(x)
        for rel in p['relations']:
            for x in rel['instantiated_assignments']:
                inspect_expression(x['value'])
        if p['kind'] == 'ret':
            require(p['source_value'] == p['machine_result_qword'] and p['source_value']['v'] in ('0','65') and p['original_RBP_RSP_and_return_address_restored'] is True, 'whole saved return relation')
        else:
            require(p['exception_handler_effects_outside_model'] is True and p['machine_trap_offset'] in by_pc and by_pc[p['machine_trap_offset']]['mnemonic'] == 'ud2', 'conservative trap boundary only')
    require(r['all_traps_unreachable_claimed'] is False and r['selector_result_not_narrowed_below_u64'] is True and all(v == 0 for v in r['scope'].values()), 'no expanded runtime qualification')
    require(len(r['semantic_negative_controls']) == 3 and all(x['status'] == 'REFUSED' for x in r['semantic_negative_controls']), 'original negative controls retained, not repeated')
    require(r['observer']['complete_postreads_equal'] is True and r['observer']['complete_decoded_CFG_edges_joined'] is True and r['observer']['all_whole_inputs_and_used_instruction_bytes_bound'] is True, 'original observer completion assertions')
    for filename, raw in observed.items():
        require(Path(filename).read_bytes() == raw, 'independent whole postread '+filename)
    out = {
        'schema':'heptakernel.complete-f31-independent-saved-data-review.v1',
        'status':'COMPLETE_CURRENT_RESULT_AND_ORIGINAL_CUSTODY_RELATIONS_PASS',
        'method':identity(Path(__file__).read_bytes()),
        'original_result':identity(result_raw),'original_record':identity(record_raw),
        'author_current_terminal':current['original_terminal'],'author_prior_failure_terminal':first['original_terminal'],
        'inputs':{role:triple(row) for role,row in inputs.items()},
        'all_22_original_inputs_independently_read_and_postread':True,
        'complete_local_pairs':pair_count,'assigned_expressions':assigned_count,'outgoing_phi_values':edge_values,
        'instructions':331,'bytes':1999,'blocks':6,'CFG_edges':343,'per_path_flag_reads':len(trace_flags),
        'entry_terminal_routes':9,'normal_return_routes':7,'conservative_trap_routes':2,'excluded_routes':7,
        'entry_expression_nodes_inspected_without_evaluation':expression_nodes,
        'helper_result_range_assumed':['0','18446744073709551615'],
        'child_activation':[-3792,-1584],'complete_activation':[-3792,16],
        'all_observed_files_postread_equal':True,'observed_file_count':len(observed),
        'scope':{'author_proof_calls':0,'author_decoder_calls':0,'arithmetic_reevaluation':0,'flag_fixed_point_reruns':0,'compiler_calls':0,'target_execution':0,'guest_boots':0,'refs_written':0},
        'limits':['Compares complete saved expressions and custody; no author transfer or arithmetic proof is rerun.', 'Both retained trap routes are conservative symbolic paths, not a claim of two feasible input trap classes.', 'Original successful terminal is bound as a saved record; runtime premises remain assumptions.']
    }
    data=(json.dumps(out,indent=2)+'\n').encode()
    fd=os.open(ROOT/'full-f31-saved-data-result.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(data)
    require((ROOT/'full-f31-saved-data-result.json').read_bytes() == data, 'complete independent result readback')
    print(json.dumps({'status':out['status'],'result':identity(data),'method':out['method'],'pairs':pair_count,'assignments':assigned_count,'instructions':331,'edges':343,'author_proof_calls':0},sort_keys=True))

if __name__ == '__main__':
    main()
