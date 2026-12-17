#!/usr/bin/env python3
"""Read-only byte, AST and finite CFG/type/loan audit; no project execution."""
from pathlib import Path
from collections import Counter
import ast
import hashlib
import json
import re

BASE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
WORK = BASE / 'brk-mlock-admission-source-work'
OUT = BASE / 'brk-mlock-composed-independent-review'
ENTRY = 'native_disk_init_brk_mlock_syscall'
VIEW = {'readbuf', 'mutbuf'}
RANGES = {'pool': (40960, 12288, 'readbuf'), 'claim': (53312, 12288, 'readbuf'),
          'context': (0, 40960, 'mutbuf')}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def pairs(text):
    return [tuple(x.split(':')) for x in text.split(',')] if text else []


def functions(raw):
    text = raw.decode('ascii')
    matches = list(re.finditer(r'^fn (\w+)\([^\n]*\n.*?^end\n', text, re.M | re.S))
    result = {m[1]: m[0] for m in matches}
    need(len(result) == len(matches) and ''.join(result.values()) == text[text.index('fn '):],
         'complete unique function partition')
    return text[:text.index('fn ')], result


def blocks(text):
    head, rest = text.split('\n', 1)
    need(rest.endswith('end\n'), 'end marker')
    matches = list(re.finditer(r'^block (\w+)\(([^\n]*)\)\n((?:(?!block ).*\n)*)', rest[:-4], re.M))
    result = {}
    need(''.join(m[0] for m in matches) == rest[:-4], 'complete block partition')
    for m in matches:
        lines = m[3].splitlines()
        need(m[1] not in result and lines, 'unique block')
        result[m[1]] = {'head': f'block {m[1]}({m[2]})', 'params': pairs(m[2]),
                        'body': lines[:-1], 'term': lines[-1], 'raw': m[0]}
    return head, result


def instruction(line):
    m = re.fullmatch(r'  (?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^()]*)\)(?: (\{.*\}))?', line)
    need(m is not None, 'instruction syntax: ' + line)
    return m[1], m[2], m[4], m[5].split(',') if m[5] else [], json.loads(m[6]) if m[6] else {}


def terminator(line):
    if m := re.fullmatch(r'  ret\((\w+)\)', line):
        return 'ret', m[1], []
    if m := re.fullmatch(r'  jump (\w+)\(([^()]*)\)', line):
        return 'jump', None, [(m[1], m[2].split(',') if m[2] else [])]
    m = re.fullmatch(r'  branch (\w+) (\w+)\(([^()]*)\) (\w+)\(([^()]*)\)', line)
    need(m is not None, 'terminator syntax')
    return 'branch', m[1], [(m[2], m[3].split(',') if m[3] else []),
                            (m[4], m[5].split(',') if m[5] else [])]


def unprefix(text, prefix):
    return re.sub(r'\b' + re.escape(prefix) + r'(\w+)\b', lambda m: m[1], text)


def signature_map(text):
    result = {}
    for line in text.splitlines():
        m = re.fullmatch(r'(fn|import) (\w+)\(([^()]*)\) -> \((\w+)\) effects\(([^()]*)\)(?: entry\((\w+)\))?', line)
        if m:
            args = [t for _, t in pairs(m[3])] if ':' in m[3] else m[3].split(',') if m[3] else []
            need(m[2] not in result, 'duplicate signature')
            result[m[2]] = {'kind': m[1], 'params': args, 'result': m[4],
                             'effects': m[5].split(',') if m[5] else [], 'entry': m[6]}
    return result


def audit_entry(rows, signatures):
    all_values, result = set(), []
    for name, block in rows.items():
        types = dict(block['params'])
        need(len(types) == len(block['params']), 'block parameter duplicates')
        for var in types:
            need(var not in all_values, 'globally repeated parameter')
            all_values.add(var)
        views = {v: {'root': v, 'parent': None, 'lo': 0,
                     'hi': 65600 if t == 'mutbuf' else 192, 'mutable': t == 'mutbuf'}
                 for v, t in block['params'] if t in VIEW}
        constants, active = {}, set()
        born, ended, calls, peak = [], [], [], 0
        def children(value):
            return {v for v in active if views[v]['parent'] == value}
        def ancestor(left, right):
            cursor = views[right]['parent']
            while cursor is not None:
                if cursor == left:
                    return True
                cursor = views[cursor]['parent']
            return False
        for line in block['body']:
            out, ty, op, args, attrs = instruction(line)
            need(all(a in types for a in args), 'undefined operand in ' + name)
            for a in args:
                need(a not in views or views[a]['parent'] is None or a in active, 'ended view use')
            ts = [types[a] for a in args]
            if out:
                need(out not in all_values, 'duplicate SSA value')
                all_values.add(out)
            if op == 'const':
                need(not args and set(attrs) == {'value'}, 'literal attributes')
                n = attrs['value']
                need((ty == 'bool' and type(n) is bool) or
                     (ty in ('u64', 'usize', 'u32') and type(n) is int
                      and 0 <= n < 2 ** (32 if ty == 'u32' else 64)), 'literal range')
                constants[out] = n
            elif op.startswith('borrow.'):
                need(op in ('borrow.read', 'borrow.mut', 'borrow.read_range', 'borrow.mut_range'), 'borrow opcode')
                parent = args[0]
                need(parent in views and (not op.startswith('borrow.mut') or types[parent] == 'mutbuf'), 'borrow parent')
                mutable = op.startswith('borrow.mut')
                need(ty == ('mutbuf' if mutable else 'readbuf'), 'borrow result type')
                extent = views[parent]['hi'] - views[parent]['lo']
                if op.endswith('_range'):
                    need(ts[1:] == ['usize', 'usize'] and all(a in constants for a in args[1:]), 'literal range operands')
                    lo, size = constants[args[1]], constants[args[2]]
                else:
                    need(len(args) == 1, 'whole borrow arity')
                    lo, size = 0, extent
                need(0 <= lo <= extent and 0 <= size <= extent - lo, 'static subview bound')
                v = {'root': views[parent]['root'], 'parent': parent,
                     'lo': views[parent]['lo'] + lo, 'hi': views[parent]['lo'] + lo + size,
                     'mutable': mutable}
                views[out] = v
                for prior in active:
                    p = views[prior]
                    if p['root'] != v['root'] or ancestor(prior, out):
                        continue
                    if p['mutable'] or mutable:
                        need(p['parent'] == parent and (p['hi'] <= v['lo'] or v['hi'] <= p['lo']),
                             'same-parent mutable sibling disjointness')
                active.add(out)
                born.append(out)
                peak = max(peak, len(active))
            elif op == 'loan.end':
                need(out is None and len(args) == 1 and args[0] in active and not children(args[0]), 'loan end')
                active.remove(args[0])
                ended.append(args[0])
            elif op == 'call':
                need(set(attrs) == {'function'} and attrs['function'] in signatures, 'bound local/original call')
                callee = signatures[attrs['function']]
                need(ts == callee['params'] and ty == callee['result'], 'exact call types')
                av = [a for a in args if a in views]
                need(all(not children(a) for a in av), 'no frozen parent call')
                for i, left in enumerate(av):
                    for right in av[i + 1:]:
                        a, b = views[left], views[right]
                        if a['root'] == b['root'] and (a['mutable'] or b['mutable']):
                            need(a['parent'] is not None and a['parent'] == b['parent']
                                 and (a['hi'] <= b['lo'] or b['hi'] <= a['lo']), 'call alias contract')
                calls.append(attrs['function'])
            elif op == 'buffer.len':
                need(len(args) == 1 and ts[0] in VIEW and ty == 'usize' and not children(args[0]) and not attrs, 'length access')
            elif op.startswith('compare.'):
                need(op in ('compare.eq', 'compare.ne', 'compare.lt', 'compare.le', 'compare.gt', 'compare.ge')
                     and len(ts) == 2 and ts[0] == ts[1] and ts[0] in ('u32', 'u64', 'usize', 'bool')
                     and ty == 'bool' and not attrs, 'comparison types')
            elif op in ('bool.and', 'bool.or'):
                need(ts == ['bool', 'bool'] and ty == 'bool' and not attrs, 'Boolean types')
            elif op in ('int.add.wrap', 'int.sub.wrap', 'int.mul.wrap', 'int.shl.checked', 'int.shr.checked'):
                need(ts == [ty, ty] and ty in ('u64', 'usize') and not attrs, 'integer types')
            elif op == 'select':
                need(ts == ['bool', ty, ty] and not attrs, 'select types')
            else:
                raise ValueError('unexpected entry operation ' + op)
            if out:
                types[out] = ty
        need(not active and len(born) == len(ended), 'live loan at CFG transfer')
        kind, value, edges = terminator(block['term'])
        if kind == 'ret':
            need(types[value] == 'u64', 'full-width return')
        else:
            need(kind != 'branch' or types[value] == 'bool', 'branch type')
            for target, args in edges:
                need(target in rows and all(a in types for a in args), 'defined edge')
                need([types[a] for a in args] == [t for _, t in rows[target]['params']], 'edge type/arity')
                need(all(a not in views or views[a]['parent'] is None for a in args), 'only root views cross edges')
        result.append({'block': name, 'borrowed': born, 'ended': ended,
                       'peak_derived_views': peak, 'live_at_terminator': 0,
                       'call_targets': calls, 'term': block['term']})
    need(len(all_values) < 2048, 'original function SSA capacity')
    return result, len(all_values)


def main():
    files = {}
    def read(path):
        need(path.is_file() and not path.is_symlink(), 'regular file')
        raw = path.read_bytes()
        files[str(path)] = identity(raw)
        return raw
    manifest = json.loads(read(WORK / 'composed-source-delivery-manifest.json'))
    need(identity((WORK / 'composed-source-delivery-manifest.json').read_bytes())['git_blob']
         == 'b4ea2899fe0e6219beee9fe74729ef19775e1c0e', 'fixed delivery manifest')
    originals = {}
    for row in manifest['tree_entries']:
        raw = read(Path(row['local_path']))
        need(identity(raw) == {'bytes': row['bytes'], 'sha256': row['sha256'], 'git_blob': row['sha']}, 'frozen output identity')
        originals[row['path']] = raw
    author = originals['tools/author_disk_init_brk_mlock_vm_frame.py']
    tree = ast.parse(author)
    assigned = {node.targets[0].id: node.value for node in tree.body
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)}
    pins = ast.literal_eval(assigned['PINS'])
    need(pins == json.loads((WORK / 'composed-input-manifest.json').read_bytes()), 'all ten fixed source pins')
    inputs = {name: read(WORK / 'composed-inputs' / name) for name in pins}
    for name in pins:
        need(identity(inputs[name]) == pins[name], 'frozen dependency ' + name)
    source = originals['src/disk_init_brk_mlock_vm_frame.hepta']
    abi = json.loads(originals['compatibility/disk-init-brk-mlock-vm-frame-abi.json'])
    proof = json.loads(originals['compatibility/disk-init-brk-mlock-vm-frame-source-proof.json'])
    need(b'\r' not in source and b'\n\n' not in source and source.endswith(b'\n'), 'canonical HIA')
    header, current = functions(source)
    old_header, previous = functions(inputs['src/disk_init_brk_data_vm_frame.hepta'])
    _, closed = functions(inputs['src/disk_init_brk_mlock_admission.hepta'])
    need(len(previous) == 81 and len(closed) == 19 and len(current) == 92, 'complete function counts')
    shared = set(previous) & set(closed)
    need(len(shared) == 9, 'shared helper count')
    for name, body in previous.items():
        need(current[name] == body, 'complete retained predecessor body')
    for name, body in closed.items():
        need(current[name] == body, 'complete retained mlock body')
    need(header.replace(',' + ENTRY + ')', ')', 1) == old_header, 'only appended export in old header')
    need((old_header + ''.join(current[n] for n in previous)).encode()
         == inputs['src/disk_init_brk_data_vm_frame.hepta'], 'whole predecessor recovered')
    need(list(current) == list(previous) + [n for n in closed if n not in shared] + [ENTRY], 'exact function order')

    old_head, old_blocks = blocks(previous['native_disk_init_brk_syscall'])
    entry_head, new_blocks = blocks(current[ENTRY])
    need(len(old_blocks) == 31 and len(new_blocks) == 45, 'provider/entry block counts')
    inverse_rows, inverse_blocks = [], []
    for name, old in old_blocks.items():
        new = new_blocks['bm_cfg_' + name]
        roots = [(f'bm_{name}_system', 'mutbuf'), (f'bm_{name}_policy', 'readbuf'), (f'bm_{name}_cap', 'u64')]
        scalars = [('bm_value_' + v, t) for v, t in old['params'] if t not in VIEW]
        need(new['params'] == roots + scalars, 'exact inline block parameters')
        roles = {v.rsplit('__', 1)[-1]: (v, t) for v, t in old['params'] if t in VIEW}
        used = set(re.findall(r'\b\w+\b', '\n'.join(old['body'])))
        prelude, borrowed = [], []
        for role in ('pool', 'claim', 'context'):
            if role not in roles or roles[role][0] not in used:
                continue
            var, ty = roles[role]
            at, extent, expected_type = RANGES[role]
            need(ty == expected_type, 'fixed role type')
            offset, size = f'bm_{name}_{role}_at', f'bm_{name}_{role}_extent'
            view = 'bm_value_' + var
            prelude.extend([f'  {offset}:usize = const() {{"value":{at}}}',
                            f'  {size}:usize = const() {{"value":{extent}}}',
                            f'  {view}:{ty} = borrow.{"mut" if ty == "mutbuf" else "read"}_range({roots[0][0]},{offset},{size})'])
            borrowed.append(view)
        epilogue = ['  _ = loan.end(' + v + ')' for v in reversed(borrowed)]
        need(new['body'][:len(prelude)] == prelude, 'literal inline borrow scaffold')
        if epilogue:
            need(new['body'][-len(epilogue):] == epilogue, 'literal reverse-order loan ends')
        body = new['body'][len(prelude):len(new['body']) - len(epilogue) if epilogue else None]
        original_body = [unprefix(line, 'bm_value_') for line in body]
        need(original_body == old['body'], 'all original block instructions recovered')
        kind, val, edges = terminator(new['term'])
        if kind == 'ret':
            restored_term = '  ret(' + unprefix(val, 'bm_value_') + ')'
        else:
            restored = []
            for index, (target, values) in enumerate(edges):
                need(values[:3] == [x[0] for x in roots], 'same original root identities cross edge')
                old_target = target[len('bm_cfg_'):] if target.startswith('bm_cfg_') else None
                if target == 'bm_growth_select':
                    need(name == 'plan' and index == 0, 'only planned growth insertion edge')
                    old_target = 'decision'
                need(old_target in old_blocks, 'inline target inverse')
                remaining = iter(values[3:])
                args = []
                for old_var, ty in old_blocks[old_target]['params']:
                    if ty in VIEW:
                        args.append(roles[old_var.rsplit('__', 1)[-1]][0])
                    else:
                        args.append(unprefix(next(remaining), 'bm_value_'))
                need(next(remaining, None) is None, 'no extra edge scalars')
                restored.append(old_target + '(' + ','.join(args) + ')')
            restored_term = '  ' + kind + ' ' + (unprefix(val, 'bm_value_') + ' ' if val else '') + ' '.join(restored)
        need(restored_term == old['term'], 'original complete terminator recovered')
        recovered = '\n'.join([old['head'], *original_body, restored_term]) + '\n'
        need(recovered == old['raw'], 'full original block bytes recovered')
        inverse_blocks.append(recovered)
        inverse_rows.append({'block': name, 'recovered': identity(recovered.encode()),
                             'borrowed_roots': borrowed, 'full_original_bytes_equal': True})
    restored_provider = (old_head + '\n' + ''.join(inverse_blocks) + 'end\n').encode()
    need(restored_provider == previous['native_disk_init_brk_syscall'].encode(), 'whole original provider inverse')
    need(proof['whole_original_provider'] == identity(restored_provider), 'declared provider identity')

    _, data_blocks = blocks(previous['native_disk_init_brk_data_syscall'])
    prefix_rows = []
    for name, old in data_blocks.items():
        new = new_blocks['mw_cfg_' + name]
        if name == 'invoke':
            need(new['body'] == [] and new['term'] == '  jump bm_cfg_start(mw_value_invoke_system,mw_invoke_policy,mw_invoke_cap)', 'direct inline invocation')
            continue
        need([unprefix(x, 'mw_value_') for x in new['body']] == old['body'], 'complete raw-data prefix instructions')
        expected_params = [('mw_value_' + v, t) for v, t in old['params']]
        if name in ('start', 'admission'):
            expected_params += [('mw_cap' if name == 'start' else 'mw_admission_cap', 'u64')]
        need(new['params'] == expected_params, 'data prefix parameters')
        kind, val, edges = terminator(new['term'])
        if kind == 'ret':
            recovered = '  ret(' + unprefix(val, 'mw_value_') + ')'
        else:
            restored = []
            for target, values in edges:
                need(target.startswith('mw_cfg_'), 'prefix target namespace')
                target = target[len('mw_cfg_'):]
                if (name, target) == ('start', 'admission'):
                    need(values[-1] == 'mw_cap', 'cap threading from entry')
                    values = values[:-1]
                if (name, target) == ('admission', 'invoke'):
                    need(values[-2:] == ['mw_value_admission_policy', 'mw_admission_cap'], 'policy/cap remain original roots')
                    values = values[:-2]
                restored.append(target + '(' + ','.join(unprefix(v, 'mw_value_') for v in values) + ')')
            recovered = '  ' + kind + ' ' + (unprefix(val, 'mw_value_') + ' ' if val else '') + ' '.join(restored)
        need(recovered == old['term'], 'complete data prefix control/return inverse')
        prefix_rows.append(name)

    sig = signature_map(source.decode())
    need(sig[ENTRY] == {'kind': 'fn', 'params': ['readbuf', 'mutbuf', 'u64'], 'result': 'u64',
                        'effects': ['privilege', 'read', 'write', 'trap'], 'entry': 'mw_cfg_start'}, 'five-word public interface')
    widths = {name: sum(2 if p in VIEW else 1 for p in row['params']) for name, row in sig.items()}
    need(max(widths.values()) <= 6 and widths[ENTRY] == 5, 'all function/import ABI widths within original limit')
    loan_rows, values = audit_entry(new_blocks, sig)
    need(values == 486 and sum(len(x['borrowed']) for x in loan_rows) == 43, 'independent SSA/loan totals')
    stated = proof['new_entry_static_type_and_loan_audit']['block_records']
    need(len(stated) == len(loan_rows) == 45, 'all block loan records')
    for actual, declared in zip(loan_rows, stated):
        need(actual['block'] == declared['block'] and actual['borrowed'] == [v['value'] for v in declared['borrowed']]
             and actual['ended'] == declared['ended'] and actual['peak_derived_views'] == declared['maximum_live_derived_views']
             and declared['live_at_terminator'] == 0 and actual['call_targets'] == declared['calls_in_source_order']
             and actual['term'] == declared['terminator'], 'complete author loan report matched independently')
    graph = {n: [target for target, _ in terminator(row['term'])[2]] for n, row in new_blocks.items()}
    def closure(start, stop=()):
        seen, work = set(), [start]
        while work:
            n = work.pop()
            if n in seen:
                continue
            seen.add(n)
            if n not in stop:
                work.extend(graph[n])
        return seen
    need(closure('mw_cfg_start') == set(new_blocks), 'all new blocks reachable syntactically')
    need('bm_growth_gate' not in closure('bm_cfg_decision'), 'non-growth subtree never enters added gate')
    for start in ('bm_mlock_refused', 'bm_cfg_internal'):
        need(not (closure(start) & {'bm_cfg_decision', 'bm_cfg_prepare', 'bm_cfg_stage', 'bm_cfg_allocate', 'bm_cfg_publish', 'bm_cfg_commit'}),
             'failure cannot reach mutation route')
    before = closure('mw_cfg_start', {'bm_growth_select'})
    need(not (before & {'bm_cfg_decision', 'bm_cfg_prepare', 'bm_cfg_stage', 'bm_cfg_allocate', 'bm_cfg_publish', 'bm_cfg_commit'}),
         'gate precedes later provider operations')
    before_calls = [target for row in loan_rows if row['block'] in before for target in row['call_targets']]
    need('bc_receipt_begin' in before_calls and 'bc_plan' in before_calls and 'bc_receipt_plan' not in before_calls,
         'private scratch only before gate')
    new_gate = '\n'.join(new_blocks[n]['raw'] for n in ('bm_growth_select', 'bm_growth_gate', 'bm_growth_refusal_kind', 'bm_mlock_refused'))
    for phrase in ('"value":840', 'bm_select_decision:u64', 'compare.eq(bm_select_decision,bm_select_two)',
                   '"value":18446744073709551605', 'bm_refused_current:u64', 'ret(bm_refused_current)',
                   'compare.eq(bm_gate_status,bm_gate_zero)', 'compare.eq(bm_kind_status,bm_kind_two)'):
        need(phrase in new_gate, 'fixed gate fact')
    need(terminator(new_blocks['bm_growth_select']['term'])[2][0][0] == 'bm_growth_gate'
         and terminator(new_blocks['bm_growth_select']['term'])[2][1][0] == 'bm_cfg_decision'
         and 'bm_select_two:u64 = const() {"value":2}' in new_gate
         and 'bm_gate_zero:u32 = const() {"value":0}' in new_gate
         and 'bm_kind_two:u32 = const() {"value":2}' in new_gate, 'growth/success/denial codes')

    call_counts = Counter(re.findall(r'\{"function":"(\w+)"\}', source.decode()))
    old_meta = json.loads(inputs['compatibility/disk-init-brk-data-vm-frame-abi.json'])['metadata']
    meta = abi['metadata']
    need(meta['imports'] == old_meta['imports'] and meta['source_import_order'] == old_meta['source_import_order'], 'imports unchanged')
    need(sum(call_counts[n] for n in meta['imports']) == 19
         and all(call_counts[n] == rec['call_sites'] for n, rec in meta['imports'].items()), 'exact external calls')
    need(meta['records'] == 18 and meta['expected_metadata_bytes'] == 32 + 18 * 320 == 5792
         and meta['contract'] == 3 and meta['magic'] == 'HIAVMW01'
         and meta['metadata_has_not_been_compiled_or_observed'] is True, 'metadata expectation boundary')
    type_id = {'u64': 1, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
    effect_id = {'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}
    for name, record in {**meta['imports'], **meta['exports']}.items():
        item = sig[name]
        need(record['parameters'] == [type_id[t] for t in item['params']]
             and record['result'] == type_id[item['result']]
             and record['effects'] == sum(effect_id[x] for x in item['effects']), 'all metadata signatures')
    counts = {'functions': len(current), 'blocks': len(re.findall(rb'^block ', source, re.M)),
              'value_instructions': len(re.findall(rb'^  \w+:\w+ = ', source, re.M)),
              'all_instruction_lines': len(re.findall(rb'^  (?:\w+:\w+|_) = ', source, re.M)),
              'call_sites': sum(call_counts.values()), 'external_call_sites': 19, 'imports': 11, 'exports': 7}
    need(counts == abi['source_counts'] == proof['source_counts'] == manifest['source_counts'], 'all complete source counts')
    need(proof['source'] == identity(source) and abi['source_sha256'] == identity(source)['sha256']
         and proof['abi'] == identity(originals['compatibility/disk-init-brk-mlock-vm-frame-abi.json']), 'source/ABI/proof identity')
    overlay = inputs['tools/hia_link_disjoint_overlay.py']
    need(b'if get(w, 736) == 1 and get(w, 280) != 0:' in overlay
         and b'fail(w, 85)' in overlay, 'unchanged no-live-loan overlay rule')
    need(re.search(rb'#define\s+EAGAIN\s+11\b', inputs['tests/linux_reference/brk_locked/include/uapi/asm-generic/errno-base.h']) is not None,
         'original EAGAIN numeric definition')
    for path, before in files.items():
        need(identity(Path(path).read_bytes()) == before, 'final complete source reread')
    result = {'schema': 'heptakernel.brk-mlock-vm-frame-independent-static-review.v1',
        'status': 'STATIC_SOURCE_REVIEW_PASS', 'blocking_findings': [],
        'source': identity(source), 'author': identity(author), 'files_read': files,
        'predecessor_bodies_exact': 81, 'closed_helper_bodies_exact': 19, 'shared_bodies_exact': 9,
        'whole_predecessor_recovered': True, 'whole_provider_recovered': identity(restored_provider),
        'provider_block_inverses': inverse_rows, 'data_prefix_block_inverses': prefix_rows,
        'new_entry_parameters': sig[ENTRY]['params'], 'new_entry_machine_words': 5,
        'maximum_function_or_import_machine_words': max(widths.values()),
        'block_phi_parameters_are_not_machine_call_arguments': True,
        'new_entry_SSA_values': values, 'new_entry_blocks': len(new_blocks), 'derived_loans': 43,
        'loan_and_type_audit': loan_rows, 'source_counts': counts,
        'before_growth_selection_blocks': sorted(before), 'before_growth_selection_calls': before_calls,
        'gate_before_original_decision_and_physical_operations': True,
        'nongrowth_never_calls_mlock_helper': True, 'all_new_returns_full_u64': True,
        'mlock_denial_private_status_u64': 18446744073709551605,
        'mlock_denial_returns_original_current': True,
        'private_scratch_before_mlock': [[976, 192], [816, 128]],
        'physical_provider_contracts_or_call_targets_changed': False,
        'compiler_profile_or_allowlist_changed': False, 'all_inputs_reread': True,
        'review_execution': {'authors_executed': 0, 'project_modules_imported': 0,
                            'HIA_source_model_calls': 0, 'VM_or_provider_calls': 0,
                            'compiler_calls': 0, 'linker_calls': 0, 'native_entries': 0,
                            'library_loads': 0, 'guest_runs': 0, 'refs_changed': 0},
        'scope_limits': ['Original compiler acceptance and real caller stack require separate evidence.',
                         'Fixed heap plan is not Linux get_unmapped_area or complete VMA admission.',
                         'Caller must authenticate and stabilize policy, task/MM and capability under the genuine guard.',
                         'Old brk/data exports remain and can bypass the new entry; no active route migration.',
                         'No physical publication, VM_LOCKED accounting, MM lifetime or full Linux acceptance.']}
    target = OUT / 'review.json'
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    created = False
    try:
        with target.open('xb') as f:
            created = True
            f.write(raw)
        need(target.read_bytes() == raw, 'review output readback')
    except BaseException:
        if created:
            target.unlink(missing_ok=True)
        raise
    print(json.dumps({'status': result['status'], 'review': identity(raw), 'files_read': len(files),
                      'provider_blocks_recovered': len(inverse_rows), 'new_entry_loans': 43,
                      'source_model_or_native_entries': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
