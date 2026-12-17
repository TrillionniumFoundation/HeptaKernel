#!/usr/bin/env python3
"""Author an inactive five-word VM entry with a block-local mlock gate.

This is source composition and static checking only. Original compiler and
allowlist bytes are pinned but never executed or changed. No HIA route runs.
"""
from pathlib import Path
from collections import Counter
import argparse
import ast
import hashlib
import json
import re

PINS = {'compatibility/disk-init-brk-data-vm-frame-abi.json': {'bytes': 21953, 'git_blob': '4101db924a569c348d8f7840bd25dbe0b8b775fb', 'sha256': '7c49bd3ed85dd92f144b279b8f42f879efa2d743fdb68adce43f411c972ca122'}, 'compatibility/disk-init-brk-mlock-admission-abi.json': {'bytes': 12327, 'git_blob': 'a58ee2ccc9232aa6cb6e69305cc8b8bb5e5710a5', 'sha256': '51623703b770c346604c603e61ef713b698a11abdbcfb81dc9d04610e5e51914'}, 'compatibility/disk-init-brk-mlock-admission-source-proof.json': {'bytes': 6047, 'git_blob': '0cd419f67da71a5ea0f65ad267996221bdf146c0', 'sha256': '538a177557e73bb704874bcbcb1beffdc5b4a3804d92cd2a0102b21d7ac093fb'}, 'compatibility/hia-vm-views-toolchain-lock.json': {'bytes': 63954, 'git_blob': '765e65820585c25c1eb308ffc884d109d7d09671', 'sha256': '485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8'}, 'src/disk_init_brk_data_vm_frame.hepta': {'bytes': 250709, 'git_blob': 'b19f834962788e8d6168590d6b1a7778eff1c545', 'sha256': '72514cae608d1cdbb3ff65714e8abf37125b4274dfaa9a2f6269b89e94ce6217'}, 'src/disk_init_brk_mlock_admission.hepta': {'bytes': 44526, 'git_blob': '9d3349e18edee9ef43a46003c986a101791727c8', 'sha256': 'b54cf8f9f7eb9cbd5274148142648ec97f0afbc521fa56c691ed1fe7789de99b'}, 'tests/linux_reference/brk_locked/include/uapi/asm-generic/errno-base.h': {'bytes': 1612, 'git_blob': '9653140bff92dd2ee5a261a66dfe6c5687c3e956', 'sha256': '2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c'}, 'tools/hia_link_disjoint_overlay.py': {'bytes': 9775, 'git_blob': '53524b17d126dce551c69d81f4610210a2629d6a', 'sha256': '9d657c072b5b8181a20fe39378a21582dcca568cbd6073e1e6804307c91407a4'}, 'tools/hia_vm_views_overlay.py': {'bytes': 9417, 'git_blob': '2e070db2beb39ae3cb7757adc8e79e5ca92041ad', 'sha256': '8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f'}, 'tools/vm_views_contract.py': {'bytes': 7283, 'git_blob': '30323355710870075cb8793e573262cd9f5afaf1', 'sha256': '08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509'}}
EXPORT = 'native_disk_init_brk_mlock_syscall'
SOURCE_PATH = 'src/disk_init_brk_mlock_vm_frame.hepta'
ABI_PATH = 'compatibility/disk-init-brk-mlock-vm-frame-abi.json'
PROOF_PATH = 'compatibility/disk-init-brk-mlock-vm-frame-source-proof.json'
DOC_PATH = 'docs/disk-init-brk-mlock-vm-frame.md'
VIEWS = {'readbuf', 'mutbuf'}
ROOT_RANGES = {'pool': (40960, 12288, 'readbuf'), 'claim': (53312, 12288, 'readbuf'),
               'context': (0, 40960, 'mutbuf')}
IDENT = r'[A-Za-z_][A-Za-z_0-9]*'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def pairs(text):
    if not text:
        return []
    result = []
    for value in text.split(','):
        match = re.fullmatch('(' + IDENT + '):(' + IDENT + ')', value)
        need(match is not None, 'parameter pair')
        result.append(match.groups())
    return result


def functions(raw):
    source = raw.decode('ascii')
    need(source.endswith('\n') and all(line.strip() for line in source.splitlines()), 'canonical source')
    matches = list(re.finditer(r'^fn (' + IDENT + r')\([^\n]*\n.*?^end\n', source, re.M | re.S))
    result = {m.group(1): m.group(0) for m in matches}
    need(len(result) == len(matches) and ''.join(result.values()) == source[source.index('fn '):], 'complete function partition')
    return result


def blocks(function):
    header, rest = function.split('\n', 1)
    need(rest.endswith('end\n'), 'function end')
    result = {}
    pieces = re.split(r'(?=^block )', rest[:-4], flags=re.M)
    need(pieces[0] == '', 'first block')
    for piece in pieces[1:]:
        lines = piece.splitlines()
        match = re.fullmatch('block (' + IDENT + r')\((.*)\)', lines[0])
        need(match is not None and len(lines) >= 2, 'block header/body')
        name = match.group(1)
        need(name not in result and re.match(r'  (branch|jump|ret)\b', lines[-1]), 'unique terminated block')
        result[name] = {'header': lines[0], 'params': pairs(match.group(2)),
                        'body': lines[1:-1], 'term': lines[-1]}
    return header, result


def variable_map(parts, prefix):
    names = set()
    for row in parts.values():
        names.update(name for name, _ in row['params'])
        for line in row['body']:
            match = re.match('  (' + IDENT + '):', line)
            if match:
                names.add(match.group(1))
    return {name: prefix + name for name in names}


def rename(text, mapping):
    return re.sub(r'\b' + IDENT + r'\b', lambda m: mapping.get(m.group(0), m.group(0)), text)


def targets(term):
    if term.startswith('  ret('):
        return 'ret', None, []
    if term.startswith('  jump '):
        match = re.fullmatch('  jump (' + IDENT + r')\(([^()]*)\)', term)
        need(match is not None, 'jump syntax')
        return 'jump', None, [(match.group(1), match.group(2).split(',') if match.group(2) else [])]
    match = re.fullmatch('  branch (' + IDENT + ') (' + IDENT + r')\(([^()]*)\) (' + IDENT + r')\(([^()]*)\)', term)
    need(match is not None, 'branch syntax')
    return 'branch', match.group(1), [(match.group(2), match.group(3).split(',') if match.group(3) else []),
                                     (match.group(4), match.group(5).split(',') if match.group(5) else [])]


def provider_inline(original):
    header, old = blocks(original)
    mapping = variable_map(old, 'bm_value_')
    reverse = {value: key for key, value in mapping.items()}
    rendered, records, reconstructed = [], [], []
    for name, row in old.items():
        system, policy, cap = ('bm_' + name + '_' + x for x in ('system', 'policy', 'cap'))
        root_args = [system, policy, cap]
        roles = {}
        for var, ty in row['params']:
            if ty in VIEWS:
                role = var.rsplit('__', 1)[-1]
                need(role in ROOT_RANGES and ROOT_RANGES[role][2] == ty, 'original provider view role')
                roles[role] = var
        scalars = [(var, ty) for var, ty in row['params'] if ty not in VIEWS]
        new_params = [(system, 'mutbuf'), (policy, 'readbuf'), (cap, 'u64')] + [(mapping[v], t) for v, t in scalars]
        new_header = 'block bm_cfg_' + name + '(' + ','.join(v + ':' + t for v, t in new_params) + ')'
        used = set(re.findall(r'\b' + IDENT + r'\b', '\n'.join(row['body'])))
        prelude, epilogue, borrowed = [], [], []
        for role in ('pool', 'claim', 'context'):
            if role not in roles or roles[role] not in used:
                continue
            offset, size, ty = ROOT_RANGES[role]
            at, extent = 'bm_' + name + '_' + role + '_at', 'bm_' + name + '_' + role + '_extent'
            view = mapping[roles[role]]
            prelude += [f'  {at}:usize = const() {{"value":{offset}}}',
                        f'  {extent}:usize = const() {{"value":{size}}}',
                        f'  {view}:{ty} = borrow.{"mut" if ty == "mutbuf" else "read"}_range({system},{at},{extent})']
            borrowed.append(view)
        epilogue = ['  _ = loan.end(' + view + ')' for view in reversed(borrowed)]
        body = [rename(line, mapping) for line in row['body']]
        kind, condition, edges = targets(row['term'])
        if kind == 'ret':
            term = rename(row['term'], mapping)
            restored_term = rename(term, reverse)
        else:
            new_edges, restored_edges = [], []
            for index, (target, args) in enumerate(edges):
                expected = old[target]['params']
                need(len(args) == len(expected), 'original branch arity')
                outgoing = [mapping.get(value, value) for value, (_, ty) in zip(args, expected) if ty not in VIEWS]
                new_target = 'bm_cfg_' + target
                if name == 'plan' and index == 0:
                    need(target == 'decision' and not outgoing and kind == 'branch', 'exact original bc_plan success edge')
                    new_target = 'bm_growth_select'
                new_edges.append(new_target + '(' + ','.join(root_args + outgoing) + ')')
                restored_args, scalar_index = [], 0
                for target_var, ty in expected:
                    if ty in VIEWS:
                        role = target_var.rsplit('__', 1)[-1]
                        need(role in roles, 'original incoming view role exists')
                        restored_args.append(roles[role])
                    else:
                        restored_args.append(rename(outgoing[scalar_index], reverse))
                        scalar_index += 1
                restored_edges.append(target + '(' + ','.join(restored_args) + ')')
            term = '  ' + kind + ' ' + (mapping[condition] + ' ' if condition else '') + ' '.join(new_edges)
            restored_term = '  ' + kind + ' ' + (rename(mapping[condition], reverse) + ' ' if condition else '') + ' '.join(restored_edges)
        restored_body = [rename(line, reverse) for line in body]
        need(restored_body == row['body'] and restored_term == row['term'], 'complete original block inverse ' + name)
        reconstructed.append('\n'.join([row['header'], *restored_body, restored_term]) + '\n')
        rendered.append('\n'.join([new_header, *prelude, *body, *epilogue, term]) + '\n')
        records.append({'old_block': name, 'new_block': 'bm_cfg_' + name,
                        'old_block_bytes': identity(('\n'.join([row['header'], *row['body'], row['term']]) + '\n').encode()),
                        'old_instruction_lines': len(row['body']), 'old_scalar_parameters': scalars,
                        'block_local_views': borrowed, 'added_prelude_lines': prelude,
                        'added_epilogue_lines': epilogue, 'original_body_and_edge_inverse_exact': True,
                        'view_roles': roles, 'roots_across_edge': ['system', 'policy', 'cap_ipc_lock']})
    inverse = header + '\n' + ''.join(reconstructed) + 'end\n'
    need(inverse == original, 'entire original provider CFG inverse')
    return ''.join(rendered), records


def wrapper_prefix(original):
    _, old = blocks(original)
    mapping = variable_map(old, 'mw_value_')
    cap = {'start': 'mw_cap', 'admission': 'mw_admission_cap', 'invoke': 'mw_invoke_cap'}
    rows, inverse_rows = [], []
    for name, row in old.items():
        params = [(mapping[v], ty) for v, ty in row['params']]
        if name in ('start', 'admission'):
            params.append((cap[name], 'u64'))
        if name == 'invoke':
            params += [('mw_invoke_policy', 'readbuf'), (cap[name], 'u64')]
            body = []
            term = '  jump bm_cfg_start(' + mapping[row['params'][0][0]] + ',mw_invoke_policy,' + cap[name] + ')'
        else:
            body = [rename(line, mapping) for line in row['body']]
            kind, condition, edges = targets(row['term'])
            if kind == 'ret':
                term = rename(row['term'], mapping)
            else:
                new_edges = []
                for target, args in edges:
                    values = [mapping.get(value, value) for value in args]
                    if name == 'start' and target == 'admission':
                        values.append(cap[name])
                    if name == 'admission' and target == 'invoke':
                        values += [mapping['admission_policy'], cap[name]]
                    new_edges.append('mw_cfg_' + target + '(' + ','.join(values) + ')')
                term = '  ' + kind + ' ' + (mapping[condition] + ' ' if condition else '') + ' '.join(new_edges)
        rows.append('block mw_cfg_' + name + '(' + ','.join(v + ':' + t for v, t in params) + ')\n'
                    + '\n'.join([*body, term]) + '\n')
        if name != 'invoke':
            inverse_rows.append({'block': name, 'old_instruction_identity': identity(('\n'.join(row['body']) + '\n').encode()),
                                 'all_instruction_lines_only_SSA_renamed': True})
    header = ('fn ' + EXPORT + '(' + mapping['policy'] + ':readbuf,' + mapping['system']
              + ':mutbuf,mw_cap:u64) -> (u64) effects(privilege,read,write,trap) entry(mw_cfg_start)\n')
    return header + ''.join(rows), inverse_rows


GATES = '''block bm_growth_select(bm_select_system:mutbuf,bm_select_policy:readbuf,bm_select_cap:u64)
  bm_select_at:usize = const() {"value":0}
  bm_select_extent:usize = const() {"value":40960}
  bm_select_context:readbuf = borrow.read_range(bm_select_system,bm_select_at,bm_select_extent)
  bm_select_decision_at:usize = const() {"value":840}
  bm_select_decision:u64 = call(bm_select_context,bm_select_decision_at) {"function":"brk_read_word"}
  _ = loan.end(bm_select_context)
  bm_select_two:u64 = const() {"value":2}
  bm_select_growth:bool = compare.eq(bm_select_decision,bm_select_two)
  branch bm_select_growth bm_growth_gate(bm_select_system,bm_select_policy,bm_select_cap) bm_cfg_decision(bm_select_system,bm_select_policy,bm_select_cap)
block bm_growth_gate(bm_gate_system:mutbuf,bm_gate_policy:readbuf,bm_gate_cap:u64)
  bm_gate_at:usize = const() {"value":0}
  bm_gate_extent:usize = const() {"value":40960}
  bm_gate_context:readbuf = borrow.read_range(bm_gate_system,bm_gate_at,bm_gate_extent)
  bm_gate_status:u32 = call(bm_gate_policy,bm_gate_context,bm_gate_cap) {"function":"native_disk_init_brk_mlock_admission"}
  _ = loan.end(bm_gate_context)
  bm_gate_zero:u32 = const() {"value":0}
  bm_gate_ok:bool = compare.eq(bm_gate_status,bm_gate_zero)
  branch bm_gate_ok bm_cfg_decision(bm_gate_system,bm_gate_policy,bm_gate_cap) bm_growth_refusal_kind(bm_gate_system,bm_gate_policy,bm_gate_cap,bm_gate_status)
block bm_growth_refusal_kind(bm_kind_system:mutbuf,bm_kind_policy:readbuf,bm_kind_cap:u64,bm_kind_status:u32)
  bm_kind_two:u32 = const() {"value":2}
  bm_kind_denied:bool = compare.eq(bm_kind_status,bm_kind_two)
  branch bm_kind_denied bm_mlock_refused(bm_kind_system) bm_cfg_internal(bm_kind_system,bm_kind_policy,bm_kind_cap)
block bm_mlock_refused(bm_refused_system:mutbuf)
  bm_refused_at:usize = const() {"value":0}
  bm_refused_extent:usize = const() {"value":40960}
  bm_refused_context:mutbuf = borrow.mut_range(bm_refused_system,bm_refused_at,bm_refused_extent)
  bm_refused_eagain:u64 = const() {"value":18446744073709551605}
  bm_refused_current:u64 = call(bm_refused_context,bm_refused_eagain) {"function":"bc_failure"}
  _ = loan.end(bm_refused_context)
  ret(bm_refused_current)
'''


def signatures(source):
    result = {}
    for line in source.decode().splitlines():
        match = re.fullmatch(r'(?:fn|import) (' + IDENT + r')\(([^()]*)\) -> \((' + IDENT + r')\) effects\(([^()]*)\)(?: entry\([^()]*\))?', line)
        if not match:
            continue
        arguments = match.group(2)
        params = [ty for _, ty in pairs(arguments)] if ':' in arguments else (arguments.split(',') if arguments else [])
        name = match.group(1)
        need(name not in result, 'unique call signature')
        result[name] = {'parameters': params, 'result': match.group(3),
                        'effects': match.group(4).split(',') if match.group(4) else []}
    return result


def type_and_loan_audit(function, all_signatures):
    header, rows = blocks(function)
    signature = all_signatures[EXPORT]
    need(signature['parameters'] == ['readbuf', 'mutbuf', 'u64'] and signature['result'] == 'u64', 'five-word entry')
    entry = re.search(r'entry\(([^()]*)\)$', header).group(1)
    need([ty for _, ty in rows[entry]['params']] == signature['parameters'], 'entry signature')
    records = []
    all_values = set()
    for name, row in rows.items():
        types = dict(row['params'])
        constants, views, live = {}, {}, {}
        for var, ty in row['params']:
            need(var not in all_values, 'globally unique new-function block parameter')
            all_values.add(var)
            if ty in VIEWS:
                # Root arguments only cross edges. Their actual storage must
                # satisfy the ordinary caller alias contract recorded in ABI.
                views[var] = {'root': var, 'parent': None, 'start': 0,
                              'end': 65600 if ty == 'mutbuf' else 192, 'mutable': ty == 'mutbuf'}
        peak, borrowed, ended, calls = 0, [], [], []

        def accessible(value):
            need(not any(info['parent'] == value for info in live.values()), 'no parent access with live child')

        def ancestor(a, b):
            parent = views[b]['parent']
            while parent is not None:
                if parent == a:
                    return True
                parent = views[parent]['parent']
            return False

        for line in row['body']:
            match = re.fullmatch(r'  (?:((' + IDENT + r'):(' + IDENT + r'))|(_)) = ([a-z][a-z0-9_.]*)\(([^()]*)\)(?: (\{.*\}))?', line)
            need(match is not None, 'new route instruction syntax')
            out, ty, op = match.group(2), match.group(3), match.group(5)
            args = match.group(6).split(',') if match.group(6) else []
            attrs = json.loads(match.group(7)) if match.group(7) else {}
            need(all(arg in types for arg in args), 'defined operand in ' + name)
            argtypes = [types[arg] for arg in args]
            need(all(arg not in views or views[arg]['parent'] is None or arg in live for arg in args),
                 'no use of an ended derived view')
            if out:
                need(out not in all_values and out not in types, 'unique new route SSA definition')
                all_values.add(out)
            if op == 'const':
                need(not args and set(attrs) == {'value'} and ty in {'u64', 'u32', 'usize', 'bool'}, 'literal type')
                value = attrs['value']
                if ty == 'bool':
                    need(type(value) is bool, 'Boolean literal')
                else:
                    need(type(value) is int and 0 <= value < (1 << (32 if ty == 'u32' else 64)), 'integer literal')
                constants[out] = value
            elif op.startswith('borrow.'):
                need(op in {'borrow.read', 'borrow.mut', 'borrow.read_range', 'borrow.mut_range'}, 'known borrow')
                need(out is not None and args and argtypes[0] in VIEWS, 'borrow parent')
                mutable = op.startswith('borrow.mut')
                need(ty == ('mutbuf' if mutable else 'readbuf') and (not mutable or argtypes[0] == 'mutbuf'), 'borrow mutability')
                parent = args[0]
                if op.endswith('_range'):
                    need(len(args) == 3 and argtypes[1:] == ['usize', 'usize']
                         and args[1] in constants and args[2] in constants, 'fixed literal range')
                    offset, length = constants[args[1]], constants[args[2]]
                else:
                    need(len(args) == 1, 'whole borrow arity')
                    offset, length = 0, views[parent]['end'] - views[parent]['start']
                need(0 <= offset <= views[parent]['end'] - views[parent]['start']
                     and 0 <= length <= views[parent]['end'] - views[parent]['start'] - offset, 'in-bounds subview')
                view = {'root': views[parent]['root'], 'parent': parent,
                        'start': views[parent]['start'] + offset,
                        'end': views[parent]['start'] + offset + length, 'mutable': mutable}
                views[out] = view
                for prior, info in live.items():
                    if info['root'] != view['root'] or ancestor(prior, out):
                        continue
                    if mutable or info['mutable']:
                        need(info['parent'] == parent and (view['end'] <= info['start'] or info['end'] <= view['start']),
                             'same-parent fixed disjoint sibling rule')
                live[out] = view
                borrowed.append({'value': out, **view})
                peak = max(peak, len(live))
            elif op == 'loan.end':
                need(out is None and len(args) == 1 and args[0] in live, 'end live local loan')
                accessible(args[0])
                del live[args[0]]
                ended.append(args[0])
            elif op == 'call':
                need(set(attrs) == {'function'} and attrs['function'] in all_signatures, 'known local/original call')
                target = all_signatures[attrs['function']]
                need(argtypes == target['parameters'] and ty == target['result'], 'exact call signature')
                view_args = [arg for arg in args if types[arg] in VIEWS]
                for arg in view_args:
                    accessible(arg)
                for i, left in enumerate(view_args):
                    for right in view_args[i + 1:]:
                        a, b = views[left], views[right]
                        if a['root'] == b['root'] and (a['mutable'] or b['mutable']):
                            need(a['parent'] is not None and a['parent'] == b['parent']
                                 and (a['end'] <= b['start'] or b['end'] <= a['start']), 'exact disjoint call views')
                calls.append(attrs['function'])
            elif op == 'buffer.len':
                need(len(args) == 1 and argtypes[0] in VIEWS and ty == 'usize' and not attrs, 'buffer length type')
                accessible(args[0])
            elif op.startswith('compare.'):
                need(op in {'compare.eq', 'compare.ne', 'compare.lt', 'compare.le', 'compare.gt', 'compare.ge'}
                     and len(argtypes) == 2 and argtypes[0] == argtypes[1]
                     and argtypes[0] in {'u64', 'u32', 'usize', 'bool'} and ty == 'bool' and not attrs, 'comparison type')
            elif op in {'bool.and', 'bool.or'}:
                need(argtypes == ['bool', 'bool'] and ty == 'bool' and not attrs, 'Boolean operation')
            elif op in {'int.add.wrap', 'int.sub.wrap', 'int.mul.wrap', 'int.shr.checked', 'int.shl.checked'}:
                need(len(argtypes) == 2 and argtypes[0] == argtypes[1] == ty and ty in {'u64', 'usize'} and not attrs, 'integer operation')
            elif op == 'select':
                need(len(argtypes) == 3 and argtypes[0] == 'bool' and argtypes[1] == argtypes[2] == ty and not attrs, 'select type')
            else:
                raise ValueError('unsupported new-route instruction: ' + op)
            if out:
                types[out] = ty
        need(not live and len(borrowed) == len(ended), 'all derived loans ended before terminator')
        kind, condition, edges = targets(row['term'])
        if kind == 'ret':
            match = re.fullmatch(r'  ret\((' + IDENT + r')\)', row['term'])
            need(match is not None and types.get(match.group(1)) == 'u64', 'direct full-u64 return')
        else:
            if condition:
                need(types.get(condition) == 'bool', 'branch condition type')
            for target, values in edges:
                need(target in rows and all(value in types for value in values), 'edge target/arguments')
                need([types[value] for value in values] == [ty for _, ty in rows[target]['params']], 'edge arity/types')
                need(all(value not in views or views[value]['parent'] is None for value in values), 'only roots cross block edges')
        records.append({'block': name, 'instructions': len(row['body']), 'borrowed': borrowed,
                        'ended': ended, 'maximum_live_derived_views': peak, 'live_at_terminator': 0,
                        'calls_in_source_order': calls, 'terminator': row['term']})
    need(len(all_values) < 2048, 'unchanged current-function SSA capacity')
    return {'blocks': len(rows), 'SSA_values_and_parameters': len(all_values),
            'root_parameters_only_across_edges': True, 'every_terminator_has_zero_live_derived_loans': True,
            'block_records': records, 'method': 'Source types, literal ranges and exact original disjoint rules; no compiler or HIA execution.'}


def compose(inputs):
    base = inputs['src/disk_init_brk_data_vm_frame.hepta']
    helper = inputs['src/disk_init_brk_mlock_admission.hepta']
    original = functions(base)
    closed = functions(helper)
    need(len(original) == 81 and len(closed) == 19, 'frozen source inventories')
    common = set(original).intersection(closed)
    need(len(common) == 9 and all(original[n] == closed[n] for n in common), 'nine shared function bodies identical')
    inline, provider_inverse = provider_inline(original['native_disk_init_brk_syscall'])
    prefix, prefix_inverse = wrapper_prefix(original['native_disk_init_brk_data_syscall'])
    entry = prefix + inline + GATES + 'end\n'
    old_lines = base.decode().splitlines(keepends=True)
    need(old_lines[0] == 'hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf\n'
         and old_lines[1].startswith('exports('), 'original VM profile/export header')
    exports = old_lines[1].strip()[8:-1].split(',')
    need(len(exports) == 6 and EXPORT not in exports, 'original six exports')
    old_lines[1] = 'exports(' + ','.join(exports + [EXPORT]) + ')\n'
    additions = ''.join(body for name, body in closed.items() if name not in common)
    source = (''.join(old_lines) + additions + entry).encode('ascii')
    result = functions(source)
    need(len(result) == 92 and all(result[n] == body for n, body in original.items()), 'all81 original function bodies unchanged')
    restored = base[:base.index(b'fn ')] + ''.join(result[name] for name in original).encode()
    need(restored == base, 'entire b19 source recovered')
    need(all(result[n] == body for n, body in closed.items()), 'all19 closed helper bodies unchanged')
    disjoint = inputs['tools/hia_link_disjoint_overlay.py']
    need(b'This profile intentionally keeps derived loans inside one block.' in disjoint
         and b'if get(w, 736) == 1 and get(w, 280) != 0:' in disjoint, 'original no-live-loan transfer rule bound')
    sig = signatures(source)
    audit = type_and_loan_audit(entry, sig)
    need(len([name for name in result if name == EXPORT]) == 1, 'single new public definition')
    calls = Counter(re.findall(r'\{"function":"(' + IDENT + r')"\}', source.decode()))
    old_abi = json.loads(inputs['compatibility/disk-init-brk-data-vm-frame-abi.json'])
    metadata = json.loads(json.dumps(old_abi['metadata']))
    need(metadata['records'] == 17 and metadata['external_calls'] == 19, 'original exact metadata inventory')
    for name, record in metadata['imports'].items():
        need(calls[name] == record['call_sites'], 'unchanged external call count ' + name)
    metadata['exports'][EXPORT] = {'parameters': [6, 7, 1], 'result': 1, 'effects': 30, 'call_sites': 0}
    metadata['records'] = 18
    metadata['expected_metadata_bytes'] = 5792
    metadata['source_export_order'] = exports + [EXPORT]
    for name, record in {**metadata['imports'], **metadata['exports']}.items():
        need(sum(2 if ty in (6, 7) else 1 for ty in record['parameters']) <= 6, 'unchanged public six-word ceiling')
    structure = {'functions': len(result), 'blocks': len(re.findall(rb'^block ', source, re.M)),
                 'value_instructions': len(re.findall(rb'^  ' + IDENT.encode() + rb':', source, re.M)),
                 'all_instruction_lines': len(re.findall(rb'^  (?:' + IDENT.encode() + rb':[^\n]+|_) = ', source, re.M)),
                 'call_sites': sum(calls.values()), 'external_call_sites': 19, 'imports': 11, 'exports': 7}
    return source, structure, metadata, audit, provider_inverse, prefix_inverse


def documentation(source_id, structure, audit):
    return f'''# Inactive brk growth mlock VM candidate

This separate source adds native_disk_init_brk_mlock_syscall to the pinned
b19f8349 composed VM source. The new public interface is
`(policy:readbuf[192], system:mutbuf[65600], cap_ipc_lock:u64) -> u64`, five
machine words. All81 predecessor function bodies remain byte-identical.
All19 closed mlock admission bodies are present with their exact original
bytes, including the nine bodies already shared with b19.

No original source, active boot route, callback, validator, compiler, effects
rule or import allowlist is changed. This candidate is neither executed nor
activated by this delivery. The old exported brk/data routes still exist and
can bypass it. Complete Linux brk qualification remains HOLD.

## Source control flow

The new entry retains the preceding data wrapper's exact input sizing,
raw minimum/data admission, current-break refusal and full-u64 transport
return expressions. A successful prefix enters an inline copy of the original
native_disk_init_brk_syscall control-flow graph. Every original instruction,
guard, provider call, comparison, scalar calculation and non-growth edge is
recovered exactly by the recorded inverse transform.

The inline path executes the real original ac_config, ac_owner_live, ac_state,
ac_live_table, phase and syscall checks. It then calls bc_receipt_begin and
bc_plan. Only the original full-u64 comparison to zero reaches the added
growth selector. A non-growth plan goes straight to the original decision
block. It never calls the mlock admission helper or evaluates capability.

For decision2, the closed helper revalidates the data/policy binding and all16
original plan words before the original mlock predicate. A zero helper status
continues at the original decision block, before bc_receipt_plan and every
epoch/staging/capacity/allocation/zero/publication operation. A status2 denial
uses the unchanged bc_failure with private status-11/EAGAIN, encoded as full
u64 18446744073709551605, and returns the original current brk as u64. Other
helper failures use the original internal failure path. The added source
does not substitute any physical provider, success outcome or return value.

## Block-local loans under the unchanged profile

The original disjoint overlay deliberately refuses live derived loans at a
CFG transfer: loan_transfer returns fail85 if its active-loan count is nonzero.
The new source therefore does not carry pool/claim/context subviews between
blocks and does not add policy/capability to a nine-word provider signature.

Only the system root, policy root, capability scalar and existing scalar
arguments cross edges. Inside each inline block, exactly the original roots
used by that block are borrowed from the system's existing fixed ranges:
pool[40960:53248], claim[53312:65600], context[0:40960]. Original nested loans
remain inside the block. All added loans end in reverse order before that
block's branch, jump or ret. The parent system is not accessed while a derived
view is live. Metadata imports and exports all remain within six machine
words; the new export uses five.

The author statically checks exact operand/call/edge types, constant ranges,
same-parent disjointness where mutation is involved, ended-view uses, and a
zero derived-loan count at every terminator. The new entry has {audit['blocks']}
blocks and {audit['SSA_values_and_parameters']} distinct SSA values/parameters,
within the original2048 current-function capacity. This source check is not
an assertion that the original compiler or a native entry has run.

## Preservation and refusal boundary

Removing appended bodies and the single added export recovers the entire
predecessor b19 source. Removing the per-block literal borrow scaffolding,
restoring original view parameters/edges, and applying inverse SSA renaming
recovers the complete original provider function. The data wrapper's
instructions outside its replaced invoke body are only SSA-renamed.

Raw data admission refusal still occurs before writes. Mlock refusal occurs
later: bc_receipt_begin has already written the192 private receipt bytes at976,
and bc_plan has written128 private plan bytes at816. The original brk state,
official ownership union, publication and active mapping tables are unchanged
before this new refusal; the original bc_failure writes its private receipt.
The closed helper's zero-store statement does not cover these earlier scratch
writes or claim that a whole transaction has been executed.

## Linux and runtime limits

The pinned Linux check_brk_limits calls get_unmapped_area(MAP_FIXED) before
mlock_future_ok. A successful original fixed64-page heap plan is a geometry
condition for this candidate; it is not that Linux placement check. This
source does not fabricate completion of MAP_FIXED/VMA validation.

The caller must supply a genuinely live same-MM policy snapshot, current
resource limits and capability result, held stable under a real exclusive MM
guard. Policy bytes must be disjoint from the entire mutable system and the
live call stack. No authority producer, current-task credential lookup,
locked_vm update, VM_LOCKED installation, later VMA check, architectural return
or active route migration is implemented here. Successful numeric admission
does not prove those obligations or physical publication.

Source {source_id['git_blob']} is {source_id['bytes']} bytes. Its static inventory
is {structure['functions']} functions, {structure['blocks']} blocks,
{structure['value_instructions']} typed value instructions, {structure['call_sites']}
call sites,11 imports and7 exports. The19 external call sites and every original
terminal signature remain unchanged. Expected HIAVMW01 metadata is18 records
and5792 bytes; these are source expectations, not observed compiled bytes.

Authoring executes zero HIA, compiler, linker, native library, provider or
guest entries. The closed helper can be modeled separately with ordinary
bytearrays; the privileged inline path must not be interpreted or replaced
with a provider double for that model.
'''.encode()


def artifacts(inputs):
    source, structure, metadata, audit, provider_inverse, prefix_inverse = compose(inputs)
    sid = identity(source)
    need(re.search(rb'#define\s+EAGAIN\s+11\b', inputs['tests/linux_reference/brk_locked/include/uapi/asm-generic/errno-base.h']) is not None,
         'pinned EAGAIN numeric definition')
    abi = {'schema': 'heptakernel.disk-init-brk-mlock-vm-frame-abi.v1',
           'source': SOURCE_PATH, 'source_sha256': sid['sha256'], 'profile': 'hepta.hia.program.vmviews.v1',
           'new_export': EXPORT, 'exports': metadata['source_export_order'],
           'parameters': ['readbuf', 'mutbuf', 'u64'], 'root_bytes': [192, 65600],
           'scalar': {'name': 'cap_ipc_lock', 'type': 'u64', 'meaning': 'authenticated capable(CAP_IPC_LOCK) Boolean0/1'},
           'machine_argument_words': 5, 'result': 'u64', 'effects': ['privilege', 'read', 'write', 'trap'],
           'metadata': metadata, 'source_counts': structure,
           'predecessor': PINS['src/disk_init_brk_data_vm_frame.hepta'],
           'closed_helper': PINS['src/disk_init_brk_mlock_admission.hepta'],
           'closed_helper_abi': PINS['compatibility/disk-init-brk-mlock-admission-abi.json'],
           'all81_predecessor_bodies_unchanged': True, 'all19_closed_helper_bodies_unchanged': True,
           'full_predecessor_recovered': True, 'original_provider_CFG_inverse_exact': True,
           'public_arity_not_extended_beyond_six_words': True,
           'inline_original_provider': 'native_disk_init_brk_syscall',
           'growth_gate': {'actual_inlined_bc_plan_full_u64_zero_required': True,
                           'full_u64_decision_at': 840, 'only_value': 2,
                           'helper': 'native_disk_init_brk_mlock_admission',
                           'position': 'after bc_plan full-u64 zero and before original decision/bc_receipt_plan',
                           'success_status': 0, 'denial_status': 2,
                           'denial_private_status_u64': 18446744073709551605,
                           'denial_return': 'original bc_failure full-u64 current brk',
                           'other_helper_failures': 'original internal path',
                           'non_growth_helper_calls': 0},
           'borrowed_root_ranges': ROOT_RANGES, 'block_local_loan_rule': audit,
           'unchanged_provider_guards': ['ac_config', 'ac_owner_live', 'ac_state', 'ac_live_table', 'phase0', 'syscall12'],
           'raw_data_prefix_before_original_provider': True, 'no_provider_doubles': True,
           'no_added_external_calls_or_terminal_names': True,
           'denial_preservation': {'raw_data_prefix': 'all system bytes unchanged',
                                  'mlock': 'official brk/owner/publication/active tables unchanged; original private plan/receipt writes retained'},
           'caller_preconditions': ['Stable exclusive genuine MM lifetime and same-task policy/limit/capability provenance.',
                                    'Complete root allocation and policy disjoint from mutable system and live stack.',
                                    'Existing original physical provider and architecture obligations remain unqualified here.'],
           'fixed_heap_is_not_Linux_get_unmapped_area': True,
           'inputs': PINS, 'active_original_entries_changed': False,
           'compiler_calls': 0, 'linker_calls': 0, 'native_entries_executed': 0,
           'provider_entries_executed': 0, 'guest_runs': 0, 'VM_interpreted': False,
           'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    abi_raw = encoded(abi)
    proof = {'schema': 'heptakernel.disk-init-brk-mlock-vm-frame-source-proof.v1',
             'source': sid, 'abi': identity(abi_raw), 'source_counts': structure,
             'method': 'Exact byte-body retention, complete inline CFG inverse, static types/constant ranges/loans and source control-flow.',
             'whole_original_provider': identity(functions(inputs['src/disk_init_brk_data_vm_frame.hepta'])['native_disk_init_brk_syscall'].encode()),
             'original_provider_block_inverses': provider_inverse,
             'original_data_wrapper_instruction_inverses': prefix_inverse,
             'new_entry_static_type_and_loan_audit': audit,
             'unchanged_disjoint_rule': {'source': PINS['tools/hia_link_disjoint_overlay.py'],
                                       'derived_loans_must_end_before_transfer': True,
                                       'no_rule_or_capacity_relaxed': True},
             'ordering': ['original raw minimum/data prefix', 'original config/owner/state/table/phase/number guards',
                          'original bc_receipt_begin', 'original bc_plan with full-u64 zero',
                          'growth-only exact-plan/data/MLock gate', 'original decision and remaining provider CFG'],
             'private_scratch_before_mlock': [[976, 192], [816, 128]],
             'gate_failure_never_reaches': ['bc_prepare_state', 'staged owner copy', 'bc_allocate', 'ac_zero', 'bc_publish', 'bc_commit'],
             'no_nongrowth_mlock_call': True, 'return_type_full_u64': True,
             'no_native_or_privileged_execution': True,
             'scope_limits': ['No Linux get_unmapped_area/MAP_FIXED or complete VMA qualification.',
                              'No authenticity or current-task/credential/limit producer from numeric payload/cap presence.',
                              'No original compiler acceptance or full caller stack qualification in this delivery.',
                              'No active route, physical execution, VM_LOCKED accounting or architectural-return claim.'],
             'full_linux_acceptance': 'HOLD'}
    return {SOURCE_PATH: source, ABI_PATH: abi_raw, PROOF_PATH: encoded(proof),
            DOC_PATH: documentation(sid, structure, audit)}


def write_verified(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            created = True
            stream.write(raw)
        path.chmod(0o600)
        need(path.read_bytes() == raw, 'written bytes self-read')
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input-root', type=Path, required=True)
    parser.add_argument('--output-root', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    own = Path(__file__).read_bytes()
    ast.parse(own)
    inputs = {}
    for name, pin in PINS.items():
        raw = (args.input_root / name).read_bytes()
        need(identity(raw) == pin, 'pinned input ' + name)
        inputs[name] = raw
    outputs = artifacts(inputs)
    for name, raw in outputs.items():
        target = args.output_root / name
        if args.check:
            need(target.read_bytes() == raw, 'deterministic --check ' + name)
        else:
            write_verified(target, raw)
    for name, raw in inputs.items():
        need((args.input_root / name).read_bytes() == raw, 'final input readback')
    for name, raw in outputs.items():
        need((args.output_root / name).read_bytes() == raw, 'final output readback')
    need(Path(__file__).read_bytes() == own, 'final author readback')
    report = {'schema': 'heptakernel.brk-mlock-vm-frame-author.v1', 'status': 'PASS',
              'check': args.check, 'author': identity(own), 'inputs': PINS,
              'outputs': {name: identity(raw) for name, raw in outputs.items()},
              'all_sources_and_outputs_read_back': True, 'static_source_only': True,
              'HIA_model_calls': 0, 'compiler_calls': 0, 'linker_calls': 0,
              'native_entries': 0, 'provider_entries': 0, 'guest_runs': 0}
    raw = encoded(report)
    write_verified(args.receipt, raw)
    print(raw.decode(), end='')


if __name__ == '__main__':
    main()
