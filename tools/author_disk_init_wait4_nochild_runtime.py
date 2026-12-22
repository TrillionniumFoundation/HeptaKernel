#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the wait4 no-child default entry and preserve the original 101-object proof."""
from __future__ import annotations
import argparse
import ast
import builtins
import hashlib
import json
from pathlib import Path
import symtable

ROOT = Path(__file__).resolve().parents[1]
COMMIT = '0956416dfd9789696ed1ccac06ba23f29cd96f2f'
ORIGINALS = {
    'arch/x86_64/disk_init_callback_dispatch_boot.S': (22787, '06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8'),
    'arch/x86_64/disk_init_boot.ld': (1116, '3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf'),
    'tools/check_disk_init_syscall_exit_stack.py': (65877, 'c1d33118b0a922c7e299c0aecef36da95d6faa8e5d4d7f81e7015ad435b5e764'),
    'tools/check_disk_init_callback_dispatch_stack.py': (14663, 'b72dac917a9a3bc9ac277d29a8237bd39b16d1f434ed20a21948827905418a1c'),
}
BOOT = ROOT / 'arch/x86_64/disk_init_wait4_nochild_boot.S'
LINKER = ROOT / 'arch/x86_64/disk_init_wait4_nochild_boot.ld.in'
STACK = ROOT / 'tools/check_disk_init_wait4_nochild_stack.py'
CALLBACK = ROOT / 'tools/check_disk_init_wait4_nochild_callback_stack.py'
OLD_CALL = b'    call native_disk_init_usercopy_frame\n'
NEW_CALL = b'    call native_disk_init_wait4_nochild_frame\n'
TOKEN = '@WAIT4_CANDIDATE@'
OWNED_SECTION = '.hia.uabi.wait4_nochild'
METADATA_BLOCK = ('    .hia.uabi.wait4_nochild 0 : { KEEP("@WAIT4_CANDIDATE@"(.hia.uabi)) } :NONE\n'
                  '    .hia.uabi 0 : { *(.hia.uabi) } :NONE\n')


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=digest(raw))


def check_originals():
    result = {}
    for relative, (size, expected) in ORIGINALS.items():
        raw = (ROOT / relative).read_bytes()
        require(len(raw) == size and digest(raw) == expected, 'Fixed original differs: ' + relative)
        result[relative] = identity(ROOT / relative)
    return result


def rendered_stack(original):
    """Keep original function bodies, with an explicit new target/schema and author check."""
    source = original.decode()
    selected = {node.name: ast.get_source_segment(source, node) for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef) and node.name in {'bind_callback', 'prove'}}
    require(set(selected) == {'bind_callback', 'prove'}, 'Original function inventory differs')
    tables = {t.get_name(): t for t in symtable.symtable(source, '<original>', 'exec').get_children()}
    globals_used = {name for function in selected for name in tables[function].get_identifiers()
                    if tables[function].lookup(name).is_global()}
    aliases = sorted(globals_used - set(dir(builtins)) - {
        'BRIDGE_EXPORT', 'bind_callback', 'source_paths', '__file__', 'ROOT'})
    header = '''#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate default wait4 no-child syscall proof, derived by its pinned author.

Original capture, physical-root, dispatcher, exit and stack-margin checks
remain. The bridge target and result schema are explicitly different.
No original checker is modified; this static proof grants no guest credit.
"""
from __future__ import annotations
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait4 no-child syscall proof requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_syscall_exit_stack as original
import author_disk_init_wait4_nochild_runtime as author
author.check_originals()

'''
    header += '\n'.join(name + ' = original.' + name for name in aliases) + '\n'
    header += "BRIDGE_EXPORT = 'native_disk_init_wait4_nochild_frame'\n\n\n"
    header += '''def source_paths(*, callback_kind='legacy'):
    return set(original.source_paths(callback_kind=callback_kind)) | {
        Path(__file__).resolve(), Path(author.__file__).resolve(), author.BOOT, author.LINKER}


'''
    proof = selected['prove']
    # The original proof and candidate live in distinct immutable repositories.
    # Absolute keys preserve each original receipt/re-read without rebinding the
    # imported original module's ROOT or excluding any original source input.
    for old, new, count in (
            ('str(path.relative_to(ROOT))', 'str(path.resolve())', 2),
            ('identity(ROOT/relative)', 'identity(Path(relative))', 1),
            ('str(Path(__file__).resolve().relative_to(ROOT))', 'str(Path(__file__).resolve())', 1),
            ('str(POLICY.relative_to(ROOT))', 'str(POLICY.resolve())', 1)):
        require(proof.count(old) == count, 'Original source-receipt key differs: ' + old)
        before = proof
        proof = proof.replace(old, new)
        require(proof.replace(new, old) == before, 'Source-receipt path inverse differs')
    marker = "    require(expected_exit_kind in KINDS, 'unsupported explicit exit proof kind')"
    require(proof.count(marker) == 1, 'Original proof entry differs')
    proof = proof.replace(marker, '    author.check()\n' + marker, 1)
    marker = '    bound_objects=bind_original_objects(images,rows,s)'
    require(proof.count(marker) == 1, 'Original native binding entry differs')
    extra = '''
    require(len(rows)==len(bound_objects)==102, 'wait4 no-child stack requires the full 102-object image')
    owned=[row for row in bound_objects if BRIDGE_EXPORT in row['exports']]
    require(len(owned)==1 and owned[0]['exports']=={BRIDGE_EXPORT:s[BRIDGE_EXPORT]},
            'wait4 no-child bridge lacks a unique complete native owner')
    for image in images:
        symbol=image['symbols'][BRIDGE_EXPORT]
        require(symbol['value']==s[BRIDGE_EXPORT] and symbol['info']==18 and symbol['other']==0 and
                symbol['section']==image['sections']['.text']['index'] and symbol['size']>0 and
                owned[0]['text_base']<=symbol['value']<symbol['value']+symbol['size']<=
                owned[0]['text_base']+owned[0]['text_bytes'],
                'actual wait4 no-child bridge symbol is not fully inside its bound executable object')'''
    proof = proof.replace(marker, marker + extra, 1)
    for old, new in (
            ('heptakernel.disk-init-syscall-exit-stack-proof.v2', 'heptakernel.disk-init-wait4-nochild-stack-proof.v1'),
            ('heptakernel.disk-init-syscall-exit-stack-proof.v3', 'heptakernel.disk-init-wait4-nochild-stack-proof.v2')):
        require(proof.count(old) == 1, 'Original proof result schema differs')
        proof = proof.replace(old, new, 1)
    return (header + selected['bind_callback'] + '\n\n\n' + proof + '\n').encode()


def rendered_callback(original):
    source=original.decode()
    selected=[ast.get_source_segment(source,node) for node in ast.parse(source).body
              if isinstance(node,ast.FunctionDef) and node.name=='prove']
    require(len(selected)==1,'Original callback proof inventory differs')
    proof=selected[0]
    for old,new,count in (
            ('str(path.relative_to(ROOT))','str(path.resolve())',2),
            ('identity(ROOT/name)','identity(Path(name))',1),
            ('str(POLICY.relative_to(ROOT))','str(POLICY.resolve())',1),
            ('previous=prior.prove(executable,physical_binding,',
             'previous=selected_syscall.prove(executable,physical_binding,',1)):
        require(proof.count(old)==count,'Original callback dependency differs: '+old)
        before=proof;proof=proof.replace(old,new)
        require(proof.replace(new,old)==before,'Callback proof inverse differs')
    header='''#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve the full original dispatcher/RET proof after the new wait4 proof.

The original module, dispatcher, finish provider and every original condition
remain unchanged. Only the preceding syscall proof selects the new entry.
"""
from __future__ import annotations
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Wait4 callback proof requires assertions')
import check_disk_init_callback_dispatch_stack as original
import check_disk_init_wait4_nochild_stack as selected_syscall
import author_disk_init_wait4_nochild_runtime as author
author.check_originals()
prior,component=original.prior,original.component
stack,image_binding=original.stack,original.image_binding
sha,identity,require=original.sha,original.identity,original.require
json=original.json
EXPORT,PROVIDER,POLICY=original.EXPORT,original.PROVIDER,original.POLICY
load_policy,bind_restore=original.load_policy,original.bind_restore
SCHEMA='heptakernel.disk-init-wait4-nochild-callback-stack-proof.v1'


def source_paths():
    return set(original.source_paths()) | set(selected_syscall.source_paths(callback_kind='native-dispatch')) | {
        Path(__file__).resolve(),Path(author.__file__).resolve(),author.BOOT,author.LINKER}


'''
    return (header+proof+'\n').encode()


def render():
    check_originals()
    boot = (ROOT / 'arch/x86_64/disk_init_callback_dispatch_boot.S').read_bytes()
    require(boot.count(OLD_CALL) == 1 and NEW_CALL not in boot, 'Original bridge call count differs')
    linker = (ROOT / 'arch/x86_64/disk_init_boot.ld').read_text()
    require(linker.endswith('\n}\n') and TOKEN not in linker and '.hia.uabi' not in linker,
            'Original linker section layout differs')
    return {BOOT: boot.replace(OLD_CALL, NEW_CALL, 1),
            LINKER: (linker[:-2] + METADATA_BLOCK + '}\n').encode(),
            STACK: rendered_stack((ROOT / 'tools/check_disk_init_syscall_exit_stack.py').read_bytes()),
            CALLBACK: rendered_callback((ROOT / 'tools/check_disk_init_callback_dispatch_stack.py').read_bytes())}


def descriptor_pattern(descriptor):
    require(type(descriptor) is int and descriptor >= 0, 'Expected a sealed descriptor integer')
    # A literal ld filename implicitly loads the object before the CLI list.
    # Decimal singleton classes select an existing FD without reordering it.
    return '/proc/self/fd/' + ''.join('[' + digit + ']' for digit in str(descriptor))


def linker_bytes(descriptor):
    template = LINKER.read_bytes()
    require(template == render()[LINKER] and template.count(TOKEN.encode()) == 1,
            'Derived linker template differs')
    pattern = descriptor_pattern(descriptor).encode()
    result = template.replace(TOKEN.encode(), pattern, 1)
    require(result.replace(pattern, TOKEN.encode(), 1) == template, 'Linker substitution is not invertible')
    return result


def check():
    originals = check_originals()
    expected = render()
    for path, content in expected.items():
        require(path.read_bytes() == content, 'Complete derived source differs: ' + str(path.relative_to(ROOT)))
    raw = BOOT.read_bytes()
    require(raw.count(NEW_CALL) == 1 and OLD_CALL not in raw and
            raw.replace(NEW_CALL, OLD_CALL, 1) == (ROOT / 'arch/x86_64/disk_init_callback_dispatch_boot.S').read_bytes(),
            'Observer inverse differs from the complete original')
    return dict(schema='heptakernel.disk-init-wait4-nochild-runtime-source.v1', status='SOURCE_BOUND',
        original_commit=COMMIT, originals=originals,
        derived={str(p.relative_to(ROOT)): identity(p) for p in expected},
        observer_changes=1, observer_change='native_disk_init_usercopy_frame to native_disk_init_wait4_nochild_frame',
        complete_observer_inverse=True, original_linker_constraints_preserved=True,
        new_metadata_section=OWNED_SECTION, original_metadata_section='.hia.uabi',
        metadata_is_nonallocated=True, original_checker_unchanged=True,
        copied_stack_functions=['bind_callback', 'prove'], stack_margin_multiple=3,
        copied_callback_proof='complete original prove body; selected preceding syscall proof only',
        original_callback_policy_restore_and_finish_checks=True,
        stack_source_keys='canonical absolute paths across retained and candidate repositories',
        stack_reserve_bytes=4096, guest_executions=0, runtime_qualified=False,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='read and verify every derived source')
    parser.add_argument('--write', action='store_true', help='write only the four new derived files')
    args = parser.parse_args(argv)
    if args.write:
        for path, raw in render().items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
    print(json.dumps(check(), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
