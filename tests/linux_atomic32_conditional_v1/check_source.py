#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check frozen source, original C extraction and finite data plan; no native calls."""
from __future__ import annotations
import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 conditional source checks require assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SOURCE_SHA = '28205f14415e71bae81994286df3eb08a9b1282ee25b86dc936c29795a62041a'
AUTHOR_SHA = 'f9f771eebe81615c2a244d5762eb2f14c3766889284625cf7103930d3653c25d'
ABI_SHA = '6c226dc314c9177af73faceae83b7085464f6613995525d4be5a697a25a751e0'
PLAN_SHA = '4a50c168d4ef2cc771a06b3054a3852d643b9bf023bd910a498276e6a386a9d5'
PREFIX = "/* SPDX-License-Identifier: GPL-2.0-only */\n/* Exact original Linux fallback bodies; pinned full header and selected x86 branches. */\n\n#if !defined(arch_atomic_cmpxchg) || !defined(arch_atomic_try_cmpxchg)\n# error \"Pinned x86 atomic32 cmpxchg and try_cmpxchg branches are required\"\n#endif\n#if defined(arch_atomic_fetch_add_unless) || defined(arch_atomic_add_unless) || \\\n    defined(arch_atomic_inc_not_zero) || defined(arch_atomic_dec_if_positive) || \\\n    defined(arch_atomic_inc_unless_negative) || defined(arch_atomic_dec_unless_positive)\n# error \"The six pinned generic conditional fallback branches are required\"\n#endif\n\n"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))
def save(path, value):
    with path.open('x') as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2) + '\n')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    source = ROOT/'src/linux_atomic32_conditional_v1.hepta'
    author = ROOT/'tools/author_linux_atomic32_conditional_v1.py'
    abi_path = ROOT/'compatibility/linux-atomic32-conditional-v1-abi.json'
    plan_path = ROOT/'tests/linux_atomic32_conditional_v1/plan.py'
    for path, expected in [(source,SOURCE_SHA),(author,AUTHOR_SHA),(abi_path,ABI_SHA),(plan_path,PLAN_SHA)]:
        assert identity(path)['sha256'] == expected, path
    abi = json.loads(abi_path.read_text())
    assert abi['schema'] == 'heptakernel.linux-atomic32-conditional-abi.v1'
    assert abi['source_sha256'] == SOURCE_SHA
    assert abi['profile'] == 'hepta.hia.program.kcas32.v1'
    author_tree = ast.parse(author.read_bytes())
    values = [ast.literal_eval(node.value) for node in author_tree.body
              if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='SOURCE' for t in node.targets)]
    assert values == [source.read_text()]
    text = source.read_text()
    assert text.startswith('hia-asm.v1 hepta.hia.program.kcas32.v1 selfhost_elf\nexports(f0,f1,f2,f3,f4,f5)\n')
    assert text.count('x86.atomic.cmpxchg32(') == 8 and 'cmpxchg64' not in text
    bodies = text.split('fn ')[1:]
    assert len(bodies) == 6
    for body in bodies:
        names = []
        for arguments in re.findall(r'^block \w+\(([^)]*)\)',body,re.M):
            names.extend(arg.split(':')[0] for arg in arguments.split(',') if arg)
        names.extend(re.findall(r'^  (\w+):(?:u64|bool) =',body,re.M))
        assert len(names) == len(set(names)), 'Repeated function SSA definition'
    reference = abi['reference']
    header_path = ROOT/reference['full_fallback']['retained_path']
    header = header_path.read_bytes()
    assert len(header) == reference['full_fallback']['bytes']
    assert sha(header) == reference['full_fallback']['sha256']
    bodies = []
    for row in reference['exact_functions']:
        matches = re.findall(rb'static __always_inline (?:int|bool)\n' + row['name'].encode() +
                             rb'\([^\n]*\)\n\{\n[\s\S]*?\n\}\n',header)
        assert len(matches) == 1 and len(matches[0]) == row['bytes']
        assert sha(matches[0]) == row['sha256']
        bodies.append(matches[0])
    retained = ROOT/reference['extraction']['path']
    assert retained.read_bytes() == PREFIX.encode() + b'\n'.join(bodies)
    assert identity(retained)['sha256'] == reference['extraction']['sha256']
    architecture = ROOT/reference['architecture_header']['retained_path']
    architecture_bytes = architecture.read_bytes()
    assert len(architecture_bytes) == reference['architecture_header']['bytes']
    assert sha(architecture_bytes) == reference['architecture_header']['sha256']
    macros = set(re.findall(rb'^#\s*define\s+(arch_atomic_\w+)\b',architecture_bytes,re.M))
    assert b'arch_atomic_cmpxchg' in macros and b'arch_atomic_try_cmpxchg' in macros
    for row in abi['exports']:
        assert row['linux'].replace('raw_', 'arch_').encode() not in macros
    ast.parse(plan_path.read_bytes())
    spec = importlib.util.spec_from_file_location('frozen_atomic32_conditional_plan',plan_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    plan = module.plan()
    assert plan['schema'] == 'heptakernel.linux-atomic32-conditional-plan.v1'
    assert plan['input_generation_only'] is True and plan['new_native_calls'] == 0
    assert len(plan['sequential']) == 4424 and len(plan['parallel']) == 16
    assert plan['planned_total_returns_per_side'] == 8520
    assert all(0 <= row['return_value'] <= 0xffffffff and 0 <= row['counter'] <= 0xffffffff
               for row in plan['sequential'])
    serialized = (json.dumps(plan,sort_keys=True,indent=2)+'\n').encode()
    report = dict(schema='heptakernel.linux-atomic32-conditional-source-check.v1',
        status='PASS', qualification_level='SOURCE_AND_GENERATED_INPUTS_ONLY',
        source=identity(source), author=identity(author), abi=identity(abi_path),
        original_full_header=identity(header_path), original_x86_header=identity(architecture),
        exact_original_functions=reference['exact_functions'], extraction=identity(retained),
        source_function_count=6, source_cmpxchg32_sites=8, unique_function_ssa_names=True,
        selected_generic_branches_confirmed=True, plan_source=identity(plan_path),
        generated_plan=dict(bytes=len(serialized),sha256=sha(serialized),
            sequential_cases=4424,eight_thread_trials=16,planned_returns_per_side=8520),
        hia_compiler_invocations=0,c_compiler_invocations=0,native_subject_calls=0,
        native_reference_calls=0,guest_executions=0,full_linux_acceptance='HOLD')
    if args.output is not None:
        output = args.output.resolve()
        assert not output.exists() and not output.is_relative_to(ROOT)
        output.mkdir(parents=True,exist_ok=False)
        with (output/'plan.json').open('xb') as stream:
            stream.write(serialized)
        save(output/'report.json',report)
    print(json.dumps(report,sort_keys=True))

if __name__ == '__main__':
    main()
