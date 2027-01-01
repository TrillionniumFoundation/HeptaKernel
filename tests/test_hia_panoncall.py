#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the isolated privileged prepared-anonymous-init caller compiler.

Arithmetic-only native doubles establish six-word borrowed-view transport and
full-u64 results. Actual anonymous initialization, ownership and publication
require the separate guest campaign; no privileged body runs in this process.
"""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Prepared-anon-call qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import panoncall_contract as contract
import test_hia_vm_views as base
import test_hia_anoncall as oldanon
import hia_link_disjoint_support as disjoint
import hia_link_subviews_support as subviews
import hia_link_views_support as views
from hia_link_scalar_support import gate_call
from hia_view_prelink24 import load_gate

sha = lambda raw: hashlib.sha256(raw).hexdigest()
PROFILE = 'hepta.hia.program.panoncall.v1'
COMPILER_PROFILE = 'hepta.hia.panoncall-compiler.v1'
INIT = 'native_disk_init_prepared_shared_anon_init_v1'
EFFECTS = 'privilege,read,write,trap'
IMPORTS = {INIT: ([6, 6, 7], 1, 30, 1),
           'subview_copy_provider': ([6, 7], 1, 14, 1)}
EXPORTS = {'panoncall_probe': ([7, 7, 7], 1, 30, 0)}
OLD_SOURCES = base.OLD_SOURCES
WEIGHTS = (1, 3, 7, 11, 13, 17)
compile_one = base.compile_one


def probe_source():
    return b'''hia-asm.v1 hepta.hia.program.panoncall.v1 selfhost_elf
exports(panoncall_probe)
import native_disk_init_prepared_shared_anon_init_v1(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)
import subview_copy_provider(readbuf,mutbuf) -> (u64) effects(read,write,trap)
fn panoncall_probe(a:mutbuf,b:mutbuf,c:mutbuf) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(a:mutbuf,b:mutbuf,c:mutbuf)
  zero:usize = const() {"value":0}
  an:usize = buffer.len(a)
  bn:usize = buffer.len(b)
  ar:readbuf = borrow.read_range(a,zero,an)
  br:readbuf = borrow.read_range(b,zero,bn)
  initialized:u64 = call(ar,br,c) {"function":"native_disk_init_prepared_shared_anon_init_v1"}
  _ = loan.end(br)
  _ = loan.end(ar)
  source:readbuf = borrow.read_range(a,zero,an)
  copied:u64 = call(source,c) {"function":"subview_copy_provider"}
  _ = loan.end(source)
  result:u64 = bit.xor(initialized,copied)
  ret(result)
end
'''


def terminal_source_binding():
    source = ROOT / 'src/disk_init_prepared_shared_vm_coordinator_v1.hepta'
    abi = ROOT / 'compatibility/disk-init-prepared-shared-vm-coordinator-v1-abi.json'
    document = json.loads(abi.read_bytes())
    assert sha(source.read_bytes()) == document['source_sha256']
    assert document['exports']['init'] == INIT
    declaration = ('fn ' + INIT + '(pool:readbuf,claim:readbuf,context:mutbuf) -> (u64) '
                   'effects(privilege,read,write,trap) entry(start)')
    assert source.read_text().splitlines().count(declaration) == 1
    return dict(profile=PROFILE, exact_imports={name: dict(parameters=types, result=result,
        effects=effects, scalar_words=6) for name, (types, result, effects) in contract.TERMINALS.items()},
        declared_provider_source_sha256=sha(source.read_bytes()),
        declared_provider_abi_sha256=sha(abi.read_bytes()), complete_name_bytes=len(INIT),
        physical_ownership_proved_by_compiler=False,
        actual_terminal_bodies_bound_here=False, runtime_binding_required=True)


def refusals():
    source = probe_source().decode()
    rows = {}
    for profile in ('hepta.hia.program.v8', 'hepta.hia.program.link-scalar.v1',
                    'hepta.hia.program.link-views.v1', 'hepta.hia.program.subviews.v1',
                    'hepta.hia.program.disjoint.v1', 'hepta.hia.program.vmviews.v1',
                    'hepta.hia.program.userviews.v1', 'hepta.hia.program.anoncall.v1', COMPILER_PROFILE):
        rows['wrong-profile-' + profile.split('.')[-2]] = source.replace(PROFILE, profile, 1)
    rows['payload-executable'] = source.replace(' selfhost_elf\n', ' selfhost_exec\n', 1)
    for name, params, result in ((INIT, 'readbuf,readbuf,mutbuf', 'u64'),):
        decl = f'import {name}({params}) -> ({result}) effects({EFFECTS})'
        for effect in EFFECTS.split(','):
            remaining = ','.join(x for x in EFFECTS.split(',') if x != effect)
            rows[name + '-missing-' + effect] = source.replace(decl, decl.replace(EFFECTS, remaining), 1)
        for index, typ in enumerate(params.split(',')):
            wrong = params.split(','); wrong[index] = 'readbuf' if typ == 'mutbuf' else 'mutbuf'
            rows[name + '-parameter-' + str(index)] = source.replace(decl, decl.replace(params, ','.join(wrong)), 1)
        changes = {
            'scalar-addresses': decl.replace(params, 'u64,u64,u64'),
            'result-width': decl.replace('-> (' + result + ')', '-> (' + ('u32' if result == 'u64' else 'u64') + ')'),
            'arity-short': decl.replace(params, ','.join(params.split(',')[:2])),
            'arity-long': decl.replace(params, params + ',u64'),
            'duplicate-privilege': decl.replace('privilege,read', 'privilege,privilege,read'),
            'allocation': decl.replace('privilege,read', 'alloc,privilege,read'),
            'atomic': decl.replace('privilege,read', 'atomic,privilege,read'),
        }
        for label, changed in changes.items():
            rows[name + '-' + label] = source.replace(decl, changed, 1)
        # Rename declaration and call together: rejection must exercise exact
        # privileged-name admission, not an accidentally unresolved call.
        rows[name + '-unknown-name'] = source.replace(name, name + '_x')
        rows[name + '-same-length-name'] = source.replace(name, name[:-1] + 'X')
    decl = next(line for line in source.splitlines() if line.startswith('fn panoncall_probe('))
    for effect in EFFECTS.split(','):
        remaining = ','.join(x for x in EFFECTS.split(',') if x != effect)
        rows['caller-missing-' + effect] = source.replace(decl, decl.replace(EFFECTS, remaining), 1)
    for name in ('native_usercopy', 'native_disk_init_usercopy', 'native_disk_init_vm_frame',
                 'native_disk_init_anon_zero', 'native_disk_init_anon_publish',
                 'native_disk_init_anon_ownership', 'native_disk_init_anon_init'):
        rows['unadmitted-terminal-' + name] = source.replace(INIT, name)
    rows['raw-hardware-operation'] = source + '''fn raw_hardware() -> (u64) effects(privilege,read,write,trap) entry(start)
block start()
  root:u64 = x86.cr3.read()
  ret(root)
end
'''
    rows['ordinary-transitive-proxy'] = source + '''fn ordinary_proxy(a:mutbuf,b:mutbuf,c:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(a:mutbuf,b:mutbuf,c:mutbuf)
  result:u64 = call(a,b,c) {"function":"panoncall_probe"}
  ret(result)
end
'''
    # Change declaration and call together, exercising the exact allowlist
    # across every byte, especially the final 13 bytes beyond the old matcher.
    for index in range(len(INIT)):
        wrong = INIT[:index] + ('x' if INIT[index] != 'x' else 'y') + INIT[index + 1:]
        rows['privileged-name-byte-' + str(index)] = source.replace(INIT, wrong)
    for count in (1, 24, 31, 32, 33, 44):
        rows['privileged-name-short-' + str(count)] = source.replace(INIT, INIT[:count])
    rows['privileged-name-extra-tail'] = source.replace(INIT, INIT + 'x')
    rows['old-anoncall-payload'] = oldanon.probe_source().decode()
    for name, raw in disjoint.refusals().items():
        rows['loan-' + name] = raw.decode().replace('hepta.hia.program.disjoint.v1', PROFILE, 1)
    assert all(text != source for text in rows.values())
    return {name: text.encode() for name, text in rows.items()}


def arithmetic_source():
    raw = base.transport_terminal_source().decode()
    assert raw.count('  ret(s5)') == 1
    raw = raw.replace('  ret(s5)', '''  marker:u64 = const() {"value":9223372041149743104}
  wide:u64 = bit.or(s5,marker)
  ret(wide)''')
    return raw.encode()


def transport(directory, paths, caller_raw, provider_raw):
    directory.mkdir()
    raw, receipt = compile_one(directory, INIT, paths['kernel'], arithmetic_source(), accepted=True)
    target = directory / (INIT + '-named.o')
    subprocess.run([shutil.which('objcopy'), '--redefine-sym', 'f0=' + INIT,
                    str(directory / (INIT + '.o')), str(target)], check=True, capture_output=True)
    assert contract.elf(target.read_bytes())['sections']['.text']['data'] == contract.elf(raw)['sections']['.text']['data']
    caller = directory / 'caller.o'; caller.write_bytes(caller_raw)
    provider = directory / 'ordinary.o'; provider.write_bytes(provider_raw)
    shared = directory / 'transport.so'
    subprocess.run([shutil.which('ld'), '-shared', '-Bsymbolic', '-z', 'noexecstack',
                    '-o', str(shared), str(caller), str(provider), str(target)],
                   check=True, capture_output=True)
    linked = contract.linked_binding(caller_raw, shared, imports=IMPORTS, exports=EXPORTS)
    library = C.CDLL(str(shared)); function = library.panoncall_probe
    function.argtypes = [C.c_void_p, C.c_size_t] * 3; function.restype = C.c_uint64
    observations = []; total = 0
    for n in (0, 1, 7, 31, 32, 63, 64, 192):
        for m in (0, n + 3):
            a_raw = bytes((i * 19 + n) & 255 for i in range(n))
            b_raw = bytes((i * 37 + 11) & 255 for i in range(97))
            c_raw = bytes((i * 13 + 101) & 255 for i in range(m))
            a, b, c = base.Guarded(a_raw, 0x91), base.Guarded(b_raw, 0x37), base.Guarded(c_raw, 0xd5)
            args = (a.pointer, a.size, b.pointer, b.size, c.pointer, c.size)
            weighted = sum(x * w for x, w in zip(args, WEIGHTS)) & ((1 << 64) - 1)
            expected = (weighted | 0x8000000100000000) ^ (n + 3 * m)
            actual = function(*args)
            after = a_raw[:min(n, m)] + c_raw[min(n, m):]
            assert actual == expected and actual & (1 << 63) and actual & (1 << 32)
            assert (a.read(), b.read(), c.read()) == (a_raw, b_raw, after)
            total += n + 97 + m
            observations.append(dict(source_bytes=n, destination_bytes=m, result=actual,
                expected_result=expected, complete_input_sha256=sha(a.read()+b.read()),
                complete_output_sha256=sha(c.read()), guard_bytes=192))
    (directory / 'observations.json').write_text(json.dumps(observations, indent=2, sort_keys=True)+'\n')
    return dict(native_probe_calls=len(observations),
        admitted_arithmetic_terminal_calls=len(observations),
        actual_privileged_terminal_calls=0, exact_root_bytes_compared=total,
        guard_bytes_checked=192*len(observations), compiled_test_double=receipt,
        linked_binding=linked, full_u64_result_high_bits_preserved=True,
        test_double_is_not_anonymous_initialization_or_publication=True)

def qualify(directory, paths):
    directory = Path(directory); directory.mkdir(parents=True, exist_ok=False)
    paths = {name: Path(value).resolve() for name, value in paths.items()}
    report = dict(schema='heptakernel.panoncall-qualification.v1', status='FAIL',
        guest_executions=0, actual_privileged_terminal_calls=0, source_refusals=[],
        old_profile_objects={}, capacity_cases=[], ordinary_native_gate_unchanged=True,
        unified_mixed_gate_qualified=False, physical_ownership_proved=False, full_linux_acceptance='HOLD')
    def save():
        (directory/'report.json').write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    try:
        source = probe_source()
        first, a = compile_one(directory, 'probe', paths['compiler'], source, accepted=True)
        second, b = compile_one(directory, 'probe-repeat', paths['compiler'], source, accepted=True)
        assert first == second
        report.update(probe=contract.inspect_object(first, imports=IMPORTS, exports=EXPORTS),
            identical_probe_compiles=[a,b], terminal_source_binding=terminal_source_binding())
        for name, invalid in refusals().items():
            _, row = compile_one(directory, 'refuse-'+name, paths['compiler'], invalid, accepted=False)
            report['source_refusals'].append(row)
        for name in ('bridge','kernel','views','subviews','disjoint','core','vmviews','userviews','anoncall'):
            _, row = compile_one(directory, 'old-compiler-refuses-'+name, paths[name], source, accepted=False)
            report['source_refusals'].append(row)
        for effects in ('read,privilege,write,trap','read,write,privilege,trap','trap,write,read,privilege'):
            changed, row = compile_one(directory, 'effect-order-'+str(len(report.get('effect_orders',[]))),
                paths['compiler'], source.replace(EFFECTS.encode(), effects.encode()), accepted=True)
            assert changed == first
            report.setdefault('effect_orders',[]).append(row)
        for name, relative, profile in OLD_SOURCES:
            original = (ROOT/relative).read_bytes()
            old, a = compile_one(directory, name+'-old', paths[profile], original, accepted=True)
            new, b = compile_one(directory, name+'-new', paths['compiler'], original, accepted=True)
            assert old == new
            report['old_profile_objects'][name] = dict(source=relative, source_sha256=sha(original),object_sha256=sha(new),old=a,new=b)
        old_image, row = compile_one(directory,'old-disjoint-self-rebuild',paths['compiler'],paths['disjoint_source'].read_bytes(),accepted=True)
        assert old_image == paths['disjoint'].read_bytes(); report['old_disjoint_self_rebuild']=row
        cases = [('new-payload','compiler',PROFILE,8192,False),
                 ('old-payload','compiler','hepta.hia.program.disjoint.v1',8192,False),
                 ('new-compiler','compiler',COMPILER_PROFILE,10240,True),
                 ('bridge-new','bridge',COMPILER_PROFILE,10240,True)]
        for profile in ('hepta.hia.link-compiler.v1','hepta.hia.view-link-compiler.v1',
                        'hepta.hia.subview-compiler.v1','hepta.hia.disjoint-compiler.v1'):
            cases.append((profile.split('.')[-2],'compiler',profile,10000,True))
        for name, selected, profile, limit, executable in cases:
            for count, accepted in ((limit,True),(limit+1,False)):
                _, row = compile_one(directory,'capacity-'+name+'-'+str(count),paths[selected],
                    base.pressure_source(count,profile=profile,executable=executable),accepted=accepted)
                report['capacity_cases'].append(dict(row,profile=profile,instructions=count,accepted=accepted))
        provider_source=subviews.copy_provider()
        provider,a=compile_one(directory,'ordinary-provider-old',paths['views'],provider_source,accepted=True)
        changed,b=compile_one(directory,'ordinary-provider-new',paths['compiler'],provider_source,accepted=True)
        assert provider==changed
        report['old_profile_objects']['copy-provider']=dict(source='authored-copy-fixture',source_sha256=sha(provider_source),object_sha256=sha(provider),old=a,new=b)
        records=views.abi_records(directory/'ordinary-provider-new.o')
        report['ordinary_provider_binding']=contract.bind_ordinary_providers(report['probe'],records)
        report['transport']=transport(directory/'transport',paths,first,provider)
        with patch.multiple(base,contract=contract,IMPORTS=IMPORTS,EXPORTS=EXPORTS):
            report['metadata_controls']=base.metadata_controls(first)
        formatted,_=compile_one(directory,'new-format-only-provider',paths['compiler'],
            provider_source.replace(b'hepta.hia.program.link-views.v1',PROFILE.encode(),1),accepted=True)
        assert contract.elf(formatted)['sections']['.text']['data']==contract.elf(provider)['sections']['.text']['data']
        gate_dir=directory/'ordinary-gate';gate_dir.mkdir()
        library,gate,gate_receipt=load_gate(gate_dir,paths['core'])
        observations=[]
        for name,objects,accepted in [('ordinary-provider',[provider],True),('new-format-without-imports',[formatted],False),('privileged-probe',[first],False)]:
            payload=views.bundle(objects);code,answer,workspace=gate_call(gate,payload)
            for suffix,data in [('input',payload),('output',answer),('workspace',workspace)]:
                (gate_dir/(name+'.'+suffix)).write_bytes(data)
            assert (code==0)==accepted
            if not accepted:assert answer==b'\xa5'*256
            observations.append(dict(name=name,code=code,input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace)))
        long_checks = [row for row in report['source_refusals']
                       if row['name'].startswith('refuse-privileged-name-')]
        assert len(long_checks) == 52
        report.update(status='PASS',ordinary_gate=gate_receipt,gate_observations=observations,
            long_name_checks=dict(name_bytes=45, chunks=[32,13], byte_mutations=45,
                                  short_names=6, extended_names=1, actual_refusals=long_checks),
            compiler_source_refusals=len(report['source_refusals']),capacity_refusals=sum(not row['accepted'] for row in report['capacity_cases']),
            old_profile_objects_byte_identical=len(report['old_profile_objects']),old_disjoint_compiler_byte_identical=True,
            old_payload_limit=8192,new_payload_limit=8192,old_compiler_source_limit=10000,new_compiler_source_limit=10240)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir','kernel-compiler-dir','views-compiler-dir','subviews-compiler-dir','disjoint-compiler-dir','vm-views-compiler-dir','user-views-compiler-dir','anoncall-compiler-dir','core-compiler','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    import bootstrap_hia_panoncall as bootstrap
    selected=bootstrap.validate_compiler(args.compiler_dir)
    paths=dict(compiler=args.compiler_dir/'compiler-rebuilt-2',bridge=args.compiler_dir/'bridge/compiler-rebuilt',
        kernel=args.kernel_compiler_dir/'compiler-rebuilt-2',views=args.views_compiler_dir/'compiler-rebuilt-2',
        subviews=args.subviews_compiler_dir/'compiler-rebuilt-2',disjoint=args.disjoint_compiler_dir/'compiler-rebuilt-2',
        disjoint_source=args.disjoint_compiler_dir/'candidate/candidate-self.hepta',core=args.core_compiler,
        vmviews=args.vm_views_compiler_dir/'compiler-rebuilt-2',
        userviews=args.user_views_compiler_dir/'compiler-rebuilt-2',
        anoncall=args.anoncall_compiler_dir/'compiler-rebuilt-2')
    before=bootstrap.identities();report=qualify(args.output,paths)
    assert before==bootstrap.identities() and selected==bootstrap.validate_compiler(args.compiler_dir)
    print(json.dumps(dict(status=report['status'],compiler_source_refusals=report['compiler_source_refusals'],
        native_probe_calls=report['transport']['native_probe_calls']),sort_keys=True))


if __name__=='__main__':main()
