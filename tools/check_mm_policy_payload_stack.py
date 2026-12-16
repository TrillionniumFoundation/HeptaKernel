#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only stack analysis of the exact original MM-policy payload object.

The compiler emits a reuse-only private formatter that the public builder never
calls. Analyze its bytes separately; do not credit them to the public call graph.
Only verified Python analysis sources and read-only objdump execute here.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stack analysis requires enabled assertions')
ROOT = Path(__file__).resolve().parents[1]
LEGACY_IDENTITY = {'bytes': 43635, 'sha256': 'f462d99ca20f42ec04ebc25ac215df024a8d4fbd81b54ff6aba0cc1444586d07', 'git_blob': '6e9e75f1a4e3293e481e36c28636c350fd8a39bc'}
PROFILE = json.loads(r'''{
  "abi_path": "compatibility/disk-init-mm-policy-payload-abi.json",
  "abi_schema": "heptakernel.disk-init-mm-policy-payload-abi.v1",
  "compile_schema": "heptakernel.disk-init-mm-policy-payload-compile.v1",
  "entry": 34838,
  "export": "native_disk_init_mm_policy_payload",
  "function_starts": [
    0,
    2159,
    6019,
    7874,
    8074,
    8875,
    9421,
    11307,
    26852,
    27163,
    27514,
    27865,
    30286,
    31251,
    32102,
    33954,
    34838
  ],
  "instructions": 5510,
  "local_source_call_sites": 89,
  "machine_argument_words": 6,
  "metadata_sha256": "de4e9e26182500f14a2231b0e23351c9077719ff2d2aa2d1de60b587975e717a",
  "object_bytes": 36056,
  "object_git_blob": "9f0c56f726ed360506607dece7a082e08e076246",
  "object_sha256": "120b2d5ae883db90900c0e519848502bf331fa4fcbebc0c6ddc0900b55aa6a07",
  "parameters": [
    6,
    6,
    7
  ],
  "proof_path": "compatibility/disk-init-mm-policy-payload-static-proof.json",
  "source_bytes": 48007,
  "source_function_names": [
    "native_disk_init_mm_policy_payload",
    "mm_policy_observations_validate",
    "mm_policy_payload_format_validate",
    "mm_policy_read_word",
    "mm_policy_copy_observations",
    "elf_accounting_header_profile",
    "elf_accounting_publish",
    "elf_accounting_admit",
    "read16",
    "read32",
    "read64",
    "layout_policy",
    "layout_read",
    "elf_accounting_store64",
    "mm_policy_brk_valid_state",
    "brk_read_word"
  ],
  "source_parameters": [
    "readbuf",
    "readbuf",
    "mutbuf"
  ],
  "source_path": "src/disk_init_mm_policy_payload.hepta",
  "source_pins": {
    ".github/workflows/native-hia-mm-policy-payload.yml": {
      "bytes": 20608,
      "git_blob": "5a1428be886dbb03f3b466e9156b121bc3c9630c",
      "sha256": "592dd30a853fec9fbc1e104c8147808bf78dfaca02d28ca2929f16ad37189a58"
    },
    "compatibility/disk-init-brk-plan-abi.json": {
      "bytes": 8553,
      "git_blob": "98488b3cd8f1dc1740e8c037fdeac8f939b8187e",
      "sha256": "22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1"
    },
    "compatibility/disk-init-data-rlimit-snapshot-abi.json": {
      "bytes": 11904,
      "git_blob": "fd32fc684927f44c08c29aff6b9c3d4f0e9ca898",
      "sha256": "71420ae434d27ca3e7520e59eacf85d8e44041b6a810bafd33f309110724fd48"
    },
    "compatibility/disk-init-elf-accounting-abi.json": {
      "bytes": 10136,
      "git_blob": "a99484286d24d7c8a8a65c470ea187e4677856f3",
      "sha256": "91693f06872285b0a6fa23bbe5aba4e1f64914ef94d120c62c0603ee9963cd07"
    },
    "compatibility/disk-init-mm-policy-payload-abi.json": {
      "bytes": 18569,
      "git_blob": "c00260d0697caa0fe2ad576f0b0d31c4e53c1169",
      "sha256": "e0dda8e18f5153f7c40e40bb37113964b24be8fb8ac05e936b63418ed56bb303"
    },
    "compatibility/disk-init-mm-policy-payload-static-proof.json": {
      "bytes": 37751,
      "git_blob": "429b1821fcb3c1aaa72be6b500739fad2b0e033e",
      "sha256": "0b21277f69c1711fcdb1c6f2486e15998eb32c410f7a08c63cf1ab3534d01c21"
    },
    "compatibility/disk-init-shared-vm-coordinator-contract.json": {
      "bytes": 10785,
      "git_blob": "80652761c06583c9b2c590777d1b789b06f7a1c4",
      "sha256": "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c"
    },
    "compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "compatibility/linux-mlock-future-abi.json": {
      "bytes": 11652,
      "git_blob": "7f3818b1039315042cb05cd51270f3a2cfcb6116",
      "sha256": "02aded105f117c9abf550244f9dffff2fdb99c1100f4f18d1dc058cf1b35b77f"
    },
    "compatibility/linux-source-lock.json": {
      "bytes": 2595,
      "git_blob": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
      "sha256": "6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27"
    },
    "compatibility/task-terminal-wait-abi.json": {
      "bytes": 7285,
      "git_blob": "8f58387d296d8013efe3cdc8336e96a2c5e209c8",
      "sha256": "5adde66fd226165e619d8390e669c90e7f9b3f2a5e4dd84107c8d9418509b0fd"
    },
    "docs/disk-init-mm-policy-payload.md": {
      "bytes": 15037,
      "git_blob": "77b838136642a11f7231c5c52be6103187655a29",
      "sha256": "eaa8b0032e4851a847bf79d0fd1ec93f521de103d13a71295bdb87b5b43ad610"
    },
    "src/disk_init_brk_plan.hepta": {
      "bytes": 23253,
      "git_blob": "8e21f07008993d3a0522e86b69d9a23bc49e0f21",
      "sha256": "009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29"
    },
    "src/disk_init_elf_accounting.hepta": {
      "bytes": 32146,
      "git_blob": "23fe59204a9e81c0a0f4ba15a53c42299bfa0752",
      "sha256": "4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543"
    },
    "src/disk_init_mm_policy_payload.hepta": {
      "bytes": 48007,
      "git_blob": "1bac77bc92323f375e7e7fe0fe8924078b16ceb1",
      "sha256": "4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb"
    },
    "src/disk_init_shared_vm_coordinator.hepta": {
      "bytes": 194048,
      "git_blob": "6b55d9d7baa7cb4a9b60c09351446335a36e4700",
      "sha256": "34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba"
    },
    "tools/author_disk_init_data_rlimit_snapshot.py": {
      "bytes": 51400,
      "git_blob": "6156c63de69a1354cdff0b763d19fd4ac703b39d",
      "sha256": "9d858ee432b326f7ad60603f7347ce4df98cf34b7b3ea85d7fb58f80cde5b8d5"
    },
    "tools/author_disk_init_mm_policy_payload.py": {
      "bytes": 71308,
      "git_blob": "f7bd535a8cab1b5349c8d74eb8a1705c563378c3",
      "sha256": "ae8164004685e604a1c1d998979307553420f40827af47529e03e093c86ea5fb"
    },
    "tools/bootstrap_hia_link_views.py": {
      "bytes": 8292,
      "git_blob": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
      "sha256": "9d32791c14e4a71ef4751d66968099939823c44974e871ebc705194d1454434e"
    },
    "tools/check_disk_init_mm_policy_payload_compile.py": {
      "bytes": 18584,
      "git_blob": "b8d01da4580892a17fa5760d7146baebc4a4deee",
      "sha256": "d8604f75131cde0924804010e1fc58c0665476f924306f46734a20706709049b"
    },
    "tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "tools/hia_linux_scalar_compile.py": {
      "bytes": 29153,
      "git_blob": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
      "sha256": "18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd"
    },
    "tools/hia_linux_views_compile.py": {
      "bytes": 24561,
      "git_blob": "42d654f749dea80cf8b0516838dc45495df65a36",
      "sha256": "bd4329d077b697c24a4575c74563e0458dbc79b73fedbfdad20b581101f367ad"
    }
  },
  "source_sha256": "4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb",
  "text_bytes": 34939,
  "text_sha256": "f9a63324b89d35ec1c0a0426fa9044e6cb019c1da1f7acb3846db9e19c1fe622",
  "trap_sites": 33
}''')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity_bytes(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def load_utilities(path):
    require(path.is_file() and not path.is_symlink(), 'regular frozen analysis source required')
    raw = path.read_bytes()
    require(identity_bytes(raw) == LEGACY_IDENTITY, 'exact previous component analyzer source')
    name = '_verified_views_stack_utilities_6e9e75f1'
    require(name not in sys.modules, 'analysis namespace already present')
    module = types.ModuleType(name)
    module.__file__ = str(path.resolve())
    sys.modules[name] = module
    # These are the same already verified Python analysis bytes. HIA and machine
    # bytes never enter compile/exec or a native loader.
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    require(path.read_bytes() == raw, 'analysis source changed during loading')
    return module, raw


def analyze_scopes(decoded, text, graph, model, policy, helpers):
    starts = PROFILE['function_starts']
    require(starts == sorted(set(starts)) and starts[0] == 0
            and starts[-1] == PROFILE['entry'], 'fixed original function starts')
    spans = list(zip(starts, starts[1:] + [len(text)]))
    ends = dict(spans)
    names = dict(zip(starts[:-1], PROFILE['source_function_names']))
    names[starts[-1]] = PROFILE['export'] + '[SysV wrapper]'
    require(len(names) == len(starts) == 17, 'complete source and wrapper annotation')

    def owner(address):
        found = [lo for lo, hi in spans if lo <= address < hi]
        require(len(found) == 1, 'instruction outside fixed original text spans')
        return found[0]

    calls, branches = [], []
    for address, insn in sorted(decoded.items()):
        current = owner(address)
        require(insn.following <= ends[current], 'instruction crosses fixed boundary')
        if insn.operation in ('call', 'jmp', *model['CONDITIONAL']):
            target = model['direct_target'](insn)
            require(target in decoded, 'control target is not an instruction boundary')
            if insn.operation == 'call':
                require(target in starts[:-1], 'nonlocal or wrapper call target')
                calls.append(dict(address=address, target=target, caller=current,
                    caller_name=names[current], target_name=names[target], raw_hex=insn.raw.hex()))
            else:
                require(owner(target) == current, 'cross-function branch')
                branches.append(dict(address=address, target=target,
                                     operation=insn.operation, function=current))
    require(len(calls) == PROFILE['local_source_call_sites'] + 1 == 90,
            'complete original direct call count')
    require(Counter((c['caller_name'], c['target_name']) for c in calls
                    if c['caller'] != PROFILE['entry']) ==
            Counter((c['caller'], c['callee']) for c in graph['calls']),
            'all source/object call-pair multiplicities, including reuse-only code')
    wrapper = [c for c in calls if c['caller'] == PROFILE['entry']]
    require(len(wrapper) == 1 and wrapper[0]['target'] == 0,
            'public wrapper calls the original public HIA function')

    reachable, pending = set(), [PROFILE['entry']]
    while pending:
        current = pending.pop()
        if current in reachable:
            continue
        reachable.add(current)
        pending.extend(c['target'] for c in calls if c['caller'] == current)
    reuse = set(starts) - reachable
    require(reuse == {6019} and names[6019] == 'mm_policy_payload_format_validate',
            'exact one reuse-only private function outside the public graph')
    source_reachable, pending = set(), [PROFILE['export']]
    while pending:
        current = pending.pop()
        if current in source_reachable:
            continue
        source_reachable.add(current)
        pending.extend(c['callee'] for c in graph['calls'] if c['caller'] == current)
    require(source_reachable == {names[s] for s in reachable if s != PROFILE['entry']},
            'independent source/public object reachability agreement')

    analyzer = model['Analyzer'](decoded, spans, {}, None, 262144)
    public = analyzer.function(PROFILE['entry'])
    public_decoded = set(analyzer.decoded_reachable)
    public_functions = set(analyzer.functions)
    require(public_functions == {(s, 'native') for s in reachable},
            'public analysis has exactly its transitive functions')
    require(public_decoded == {a for a in decoded if owner(a) in reachable},
            'complete public-reachable instruction coverage')
    for start in sorted(reuse):
        analyzer.function(start)
    require(analyzer.decoded_reachable == set(decoded)
            and set(analyzer.functions) == {(s, 'native') for s in starts},
            'separate private-root analysis covers the remainder of the complete object')
    require(not analyzer.handoff_sites and len(analyzer.trap_sites) == PROFILE['trap_sites'],
            'unexpected architectural handoff or trap set')
    observed = {c['address'] for f in analyzer.functions.values() for c in f['calls']}
    require(observed == {c['address'] for c in calls}, 'all original calls accounted for')

    functions, equations = [], []
    for lo, hi in spans:
        frame = helpers.local_frame(lo, hi, decoded, model)
        row = analyzer.functions[(lo, 'native')]
        require(row['instructions'] == sum(lo <= a < hi for a in decoded),
                'complete local CFG coverage')
        bound = frame['own_frame_bytes']
        for call in row['calls']:
            child = analyzer.functions[(call['target'], 'native')]
            require(call['caller_debt'] == frame['own_frame_bytes']
                    and call['bound'] == call['caller_debt'] + 8 + child['bytes'],
                    'caller/return-address/callee stack composition')
            bound = max(bound, call['bound'])
            equations.append(dict(**call, caller=lo, caller_name=names[lo],
                target_name=names[call['target']], return_address_bytes=8,
                child_bound_bytes=child['bytes'], public_reachable=lo in reachable))
        require(row['bytes'] == bound, 'per-function maximum stack equation')
        functions.append(dict(**row, name=names[lo], text_start=lo, text_end=hi,
            text_bytes=hi-lo, text_sha256=helpers.sha(text[lo:hi]),
            public_reachable=lo in reachable, **frame))
    traps = []
    for address in sorted(analyzer.trap_sites):
        require(decoded[address].raw == b'\x0f\x0b', 'exact UD2 boundary')
        traps.append(dict(address=address, function=owner(address),
            function_name=names[owner(address)], public_reachable=owner(address) in reachable,
            raw_hex='0f0b', executed=False,
            boundary='Analysis stops before exception-entry stack'))
    inclusive = public['bytes'] + 8
    required = inclusive * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
    return dict(public_component_bound_bytes=public['bytes'], incoming_call_bytes=8,
        incoming_call_inclusive_bytes=inclusive, required_standalone_capacity_bytes=required,
        minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        capacities=[dict(name=name, bytes=cap, margin_bytes=cap-required,
            component_only_policy_fits=required <= cap, full_runtime_qualified=False)
            for name, cap in (('boot', 65536), ('syscall', 262144))],
        public_reachable_functions=len(reachable), public_reachable_instructions=len(public_decoded),
        public_reachable_text_bytes=sum(i.following-a for a,i in decoded.items() if a in public_decoded),
        public_direct_call_sites=sum(c['caller'] in reachable for c in calls),
        reuse_only_functions=[dict(address=s, name=names[s],
            individually_analyzed_bound_bytes=analyzer.functions[(s, 'native')]['bytes'],
            public_execution_credit=False) for s in sorted(reuse)],
        all_functions_analyzed=len(starts), all_instructions_analyzed=len(decoded),
        all_original_text_bytes=len(text), functions=functions,
        calls=sorted(equations,key=lambda c:c['address']), direct_branches=branches,
        trap_boundaries=traps,
        longest_public_chain=[dict(address=s,name=names[s]) for s in public['chain']],
        source_object_call_pairs_equal=True, actual_external_caller_debt_included=False,
        memory_value_semantics_proved=False, exception_entry_stack_included=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compile-report', type=Path, required=True)
    parser.add_argument('--legacy-stack-checker', type=Path,
                        default=ROOT/'tools/check_disk_init_views_component_stack.py')
    parser.add_argument('--analyzer', type=Path, default=ROOT/'tools/check_disk_init_boot_stack.py')
    parser.add_argument('--policy', type=Path, default=ROOT/'compatibility/disk-init-boot-stack-abi.json')
    parser.add_argument('--objdump', type=Path, default=Path('/usr/bin/objdump'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    created = False
    try:
        require(sys.flags.isolated == 1, 'use isolated Python -I')
        require(not output.exists(), 'fresh output required')
        protected = [args.compile_report.resolve().parent, Path(__file__).resolve(),
                     args.legacy_stack_checker.resolve(), args.analyzer.resolve(), args.policy.resolve()]
        require(all(not p.is_relative_to(output) and not output.is_relative_to(p) for p in protected),
                'output must not overlap retained sources or evidence')
        helpers, utilities_raw = load_utilities(args.legacy_stack_checker)
        ledger = {}
        for p in (Path(__file__).resolve(), args.legacy_stack_checker.resolve(), Path(sys.executable).resolve()):
            helpers.read_bound(p, ledger)
        obj, graph, compile_receipt = helpers.verify_receipt(
            args.compile_report.resolve(), PROFILE, ledger, 'retained-original-compile-only')
        text, binding = helpers.parse_object(obj, PROFILE)
        model, loading = helpers.load_analyzer(args.analyzer.resolve(), ledger)
        policy_raw = helpers.read_bound(args.policy.resolve(), ledger)
        require(helpers.git_blob(policy_raw) == helpers.POLICY_BLOB, 'unchanged original stack policy')
        policy = json.loads(policy_raw)
        require(policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096
                and policy['separate_stack_bytes'] == {'fault':16384,'syscall':262144,'irq':262144}
                and policy['synchronous_only'] is True, 'original capacity and concurrency scope')
        output.mkdir(parents=True)
        created = True
        decoded, disassembly = helpers.decode_original(args.compile_report.resolve().parent/'original.o',
            text, PROFILE, model, args.objdump, output, ledger)
        stack = analyze_scopes(decoded, text, graph, model, policy, helpers)
        require(all(c['component_only_policy_fits'] for c in stack['capacities']),
                'public component exceeds original standalone policy')
        require(args.legacy_stack_checker.read_bytes() == utilities_raw, 'verified helper source changed')
        for name,row in sorted(ledger.items()):
            require(helpers.identity(name, Path(name).read_bytes()) == row, 'final complete readback: '+name)
        report = dict(schema='heptakernel.mm-policy-payload-component-stack.v1', status='PASS',
            scope='Conditional stack allocation for one exact original public object; reuse-only text separately analyzed',
            checker=ledger[str(Path(__file__).resolve())],
            verified_previous_component_analyzer=ledger[str(args.legacy_stack_checker.resolve())],
            analyzer_loading=loading, original_policy=ledger[str(args.policy.resolve())],
            compile_receipt=compile_receipt, object_binding=binding,
            original_complete_text_hex=text.hex(), disassembly=disassembly, stack=stack,
            input_tool_output_inventory=list(ledger.values()),
            all_inputs_and_saved_outputs_reread_unchanged=True,
            preconditions=[
                'Exact immutable x86-64 long-mode text, supported SysV entry, incoming RSP 8 modulo 16 and a valid return address.',
                'Sufficient canonical nonwrapping exclusively owned stack; all HIA view/loan stability and mutable-disjointness obligations hold.',
                'The bound ends at ordinary RET or explicit UD2; no exception, IRQ, signal or concurrent mutation is included.',
                'The real enclosing caller must account for its own live stack and architectural entry/return frames.'],
            limitations=[
                'The previous narrow Analyzer AST, Python, standard libraries and recorded objdump rendering remain trusted.',
                'No source-to-machine value relation, universal memory safety, loop termination or formal compiler proof is supplied.',
                'Complete original text is decoded and all local functions analyzed, but only 16 functions belong to the public path; the formatter has no public execution credit.',
                'This reader binds a retained original compile report and object; it does not claim a CI service attestation or repeat compilation.',
                'Three-times-depth plus 4096 includes the incoming CALL only. It is not a complete runtime stack qualification.'],
            subject_entries_executed=0, native_prelink_entries_executed=0, native_libraries_loaded=0,
            compiler_invocations=0, linker_invocations=0, guest_executions=0, privileged_executions=0,
            read_only_objdump_invocations=2, python_analysis_source_loads=1,
            python_analysis_AST_compilations=1, subject_object_mutations=0,
            runtime_activation=False, full_runtime_stack_qualified=False,
            full_linux_acceptance='HOLD', full_hia_rewrite_complete=False)
        raw = (json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
        receipt = output/'report.json'
        receipt.write_bytes(raw)
        require(receipt.read_bytes() == raw, 'complete final report byte readback')
        print(json.dumps(dict(status='PASS', output=str(output), report=identity_bytes(raw),
            public_bound=stack['public_component_bound_bytes'],
            incoming_inclusive=stack['incoming_call_inclusive_bytes'],
            required_capacity=stack['required_standalone_capacity_bytes'],
            public_functions=stack['public_reachable_functions'],
            public_instructions=stack['public_reachable_instructions'],
            public_calls=stack['public_direct_call_sites'],
            separate_reuse_functions=stack['reuse_only_functions'],
            files_reread=len(ledger), subject_entries=0)))
        return 0
    except Exception as exc:
        if created:
            (output/'report.json').unlink(missing_ok=True)
        print(json.dumps(dict(status='FAILED', error=type(exc).__name__+': '+str(exc),
                              subject_entries=0)))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
