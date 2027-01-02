#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministically derive a real-CPL3 harness for one HIA directory call.

The pinned predecessor remains unchanged. Only the transport, root packing,
entry list and corresponding observation/stack readers are derived here.
Filesystem semantics and all public case expectations remain original.
This source authoring check does not execute HIA, native subjects or guests.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('CPL3 source derivation requires assertions')
ROOT = Path(__file__).resolve().parents[1]
BASE_COMMIT = '41718248503e3548634a5700f6c0de461a978c29'

REWRITES = [
  {
    "source": "tests/ext2_dir_whole_call_cpl3_build.py",
    "git_blob": "d30ee62982d80fdc656edfdc4f7120e2f820e8c3",
    "target": "tests/ext2_dir_whole_call_dispatch_v1_cpl3_build.py",
    "edits": [
      [
        "ext2_dir_whole_call_cpl3",
        "ext2_dir_whole_call_dispatch_v1_cpl3",
        6
      ],
      [
        "import ext2_dir_whole_call_build_support as caller",
        "import ext2_dir_whole_call_dispatch_v1_build_support as caller\nimport author_ext2_dir_whole_call_dispatch_v1_cpl3 as cpl3_author",
        1
      ],
      [
        "IMAGE, OWNER, SYSTEM, RAW, TABLES = 0x800000, 0x1100000, 0x280000, 0x2f0000, 0x200000",
        "IMAGE, OWNER, SYSTEM, RAW, TABLES = 0x800000, 0x1100000, 0x280000, 0x29e000, 0x200000",
        1
      ],
      [
        "OWNER_BYTES, SYSTEM_BYTES, RAW_BYTES, GUARD, STACK_BYTES = 1336192, 122880, 160, 32, 262144",
        "OWNER_BYTES, SYSTEM_BYTES, RAW_BYTES, GUARD, STACK_BYTES = 1336192, 122880, 160, 32, 262144\nCONTEXT_BYTES = SYSTEM_BYTES + RAW_BYTES\nassert RAW == SYSTEM + SYSTEM_BYTES and CONTEXT_BYTES == 123040",
        1
      ],
      [
        "ENTRY_EXPORTS = ['native_ext2_snapshot', *fd_guest.ENTRIES,\n    'native_ext2_dir_whole_call_begin', 'native_ext2_dir_owned_probe',\n    'native_ext2_dir_whole_call_copy', 'native_ext2_dir_owned_replay', 'native_ext2_dir_whole_call_copy',\n    'native_disk_init_syscall_start', 'native_dir_cpl3_iret']\nENTRY_LABELS = ['snapshot', 'fd_init', 'fd_open', 'fd_dispatch', 'begin', 'probe', 'copy', 'replay', 'finalize', 'syscall_start', 'initial_iret']",
        "ENTRY_EXPORTS = ['native_ext2_snapshot', *fd_guest.ENTRIES,\n    'native_ext2_dir_whole_call_dispatch_v1', 'native_disk_init_syscall_start', 'native_dir_cpl3_iret']\nENTRY_LABELS = ['snapshot', 'fd_init', 'fd_open', 'fd_dispatch', 'dispatch', 'syscall_start', 'initial_iret']",
        1
      ],
      [
        "copyout=caller.source_binding())",
        "copyout=caller.source_binding(), harness=cpl3_author.check())",
        1
      ],
      [
        "paths |= set(reference.source_paths())",
        "paths |= set(reference.source_paths()) | set(cpl3_author.source_paths())",
        1
      ],
      [
        "return [('raw',RAW-GUARD,RAW_BYTES+2*GUARD),\n        ('system',SYSTEM-GUARD,SYSTEM_BYTES+2*GUARD),",
        "return [('context',SYSTEM-GUARD,CONTEXT_BYTES+2*GUARD),",
        1
      ],
      [
        "'system.bin':b'\\xa1'*GUARD+case['system']+b'\\xa1'*GUARD,\n        'raw.bin':b'\\x93'*GUARD+case['raw']+b'\\x93'*GUARD}",
        "'context.bin':b'\\xa1'*GUARD+case['system']+case['raw']+b'\\xa1'*GUARD}",
        1
      ],
      [
        "for section,name in (('paging','tables.bin'),('system','system.bin'),('raw','raw.bin')):",
        "for section,name in (('paging','tables.bin'),('context','context.bin')):",
        1
      ],
      [
        "('system',SYSTEM-GUARD,b'\\xa1'*GUARD+case['system']+b'\\xa1'*GUARD),\n                ('raw',RAW-GUARD,b'\\x93'*GUARD+case['raw']+b'\\x93'*GUARD),",
        "('context',SYSTEM-GUARD,b'\\xa1'*GUARD+case['system']+case['raw']+b'\\xa1'*GUARD),",
        1
      ],
      [
        "assert sum(len(row['relocations']) for row in observations[0]['native'].values())==10",
        "assert sum(len(row['relocations']) for row in observations[0]['native'].values())==12",
        1
      ],
      [
        "all_external_relocations_bound=10,ordinary_metadata_records=19,user_metadata_records=5,",
        "all_external_relocations_bound=12,ordinary_metadata_records=19,user_metadata_records=6,\n        single_hia_dispatcher=True,supervisor_stage_dispatch_loop=False,",
        1
      ]
    ]
  },
  {
    "source": "tests/ext2_dir_whole_call_cpl3_observer.py",
    "git_blob": "a4f3a0ec8e48f572a65a48f5f93c886e686656e4",
    "target": "tests/ext2_dir_whole_call_dispatch_v1_cpl3_observer.py",
    "edits": [
      [
        "ext2_dir_whole_call_cpl3",
        "ext2_dir_whole_call_dispatch_v1_cpl3",
        2
      ],
      [
        "The flat-directory oracle predicts public records and filesystem cookies. The\nindependent transition model predicts each internal buffer update. Every native\nreturn and capture event is checked across all roots before its observed bytes\nfeed the next transition. This reader executes no native subject or guest.",
        "The flat-directory oracle predicts public records and filesystem cookies. The\nindependent transition model predicts the final roots of the one HIA dispatcher\ncall. Every observed outer native return and capture event is checked across all\nroots. Internal stages are model steps, not separately observed native calls.\nThis reader executes no native subject or guest.",
        1
      ],
      [
        "\"\"\"Consume original observations in architectural and internal stage order.\"\"\"",
        "\"\"\"Consume actual outer returns and architectural captures in order.\"\"\"",
        1
      ],
      [
        "current = step(9, MASK, 0, current)",
        "current = step(5, MASK, 0, current)",
        1
      ],
      [
        "        action, raw, system, owner = reference.begin(frame, current['system'], current['owner'])\n        assert action == reference.NEED_PROBE\n        current = step(4, index, action, dict(current, raw=raw, system=system, owner=owner))\n        events, probes, replays = [], 0, 0\n        for stage_index in range(100000):\n            if action not in (reference.NEED_PROBE, reference.NEED_REPLAY):\n                break\n            probing = action == reference.NEED_PROBE\n            provider = enumeration.probe if probing else enumeration.replay\n            entry, copy_entry = (5, 6) if probing else (7, 8)\n            probes += int(probing)\n            replays += int(not probing)\n            code, owner, system = provider(case['image'], current['owner'], current['system'],\n                linear_return=len(case['payload']), linear_payload=case['payload'])\n            assert code in (0, 1)\n            current = step(entry, index, code, dict(current, owner=owner, system=system))\n            action, raw, system, owner, pages, observed = reference.copy(\n                current['raw'], current['system'], current['owner'], current['physical'])\n            assert action in (reference.COMPLETE, reference.NEED_PROBE, reference.NEED_REPLAY)\n            current = step(copy_entry, index, action,\n                dict(raw=raw, system=system, owner=owner, physical=pages), observed)\n            events.extend(observed)\n            if action in (reference.NEED_PROBE, reference.NEED_REPLAY):\n                assert current['raw'] == frame, 'intermediate architectural result publication'\n                assert not any(event.get('field') == 'final_d_off' for event in observed)\n        else:\n            raise AssertionError('whole-call progress bound exhausted')\n        assert action == reference.COMPLETE\n",
        "        def modeled_stage(entry, before, after, stage_events):\n            if entry == reference.COPY and after[0] in (reference.NEED_PROBE, reference.NEED_REPLAY):\n                assert after[1] == frame, 'model intermediate architectural publication'\n                assert not any(event.get('field') == 'final_d_off' for event in stage_events)\n\n        predicted = reference.drive(frame, case['image'], case['payload'],\n            current['system'], current['owner'], current['physical'], visit=modeled_stage)\n        assert predicted['action'] == reference.COMPLETE\n        events = predicted['operations']\n        probes = sum(row['entry'] == enumeration.PROBE for row in predicted['trace'])\n        replays = sum(row['entry'] == enumeration.REPLAY for row in predicted['trace'])\n        assert 0 < probes <= 1024 and 0 <= replays <= probes\n        current = step(4, index, reference.COMPLETE,\n            dict(raw=predicted['raw'], system=predicted['system'], owner=predicted['owner'],\n                 physical=predicted['pages']), events)\n",
        1
      ],
      [
        "transaction.update(probe_entries=probes, replay_entries=replays,\n            actual_internal_provider_calls_instrumented=False,\n            one_user_call_across_internal_batches=True)",
        "transaction.update(model_probe_entries=probes, model_replay_entries=replays,\n            actual_internal_provider_calls_instrumented=False,\n            expected_outer_dispatcher_returns=1, one_user_call_across_internal_batches=True)",
        1
      ],
      [
        "if name in ('raw','system','owner'):\n                guard={'raw':b'\\x93','system':b'\\xa1','owner':b'\\x5a'}[name]*32\n                wanted=guard+expected[name]+guard;actual[name]=seen[32:-32]",
        "if name == 'context':\n                guard = b'\\xa1'*build.GUARD\n                wanted = guard + expected['system'] + expected['raw'] + guard\n                actual['system'] = seen[build.GUARD:build.GUARD+build.SYSTEM_BYTES]\n                actual['raw'] = seen[build.GUARD+build.SYSTEM_BYTES:-build.GUARD]\n            elif name == 'owner':\n                guard=b'\\x5a'*build.GUARD\n                wanted=guard+expected[name]+guard;actual[name]=seen[build.GUARD:-build.GUARD]",
        1
      ],
      [
        "debt=240 if 4<=entry<=8 else 16",
        "debt=240 if entry==4 else 16",
        1
      ],
      [
        "internal_provider_counts_instrumented=False,injected_provider_controls_executed=0,faults=0,stopped_action=0,",
        "internal_provider_counts_instrumented=False,injected_provider_controls_executed=0,faults=0,stopped_action=0,\n        observed_dispatcher_returns=result['entries']['dispatch'],\n        one_outer_hia_call_per_user_call=result['entries']['dispatch']==len(case['frames']),",
        1
      ]
    ]
  },
  {
    "source": "tests/ext2_dir_whole_call_cpl3_stack.py",
    "git_blob": "b32fe9faf9c905f5883d5c0ed36be35e76c0c4f4",
    "target": "tests/ext2_dir_whole_call_dispatch_v1_cpl3_stack.py",
    "edits": [
      [
        "ext2_dir_whole_call_cpl3",
        "ext2_dir_whole_call_dispatch_v1_cpl3",
        1
      ],
      [
        "'native_ext2_dir_whole_call_begin','native_ext2_dir_whole_call_copy',\n       'native_ext2_dir_owned_probe','native_ext2_dir_owned_replay','native_disk_init_syscall_start')",
        "'native_ext2_dir_whole_call_dispatch_v1','native_disk_init_syscall_start')",
        1
      ],
      [
        "assert len(invoke_calls)==10",
        "assert len(invoke_calls)==6",
        1
      ],
      [
        "# Recompute the new action-loop transport as an actual CFG, including all\n    # taken/not-taken branches. A back edge cannot reserve another frame because\n    # every join must reproduce the same RSP debt. Original native function\n    # graphs remain proved by native_stack.prove above.",
        "# Recompute the single-call transport as an actual CFG, including all\n    # taken/not-taken branches. The callback has no stage-dispatch back edge.\n    # The HIA dispatcher's loops and all original native function graphs remain\n    # covered by the unchanged native_stack.prove analyzer above.",
        1
      ],
      [
        "assert len(invoke_cfg['returns'])==1 and len(invoke_cfg['calls'])==10",
        "assert len(invoke_cfg['returns'])==1 and len(invoke_cfg['calls'])==6",
        1
      ],
      [
        "batch_edges=[row for row in callback_cfg['back_edges'] if row['target']==symbols['next_batch']]\n    assert len(batch_edges)==1 and batch_edges[0]['stack_debt']==224\n    assert next(row['stack_debt'] for row in callback_cfg['states']\n                if row['address']==symbols['next_batch'])==224",
        "assert not callback_cfg['back_edges'], 'supervisor stage loop remains'\n    dispatcher_calls=[row for row in callback_cfg['calls'] if row['target']==symbols['invoke']]\n    assert len(dispatcher_calls)==1 and dispatcher_calls[0]['entry_debt']==232",
        1
      ],
      [
        "finish=finish_cfg,failure=fail_cfg,whole_call_back_edge=batch_edges[0],\n        whole_call_iterations_do_not_accumulate_stack=True,",
        "finish=finish_cfg,failure=fail_cfg,dispatcher_call=dispatcher_calls[0],\n        supervisor_stage_dispatch_back_edges=[],single_dispatcher_call_per_callback=True,\n        native_dispatcher_cfg_proved=True,",
        1
      ],
      [
        "heptakernel.directory-whole-call-cpl3-stack.v1",
        "heptakernel.directory-whole-dispatch-cpl3-stack.v1",
        1
      ],
      [
        "transport_cfg=transport,whole_call_loop_stack_proved=True,",
        "transport_cfg=transport,single_dispatcher_transport_stack_proved=True,",
        1
      ]
    ]
  },
  {
    "source": "tests/ext2_dir_whole_call_cpl3_cases.py",
    "git_blob": "7394ff8667d394dea12970ba7e0d07acd35dabdd",
    "target": "tests/ext2_dir_whole_call_dispatch_v1_cpl3_cases.py",
    "edits": [
      [
        "ENTRY_LABELS = (*complete.ENTRY_LABELS, 'syscall_start', 'initial_iret')",
        "ENTRY_LABELS = ('snapshot', 'fd_init', 'fd_open', 'fd_dispatch', 'dispatch', 'syscall_start', 'initial_iret')",
        1
      ]
    ]
  },
  {
    "source": "tests/test_ext2_dir_whole_call_cpl3.py",
    "git_blob": "d0082c35efbc8cac066acb4086ef37f173186c01",
    "target": "tests/test_ext2_dir_whole_call_dispatch_v1_cpl3.py",
    "edits": [
      [
        "ext2_dir_whole_call_cpl3",
        "ext2_dir_whole_call_dispatch_v1_cpl3",
        6
      ],
      [
        "ROOT/'tools/ext2_dir_whole_call_dispatch_v1_cpl3.mk'",
        "ROOT/'tools/ext2_dir_whole_call_cpl3.mk'",
        1
      ],
      [
        "ROOT/'tests/test_ext2_dir_whole_call_dispatch_v1_cpl3_controls.py'",
        "ROOT/'tests/test_ext2_dir_whole_call_cpl3_controls.py'",
        1
      ],
      [
        "heptakernel.directory-whole-call-cpl3",
        "heptakernel.directory-whole-dispatch-cpl3",
        2
      ],
      [
        "'whole_call_loop_stack_proved'",
        "'single_dispatcher_transport_stack_proved'",
        1
      ],
      [
        "ROOT/'tests/test_ext2_dir_whole_call_cpl3_controls.py'",
        "ROOT/'tests/test_ext2_dir_whole_call_dispatch_v1_cpl3_controls.py'",
        1
      ]
    ]
  },
  {
    "source": "tests/fixtures/ext2_dir_whole_call_cpl3.S",
    "git_blob": "f3c653e385434060bc76d9522e7eba712197126c",
    "target": "tests/fixtures/ext2_dir_whole_call_dispatch_v1_cpl3.S",
    "edits": [
      [
        " * whole-call callback coordination and complete observations. Original HIA owns initial\n * IRET, SYSCALL capture/return, directory transitions and checked usercopy.",
        " * one-call callback transport and complete observations. Original HIA owns initial\n * IRET, SYSCALL capture/return, the whole dispatch loop and checked usercopy.",
        1
      ],
      [
        ".set RAW_BASE,0x2f0000",
        ".set CONTEXT_BYTES,SYSTEM_BYTES+160\n.set RAW_BASE,SYSTEM_BASE+SYSTEM_BYTES",
        1
      ],
      [
        "start_transactions:\n    movq $9,current_entry(%rip)",
        "start_transactions:\n    movq $5,current_entry(%rip)",
        1
      ],
      [
        "    movq $4,current_entry(%rip)\n    call invoke\n    call emit_record\n    cmpq $1,%rax\n    jne fail64\n    movq $0,batch_index(%rip)\n/* Every continuation retains the original captured frame.  Only COMPLETE\n * reaches publication below; the private budget never ends the public call. */\nnext_batch:\n    incq batch_index(%rip)\n    cmpq $1024,batch_index(%rip)\n    ja fail64\n    movq $5,current_entry(%rip)\n    call invoke\n    call emit_record\n    cmpq $1,%rax\n    ja fail64\n    movq $6,current_entry(%rip)\n    call invoke\n    call emit_record\n    testq %rax,%rax\n    jz transaction_done\n    cmpq $3,%rax\n    je stopped\n    cmpq $2,%rax\n    jne fail64\n    movq $7,current_entry(%rip)\n    call invoke\n    call emit_record\n    testq %rax,%rax\n    jne fail64\n    movq $8,current_entry(%rip)\n    call invoke\n    call emit_record\n    cmpq $3,%rax\n    je stopped\n    cmpq $1,%rax\n    je next_batch\n    testq %rax,%rax\n    jne fail64\n",
        "/* HIA retains all private probe/copy/replay stages inside this one call.\n * Only COMPLETE publishes the final frame into the original Capture frame. */\n    movq $4,current_entry(%rip)\n    call invoke\n    call emit_record\n    cmpq $3,%rax\n    je stopped\n    testq %rax,%rax\n    jne fail64\n",
        1
      ],
      [
        "    cmpq $9,%rax\n    je call_syscall_start",
        "    cmpq $5,%rax\n    je call_syscall_start",
        1
      ],
      [
        "    cmpq $5,%rax\n    je call_enumeration\n    cmpq $7,%rax\n    je call_enumeration\n    movl $RAW_BASE,%edi\n    movl $160,%esi\n    movl $SYSTEM_BASE,%edx\n    movl $SYSTEM_BYTES,%ecx\n    movl $OWNER_BASE,%r8d\n    movl $OWNER_BYTES,%r9d\n    cmpq $4,%rax\n    je call_begin\n    cmpq $6,%rax\n    je call_copy\n    cmpq $8,%rax\n    jne fail64\n    native_site finalize,native_ext2_dir_whole_call_copy\ncall_begin:\n    native_site begin,native_ext2_dir_whole_call_begin\ncall_copy:\n    native_site copy,native_ext2_dir_whole_call_copy\ncall_enumeration:\n    movl $IMAGE_BASE,%edi\n    movl $IMAGE_BYTES,%esi\n    movl $OWNER_BASE,%edx\n    movl $OWNER_BYTES,%ecx\n    movl $SYSTEM_BASE,%r8d\n    movl $SYSTEM_BYTES,%r9d\n    cmpq $5,%rax\n    je call_probe\n    native_site replay,native_ext2_dir_owned_replay\ncall_probe:\n    native_site probe,native_ext2_dir_owned_probe\n",
        "    cmpq $4,%rax\n    jne fail64\n    movl $IMAGE_BASE,%edi\n    movl $IMAGE_BYTES,%esi\n    movl $SYSTEM_BASE,%edx\n    movl $CONTEXT_BYTES,%ecx\n    movl $OWNER_BASE,%r8d\n    movl $OWNER_BYTES,%r9d\n    native_site dispatch,native_ext2_dir_whole_call_dispatch_v1\n",
        1
      ],
      [
        "batch_index: .skip 8\n",
        "",
        1
      ]
    ]
  },
  {
    "source": "tests/fixtures/ext2_dir_whole_call_cpl3.ld",
    "git_blob": "559db931c5ec8ab5aec4abf3a122b2b9a6b1e16f",
    "target": "tests/fixtures/ext2_dir_whole_call_dispatch_v1_cpl3.ld",
    "edits": [
      [
        "ASSERT(. < 0x27ffe0, \"fixed stack/observer overlaps system root\")",
        "ASSERT(. < 0x27ffe0, \"fixed stack/observer overlaps context root\")",
        1
      ],
      [
        ".system : { *(.system) } :data\n    ASSERT(SIZEOF(.system) == 122944, \"guarded system extent\")\n    . = 0x2effe0;\n    .raw : { *(.raw) } :data\n    ASSERT(SIZEOF(.raw) == 224, \"guarded raw160 extent\")",
        ".context : { *(.context) } :data\n    ASSERT(SIZEOF(.context) == 123104, \"guarded context with exact system and raw160 extent\")",
        1
      ]
    ]
  },
  {
    "source": "tests/test_ext2_dir_whole_call_cpl3_controls.py",
    "git_blob": "4ba43908b837a879e4c5b5226b1c050460a7c4db",
    "target": "tests/test_ext2_dir_whole_call_dispatch_v1_cpl3_controls.py",
    "edits": [
      [
        "ext2_dir_whole_call_cpl3",
        "ext2_dir_whole_call_dispatch_v1_cpl3",
        2
      ],
      [
        "    begin = next(o for o in observations if o['entry'] == 'begin')\n    copying = next(o for o in observations if o['entry'] == 'copy' and o['return_code'] == 2)\n    continuation = next(o for o in observations if o['entry'] == 'finalize' and o['return_code'] == 1)",
        "    dispatch = next(o for o in observations if o['entry'] == 'dispatch')\n    assert positive['one_outer_hia_call_per_user_call'] is True\n    assert positive['observed_dispatcher_returns'] == len(case['frames'])",
        1
      ],
      [
        "begin[",
        "dispatch[",
        2
      ],
      [
        "root_at(begin,",
        "root_at(dispatch,",
        3
      ],
      [
        "root_at(copying,",
        "root_at(dispatch,",
        1
      ],
      [
        "root_at(continuation,",
        "root_at(dispatch,",
        3
      ],
      [
        "root_at(dispatch, 'raw', 32 + 88)",
        "root_at(dispatch, 'context', 32 + observer.build.SYSTEM_BYTES + 88)",
        1
      ],
      [
        "('intermediate-publication', root_at(dispatch, 'raw', 32 + 112))",
        "('final-publication-result', root_at(dispatch, 'context', 32 + observer.build.SYSTEM_BYTES + 112))",
        1
      ],
      [
        "root_at(dispatch, 'system', 32 + 80640 + 32)",
        "root_at(dispatch, 'context', 32 + 80640 + 32)",
        1
      ],
      [
        "root_at(dispatch, 'raw')",
        "root_at(dispatch, 'context')",
        1
      ],
      [
        "    assert len(rows) == 28 and not native_events",
        "    dispatch_start = dispatch['stream_offset']\n    dispatch_end = dispatch_start + 256 + root_bytes\n    rejected('duplicate-outer-dispatch-return',\n        trace[:dispatch_end] + trace[dispatch_start:dispatch_end] + trace[dispatch_end:], dispatch_end)\n    rejected('missing-outer-dispatch-return',\n        trace[:dispatch_start] + trace[dispatch_end:], dispatch_start)\n    assert len(rows) == 30 and not native_events",
        1
      ],
      [
        "heptakernel.directory-whole-call-cpl3-observer-controls.v1",
        "heptakernel.directory-whole-dispatch-cpl3-observer-controls.v1",
        1
      ]
    ]
  }
]


def source_paths():
    return sorted({Path(__file__).resolve(), *(ROOT / row['source'] for row in REWRITES)})


def generated():
    results = {}
    for row in REWRITES:
        path = ROOT / row['source']
        raw = path.read_bytes()
        git_blob = hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
        assert git_blob == row['git_blob'], ('predecessor changed', row['source'], git_blob)
        text = raw.decode('utf-8')
        for before, after, count in row['edits']:
            assert count > 0 and text.count(before) == count, ('derivation cardinality', row['source'], before)
            text = text.replace(before, after)
        assert row['target'] != row['source'] and 'ext2_dir_whole_call_dispatch_v1_cpl3' in row['target']
        assert row['target'] not in results
        if row['target'].endswith('.py'):
            ast.parse(text, filename=row['target'])
        results[row['target']] = text.encode('utf-8')
    assert len(results) == 8
    return results


def check(write=False):
    outputs = generated()
    rows = {}
    for name, payload in outputs.items():
        target = ROOT / name
        if write:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
        assert target.read_bytes() == payload, ('generated source differs', name)
        rows[name] = dict(bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())
    return dict(schema='heptakernel.directory-whole-dispatch-cpl3-author.v1',
        status='PASS', predecessor_commit=BASE_COMMIT,
        predecessor_git_blobs={row['source']:row['git_blob'] for row in REWRITES},
        outputs=rows, output_files=len(outputs), output_bytes=sum(len(v) for v in outputs.values()),
        scope='source authoring only', actual_hia_compiler_invocations=0,
        actual_native_subject_calls=0, actual_guest_executions=0,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='materialize the eight derived successor files')
    args = parser.parse_args()
    print(json.dumps(check(write=args.write), sort_keys=True))

