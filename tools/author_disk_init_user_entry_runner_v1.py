#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the 105 runner with an exact whole-source inverse to the 104 runner."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/"tools/run_disk_init_memory_commit_runtime_v1.py"
TARGET=ROOT/"tools/run_disk_init_user_entry_runtime_v1.py"
ORIGINAL_SHA256="3d5cd334d390be7a6b26d9336277aff0f9c3e9033c3faae2d752e69882c7ad15"
sha=lambda raw:hashlib.sha256(raw).hexdigest()
PLACEHOLDER="# RETAINED USER-ENTRY RUNNER DERIVATION PLACEHOLDER\n"
PROOF='''# BEGIN USER-ENTRY RUNNER DERIVATION
def runner_derivation():
    import author_disk_init_user_entry_runner_v1 as author
    return author.check()
# END USER-ENTRY RUNNER DERIVATION
'''

EDITS=[
    ("Run retained workloads against an explicitly verified 104-object runtime.",
     "Run retained workloads against an explicitly verified 105-object runtime.",1),
    ("import disk_init_memory_commit_runtime_provider_v1 as provider",
     "import disk_init_user_entry_runtime_provider_v1 as provider",1),
    ("import disk_init_memory_commit_runtime_observer_v1 as early",
     "import disk_init_user_entry_runtime_observer_v1 as early",1),
    ('SCHEMA="heptakernel.disk-init-memory-commit-runtime-qualification.v1"',
     'SCHEMA="heptakernel.disk-init-user-entry-runtime-qualification.v1"',1),
    ('PINS={\n','PINS={\n "tools/run_disk_init_memory_commit_runtime_v1.py":"'+ORIGINAL_SHA256+'",\n',1),
    ('ROOT/"tools/run_disk_init_paging_config_runtime_v1.py"}',
     'ROOT/"tools/run_disk_init_paging_config_runtime_v1.py",\n        ROOT/"tools/run_disk_init_memory_commit_runtime_v1.py"}',1),
    ('["native_linked_object_count"]==104','["native_linked_object_count"]==105',3),
    ('native_linked_object_count=104,','native_linked_object_count=105,',1),
    ('    assert canonical_json(memory_commit)==canonical_json(entry["memory_commit_observation"])\n',
     '    assert canonical_json(memory_commit)==canonical_json(entry["memory_commit_observation"])\n'
     '    user_entry=early.user_entry_observation(case,result,view)\n'
     '    assert canonical_json(user_entry)==canonical_json(entry["user_entry_observation"])\n',1),
    ('        memory_commit_observation=memory_commit,observations=observed,',
     '        memory_commit_observation=memory_commit,user_entry_observation=user_entry,observations=observed,',1),
    ('        assert sum(r["memory_commit_observation"]["precommit_phase1_refusal"] for r in results)==2',
     '        assert sum(r["memory_commit_observation"]["precommit_phase1_refusal"] for r in results)==2\n'
     '        assert sum(r["user_entry_observation"]["entry_success_inferred_from_bound_call_and_actual_state"] for r in results)==16\n'
     '        assert sum(r["user_entry_observation"]["preentry_refusal"] for r in results)==8',1),
    ('        complete_24_case_matrix=keys==expected,internal_configuration_calls_directly_traced=False,',
     '        successful_user_entry_observations=sum(r["user_entry_observation"]["entry_success_inferred_from_bound_call_and_actual_state"] for r in results),\n'
     '        early_user_entry_refusals=sum(r["user_entry_observation"]["preentry_refusal"] for r in results),\n'
     '        complete_24_case_matrix=keys==expected,internal_configuration_calls_directly_traced=False,',1),
    ('                    memory_commit_observation=early.memory_commit_observation(case,result,view))',
     '                    memory_commit_observation=early.memory_commit_observation(case,result,view),\n'
     '                    user_entry_observation=early.user_entry_observation(case,result,view))',1),
    ('internal_memory_commit_calls_directly_traced=False)',
     'internal_memory_commit_calls_directly_traced=False,\n        internal_user_entry_calls_directly_traced=False,unexpected_return_guest_path_qualified=False)',2),
    ('complete 24-case configuration production matrix','complete 24-case user-entry migration matrix',2),
]


def derive():
    raw=ORIGINAL.read_bytes();assert sha(raw)==ORIGINAL_SHA256
    original=raw.decode()
    begin="# BEGIN MEMORY-COMMIT RUNNER DERIVATION\n"
    end="# END MEMORY-COMMIT RUNNER DERIVATION\n"
    assert original.count(begin)==original.count(end)==1
    start=original.index(begin);stop=original.index(end,start)+len(end)
    prior_proof=original[start:stop]
    assert PLACEHOLDER not in original and PROOF not in original
    text=original[:start]+PLACEHOLDER+original[stop:]
    for before,after,count in EDITS:
        assert text.count(before)==count,("forward edit count",before[:100],text.count(before),count)
        text=text.replace(before,after)
    text=text.replace(PLACEHOLDER,PROOF)
    inverse=text.replace(PROOF,PLACEHOLDER)
    for before,after,count in reversed(EDITS):
        assert inverse.count(after)==count,("inverse edit count",after[:100],inverse.count(after),count)
        inverse=inverse.replace(after,before)
    assert inverse.replace(PLACEHOLDER,prior_proof)==original
    ast.parse(text)
    return text.encode()


def check():
    raw=derive();assert TARGET.read_bytes()==raw
    return dict(schema="heptakernel.disk-init-user-entry-runner-source.v1",status="SOURCE_DERIVATION_PASS",
        retained_runner=dict(path=str(ORIGINAL),sha256=ORIGINAL_SHA256),
        derived_runner=dict(path=str(TARGET),bytes=len(raw),sha256=sha(raw)),
        author_sha256=sha(Path(__file__).read_bytes()),explicit_edit_groups=len(EDITS),
        whole_retained_source_inverse=True,source_proof_helper_explicitly_replaced=True,
        original_native_object_count=104,new_native_object_count=105,
        complete_retained_workloads=24,expected_entry_success_observations=16,
        expected_preentry_refusals=8,original_guest_bytes_modified=False,
        original_module_globals_modified=False,original_validator_functions_replaced=False,
        internal_user_entry_calls_directly_traced=False,unexpected_return_guest_path_qualified=False,
        new_guest_executions=0,new_native_subject_calls=0,new_compiler_invocations=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    if args.write:
        assert not TARGET.exists();TARGET.write_bytes(derive())
    print(json.dumps(check(),sort_keys=True))


if __name__=="__main__":main()
