#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive complete default observers with explicit prepared-owner extensions."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = "tests/disk_init_prepared_runtime120_default_observer_v1.py"
PINS = {
 "tests/disk_init_prepared_shared_vm_guest_observer_v1.py":"da1779ff8f27e895f226acc30257b6e655bab0db194eef5972c77cd3ce6c9315",
 "tests/test_disk_init_anon_runtime.py":"cadcc5329e80d942b88bb1f5d414f437b2aca93080e002756f11ac242663ffc1",
 "tests/test_disk_init_mprotect_runtime.py":"c1d6e28b47635b52181b423386a37db204dd3473e84827bf7ca604bb4ac12176",
 "tests/test_disk_init_usercopy_runtime.py":"327a4fdbdb8c73012dc62a6e717fc21d9471c7d5f6cf0f3f8b832123dd0730f0",
}
sha = lambda data: hashlib.sha256(data).hexdigest()


def body(source,name):
    matches = [n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name == name]
    assert len(matches) == 1
    return ast.get_source_segment(source,matches[0])


def replace(source,changes):
    generated = source
    for before,after in changes:
        assert generated.count(before) == 1, ("nonunique forward replacement",before,generated.count(before))
        generated = generated.replace(before,after,1)
    inverse = generated
    for before,after in reversed(changes):
        assert inverse.count(after) == 1, ("nonunique inverse replacement",after,inverse.count(after))
        inverse = inverse.replace(after,before,1)
    assert inverse == source, "complete original function must be recoverable byte for byte"
    return generated


def compose():
    sources = {}
    for name,digest in PINS.items():
        raw = (ROOT/name).read_bytes()
        assert sha(raw) == digest, ("original observer source drift",name)
        sources[name] = raw.decode()
    prepared = sources["tests/disk_init_prepared_shared_vm_guest_observer_v1.py"]
    functions = []
    derivations = []
    def add(label,source,changes):
        generated = replace(source,changes)
        functions.append(generated)
        derivations.append(dict(function=label,original_sha256=sha(source.encode()),
            generated_sha256=sha(generated.encode()),explicit_replacements=len(changes),
            complete_original_function_inverse=True))
    for name in ("observe_pmm","page_tables","observe_paging"):
        add(name,body(prepared,name),[])
    add("observe_runtime",body(prepared,"observe"),[
        ("def observe(","def observe_runtime("),
        ("prepared=expectation(","prepared=runtime_expectation("),
        ("persistent_cycles=0,prepared_state=prepared_state,prepared_calls=len(wanted),",
         "persistent_cycles=len(wanted)//22,prepared_state=prepared_state,prepared_calls=len(wanted),")])
    for suite in ("anon","mprotect"):
        original = sources["tests/test_disk_init_"+suite+"_runtime.py"]
        add("observe_"+suite,body(original,"observe"),[
          ("def observe(","def observe_"+suite+"("),
          ("wanted=expected(fixture,initial,claimed);",
           "wanted=workload_oracle.expected(fixture,symbols,initial,claimed,"+repr(suite)+");"),
          ("mapping,paging=support.observe_paging(","mapping,paging=observe_paging("),
          ("anonymous_initialized=True,anonymous_expected=wanted['anonymous'])",
           "anonymous_initialized=True,anonymous_expected=wanted['anonymous'],prepared=wanted['prepared'])"),
          ("intermediate_kernel_roots_observed=False,private_vm_scratch_compared=False,",
           "intermediate_kernel_roots_observed=False,private_vm_scratch_compared=True,"),
          ("    support.write_json(output/'observations.json',result);return result",
           "    result['prepared_state']=extended_observation(at,get,symbols,wanted['prepared'],True,True,pmm)\n"
           "    result['prepared_state']['dynamic_frames']=observe_dynamic_frames(machine,wanted['prepared'])\n"
           "    result['complete_prepared_owner_bytes_compared']=65600\n"
           "    support.write_json(output/'observations.json',result);return result")])
    original = sources["tests/test_disk_init_usercopy_runtime.py"]
    add("memory_reader",body(original,"memory_reader"),[])
    add("observe_usercopy",body(original,"observe"),[
      ("def observe(","def observe_usercopy("),
      ("loader,initial,claimed,expected=predictions(machine,symbols,fixture)",
       "loader,initial,claimed,expected=usercopy_predictions(machine,symbols,fixture)"),
      ("mapping,paging=support.observe_paging(","mapping,paging=observe_paging("),
      ("anonymous_initialized=True,anonymous_expected=expected['anonymous'])",
       "anonymous_initialized=True,anonymous_expected=expected['anonymous'],prepared=expected['prepared'])"),
      ("context=get('system_context',81920)","context=get('system_context',122880)"),
      ("context[oracle.PRIVATE_REQUEST:oracle.PRIVATE_REQUEST+136]",
       "context[usercopy_original.PRIVATE_REQUEST:usercopy_original.PRIVATE_REQUEST+136]"),
      ("context[oracle.PLANNER_REQUEST:oracle.PLANNER_REQUEST+64]",
       "context[usercopy_original.PLANNER_REQUEST:usercopy_original.PLANNER_REQUEST+64]"),
      ("context[oracle.PLAN:oracle.PLAN+192]",
       "context[usercopy_original.PLAN:usercopy_original.PLAN+192]"),
      ("    compare(context[usercopy_original.PLAN:usercopy_original.PLAN+192],expected['plan'],'last complete owner-derived copy plan')",
       "    compare(context[usercopy_original.PLAN:usercopy_original.PLAN+192],expected['prepared']['copy_plan'],'last complete owner-derived copy plan')"),
      ("    compare(context[oracle.PLAN+192:],bytes(81920-oracle.PLAN-192),'unused composite-context tail retained')",
       "    complete_prepared_state=extended_observation(at,get,symbols,expected['prepared'],True,True,pmm)"),
      ("    support.write_json(output/'observations.json',result);return result",
       "    result['prepared_state']=complete_prepared_state\n"
       "    result['prepared_state']['dynamic_frames']=observe_dynamic_frames(machine,expected['prepared'])\n"
       "    result['complete_prepared_owner_bytes_compared']=65600\n"
       "    support.write_json(output/'observations.json',result);return result")])
    header = """#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
\"Generated complete observers; edit the explicit author, not this file.\"
from __future__ import annotations
import collections
import re
import struct
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
if sys.flags.optimize or not __debug__:raise SystemExit('Prepared default observation requires assertions')
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import disk_init_usercopy_runtime_support as usercopy_original
import disk_init_prepared_runtime120_default_reference_v1 as workload_oracle
from disk_init_runtime_support import *
from disk_init_pmm_observer import BOOT_BYTES,WORK_BYTES,METADATA_BYTES,LOW,HIGH,PAGE,claim_reference,parse_handoff,expected_user_memory
from disk_init_prepared_runtime120_default_observer_helpers_v1 import runtime_expectation,owner_observation,extended_observation,early_observe_paging,observe_heap_frames,observe_dynamic_frames,usercopy_predictions
OBSERVATIONS_AT,OBSERVATION_BYTES=8192,40
MAGIC=lambda name:int.from_bytes(name.encode(),'little')
"""
    raw = (header+"\n\n"+"\n\n\n".join(functions)+"\n").encode()
    compile(raw,str(ROOT/OUTPUT),"exec",dont_inherit=True,optimize=0)
    return raw,derivations


def check(write=False):
    raw,derivations = compose()
    path = ROOT/OUTPUT
    if write:
        assert not path.exists() or path.read_bytes() == raw, "preserve an earlier generated revision before replacing it"
        if not path.exists():
            path.write_bytes(raw)
            path.chmod(0o644)
    assert path.read_bytes() == raw
    return dict(status="SOURCE_DERIVATION_PASS",output=OUTPUT,bytes=len(raw),sha256=sha(raw),
        retained_sources=PINS,functions=derivations,
        complete_original_function_inverses=True,original_modules_or_globals_modified=False,
        original_guest_programs_changed=False,original_case_count=24,
        hia_compiler_invocations=0,native_subject_calls=0,guest_executions=0)


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    print(json.dumps(check(parser.parse_args().write),sort_keys=True))
