#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the production reader's JSON boundary with retained oracle output.

These are pure-data representation controls. No native subject, compiler,
QEMU or guest is executed and no captured guest observation is changed.
"""
from __future__ import annotations
import argparse,copy,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("JSON boundary controls require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import run_disk_init_anon_config_runtime_v1 as replay
import disk_init_anon_config_zero_header_observer_v1 as oracle

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    if args.output:assert not args.output.exists(),"fresh report required"
    replay.deny_subject_execution()
    binding=oracle.source_binding()
    sizes=dict(anon_context=256,anon_init_state=16,anon_state=128,anon_book=544,
        anon_pt_a=4096,anon_pt_b=4096)
    memory={name:bytes(size) for name,size in sizes.items()}
    # Distinct decimal widths exercise numeric-key versus JSON string-key order.
    symbols=dict(anon_pt_a=999424,anon_pt_b=1003520)
    observed=oracle.observe(lambda name,size:memory[name][:size],symbols,False)
    assert observed["status"]=="PASS"
    saved=replay.json_loads(json.dumps(observed,allow_nan=False))
    assert observed!=saved,"the original Python/JSON representation difference must be reproduced"
    canonical=replay.canonical_json(observed)
    assert canonical==replay.canonical_json(saved)
    decoded=replay.json_loads(canonical)
    original_tables=observed["actual_table_words"];tables=decoded["actual_table_words"]
    assert len(tables)==len(original_tables)==2
    assert set(tables)=={str(address) for address in original_tables}
    for address,words in original_tables.items():
        assert type(address) is int and len(words)==512
        assert tables[str(address)]==words and len(tables[str(address)])==512
    controls=[]
    def refused(name,call):
        try:call()
        except (AssertionError,ValueError) as error:
            controls.append(dict(name=name,status="REFUSED",error=repr(error)))
        else:raise AssertionError("accepted malformed JSON boundary: "+name)
    def same(value):
        assert replay.canonical_json(value)==canonical
    changed=copy.deepcopy(saved)
    changed["actual_table_words"][str(symbols["anon_pt_a"])][511]^=0x40
    refused("one-nonpresent-pte-word-changed",lambda:same(changed))
    changed=copy.deepcopy(saved)
    changed["actual_table_words"].pop(str(symbols["anon_pt_b"]))
    refused("entire-address-entry-removed",lambda:same(changed))
    for name,raw in (("duplicate-raw-key",'{"x":1,"x":2}'),
                     ("nan",'{"x":NaN}'),("infinity",'{"x":Infinity}'),
                     ("negative-infinity",'{"x":-Infinity}'),("float-overflow",'{"x":1e9999}')):
        refused(name,lambda raw=raw:replay.json_loads(raw))
    refused("address-key-collision",lambda:replay.canonical_json({1:[0]*512,"1":[0]*512}))
    refused("nonfinite-python-value",lambda:replay.canonical_json(dict(x=float("nan"))))
    assert replay.canonical_json(dict(value=False))!=replay.canonical_json(dict(value=0))
    assert replay.canonical_json(dict(value=1))!=replay.canonical_json(dict(value=1.0))
    # Exact uint64 words, including NX/high bits, survive the Python JSON codec.
    canary={999424:[((1<<63)|index) for index in range(511)]+[(1<<64)-1]}
    preserved=replay.json_loads(replay.canonical_json(canary))
    assert preserved=={"999424":canary[999424]} and len(preserved["999424"])==512
    assert len(controls)==9
    result=dict(schema="heptakernel.production-anon-config-json-boundary.v1",status="PASS",
        source=replay.identity(__file__),reader=replay.identity(replay.__file__),
        retained_oracle_binding=binding,original_python_json_difference_reproduced=True,
        complete_json_value_equality=True,integer_address_entries_preserved=2,
        complete_observed_pte_words_preserved=1024,full_uint64_canary_words_preserved=512,
        scalar_boolean_integer_float_distinctions_preserved=True,
        observed_json_sha256=hashlib.sha256(canonical.encode()).hexdigest(),
        observed_json=decoded,refusal_controls=controls,refused=len(controls),
        new_guest_executions=0,new_native_subject_calls=0,new_hia_compiler_invocations=0,
        guest_observations_modified=False,scope="pure-data JSON representation and refusal controls")
    if args.output:
        args.output.write_text(json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+"\n")
    print(json.dumps({key:result[key] for key in ("schema","status","refused",
        "integer_address_entries_preserved","complete_observed_pte_words_preserved",
        "full_uint64_canary_words_preserved","new_guest_executions")},sort_keys=True))

if __name__=="__main__":
    main()
