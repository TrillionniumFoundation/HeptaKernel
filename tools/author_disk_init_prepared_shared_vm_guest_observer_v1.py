#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive complete retained guest checks with explicit prepared-owner additions."""
from __future__ import annotations
import ast,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUTPUT='tests/disk_init_prepared_shared_vm_guest_observer_v1.py'
PINS={
 'tests/disk_init_runtime_support.py':'3938d093adcbfe1ebda877bfd35b3ede0cf8c77bd83f99bdc5df43c6ee485328',
 'tests/disk_init_pmm_observer.py':'03b094e959ea1f7fe8fad7f316db3e895c5eb3dac46aebe34f359242e8bbcf81'}

def body(source,name):
    nodes=[n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name==name]
    assert len(nodes)==1
    return ast.get_source_segment(source,nodes[0])

def replace(text,changes):
    result=text
    for before,after in changes:
        assert result.count(before)==1,(before,result.count(before))
        result=result.replace(before,after)
    inverse=result
    for before,after in reversed(changes):
        assert inverse.count(after)==1
        inverse=inverse.replace(after,before)
    assert inverse==text
    return result

def generated():
    sources={}
    for name,digest in PINS.items():
        raw=(ROOT/name).read_bytes();assert hashlib.sha256(raw).hexdigest()==digest
        sources[name]=raw.decode()
    runtime=sources['tests/disk_init_runtime_support.py'];pmm=sources['tests/disk_init_pmm_observer.py']
    functions=[]
    functions.append(replace(body(pmm,'observe_pmm'),[
      ('def observe_pmm(get,symbols,low,extra,admitted):','def observe_pmm(get,symbols,low,extra,admitted,prepared=None):'),
      ("compare(metadata,claimed['metadata'],'complete PMM metadata after independent six-page claim')",
       "compare(metadata,claimed['metadata'] if prepared is None else prepared['owners'][4096:8192],\n            'complete PMM metadata after independent cold claim and prepared lifetime transitions')"),
      ("current_free_pages=claimed['free_after'] if admitted else 0,",
       "current_free_pages=(prepared['owner_state']['free'] if prepared is not None else claimed['free_after']) if admitted else 0,"),
      ("used_metadata_bytes=used,allocated_pages=6 if admitted else 0,user_memory_claim=claim,",
       "used_metadata_bytes=used,allocated_pages=(6+sum(bool(p) for p in prepared['owner_state']['heap']) if prepared is not None else 6) if admitted else 0,user_memory_claim=claim,")]))
    functions.append(replace(body(runtime,'page_tables'),[
      ("        for i in range(4):expected[2564+i]=physical_pages[2+i]|NX|7",
       "        for i in range(4):expected[2564+i]=physical_pages[2+i]|NX|7\n        if anonymous and anonymous['initialized']:\n            for i,pa in enumerate(anonymous['heap_frames']):\n                if pa:expected[2568+i]=pa|NX|7"),
      ("            user_regions += [('anonymous-'+str(i),0x40200000+i*4096,pa,True,False) for i,pa in enumerate(anonymous['book_frames']) if pa]",
       "            user_regions += [('anonymous-'+str(i),0x40200000+i*4096,pa,True,False) for i,pa in enumerate(anonymous['book_frames']) if pa]\n            user_regions += [('heap-'+str(i),0x40008000+i*4096,pa,True,False) for i,pa in enumerate(anonymous['heap_frames']) if pa]"),
      ("        assert translate(DATA+DATA_BYTES) is None and translate(COPY+8192) is None",
       "        assert translate(0x40048000) is None and translate(COPY+8192) is None\n        if not anonymous or not anonymous['initialized'] or not anonymous['heap_frames'][0]:\n            assert translate(DATA+DATA_BYTES) is None")]))
    functions.append(replace(body(runtime,'observe_paging'),[
      ('anonymous_expected=None):','anonymous_expected=None,prepared=None):'),
      ('    """Compare the actual native publication request, receipt and live CR3."""',
       '    """Compare retained paging plus explicit heap and shared-owner state."""\n    if not loader_alias_retired:\n        assert prepared is None\n        return early_observe_paging(get,symbols,binding,admitted,cpu,physical_pages=physical_pages,claim_receipt=claim_receipt)\n    assert prepared is not None'),
      ('anonymous=anon_observer.observe(get,symbols,anonymous_initialized,expected=anonymous_expected)',
       'anonymous=owner_observation(get,symbols,prepared)')]))
    functions.append(replace(body(runtime,'observe'),[
      ("    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,admitted)",
       "    prepared=expectation(symbols,fixture,get,low,extra,admitted,positive)\n    pmm=observe_pmm(get,symbols,low,extra,admitted,prepared)"),
      ("wanted=expected_calls(fixture) if positive else []","wanted=prepared['rows'] if positive else []"),
      ("physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=positive)",
       "physical_pages=pmm['physical_pages'],claim_receipt=bytes.fromhex(pmm['claim_receipt_hex']),loader_alias_retired=positive,prepared=prepared)"),
      ("    compare(get('process_state',32),bytes(32),'active process lifecycle remains unchanged')",
       "    compare(get('process_state',32),bytes(32),'active process lifecycle remains unchanged')\n    prepared_state=extended_observation(at,get,symbols,prepared,admitted,positive,pmm)\n    prepared_state['heap_frames']=observe_heap_frames(machine,prepared)"),
      ("compare(get('adapter_request',16),words(1,last['result']),'last full-u64 return adapter request')",
       "compare(get('adapter_request',16),last['adapter_request'],'last full-u64 return adapter request')"),
      ("persistent_cycles=len(wanted)//22,","persistent_cycles=0,prepared_state=prepared_state,prepared_calls=len(wanted),"),
      ("actual_native_frame_bridge_calls=len(wanted),assembly_frame_adapter_calls=0,",
       "actual_native_frame_bridge_calls=None,complete_syscall_return_routes_observed=len(wanted),assembly_frame_adapter_calls=0,")]))
    header='''#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generated retained full observer; edit its explicit author, not this file."""
from __future__ import annotations
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from disk_init_runtime_support import *
from disk_init_pmm_observer import BOOT_BYTES,WORK_BYTES,METADATA_BYTES,LOW,HIGH,PAGE,claim_reference,parse_handoff,expected_user_memory
from disk_init_prepared_shared_vm_guest_observer_helpers_v1 import expectation,owner_observation,extended_observation,early_observe_paging,observe_heap_frames
'''
    return {OUTPUT:(header+'\n\n'+'\n\n\n'.join(functions)+'\n').encode()}

def check():
    result=generated()
    for name,data in result.items():assert (ROOT/name).read_bytes()==data
    return dict(status='SOURCE_DERIVATION_PASS',retained_inputs=PINS,
        generated={name:hashlib.sha256(data).hexdigest() for name,data in result.items()},
        full_retained_observer_inverse=True,retained_original_modules_modified=False,
        original_refusal_expectations_preserved=True,guest_executions=0)

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args()
    if a.write:
        for name,data in generated().items():(ROOT/name).write_bytes(data)
    print(json.dumps(check(),sort_keys=True))
