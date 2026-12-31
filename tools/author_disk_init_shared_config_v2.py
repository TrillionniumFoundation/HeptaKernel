#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a shared-v2 header adapter around the unchanged ordinary v1 owner."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('shared-v2 configuration source checks require assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path('src/disk_init_shared_config_v2.hepta')
ABI=Path('compatibility/disk-init-shared-config-v2-abi.json')
EXPORT='native_disk_init_shared_config_v2'
PROVIDER='native_disk_init_anon_config'
PROVIDER_SOURCE='src/disk_init_anon_config_v1.hepta'
CONSUMER='src/disk_init_shared_vm_coordinator.hepta'
MAGIC=int.from_bytes(b'HKVMC002','little')
UPDATES=((184,752),(192,8736),(200,16928),(208,2048),(216,24576),
         (224,0x40008000),(232,0x40048000),(240,5184),(248,0),(8,2),(0,MAGIC))
PINNED={
    PROVIDER_SOURCE:'343c5bd62edd07afbcaccf223da16ff168bdc86da4cc8f7f0b4a69ab637c1923',
    'compatibility/disk-init-anon-config-v1.json':'e612548524333e158fbdc5e3b4650069561fd02c8a184aa90fd5774999fb743e',
    CONSUMER:'34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba',
    'compatibility/disk-init-shared-vm-coordinator-contract.json':'3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c',
}
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def function(raw,name):
    found=re.findall(rb'(?ms)^fn '+name.encode()+rb'\(.*?^end\n',raw)
    assert len(found)==1,name
    return found[0]

PREFIX='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_shared_config_v2)
import native_disk_init_anon_config(mutbuf,readbuf,readbuf) -> (u64) effects(read,write,trap)
fn native_disk_init_shared_config_v2(state:mutbuf,phase:readbuf,request:readbuf) -> (u64) effects(read,write,trap) entry(start)
block start(state:mutbuf,phase:readbuf,request:readbuf)
  original_status:u64 = call(state,phase,request) {"function":"native_disk_init_anon_config"}
  zero:u64 = const() {"value":0}
  original_ok:bool = compare.eq(original_status,zero)
  branch original_ok publish(state) refused(original_status)
block publish(published_state:mutbuf)
'''
SUFFIX='''  success:u64 = const() {"value":0}
  ret(success)
block refused(refusal:u64)
  ret(refusal)
end
'''

def generated(root=ROOT):
    root=Path(root)
    inputs={path:(root/path).read_bytes() for path in PINNED}
    for path,expected in PINNED.items():assert sha(inputs[path])==expected,path
    original=json.loads(inputs['compatibility/disk-init-anon-config-v1.json'])
    assert original['export']==PROVIDER and original['exact_buffer_bytes']==[65600,8,32]
    assert original['scalar_register_words']==6 and original['all_refusals_preserve_all_roots']
    assert original['initial_empty_intervals']==[[0,4096],[8192,40960]]
    body=[]
    for index,(offset,value) in enumerate(UPDATES):
        body.extend((f'  update_{index}_at:usize = const() {{"value":{offset}}}',
                     f'  update_{index}_value:u64 = const() {{"value":{value}}}',
                     f'  update_{index}_written:u32 = call(published_state,update_{index}_at,update_{index}_value) {{"function":"shared_config_v2_write"}}'))
    helper=function(inputs[PROVIDER_SOURCE],'config_write_word')
    helper=helper.replace(b'fn config_write_word(',b'fn shared_config_v2_write(',1)
    source=(PREFIX+'\n'.join(body)+'\n'+SUFFIX).encode()+helper
    checks={name:dict(bytes=len(function(inputs[CONSUMER],name)),sha256=sha(function(inputs[CONSUMER],name)))
            for name in ('ac_config','sc_config_extra','ac_numeric','ac_disjoint','ac_read')}
    contract=dict(schema='heptakernel.disk-init-shared-config-abi.v2',status='SOURCE_ONLY',
        source=str(SOURCE),source_bytes=len(source),source_sha256=sha(source),export=EXPORT,
        profile='hepta.hia.program.disjoint.v1',parameters=['mutbuf','readbuf','readbuf'],
        parameter_codes=[7,6,6],result='u64',result_code=1,effects=['read','write','trap'],
        effect_bits=14,contract=1,machine_argument_words=6,exact_root_bytes=[65600,8,32],
        imports=[dict(name=PROVIDER,source=PROVIDER_SOURCE,parameters=['mutbuf','readbuf','readbuf'],
            parameter_codes=[7,6,6],result='u64',result_code=1,effect_bits=14,contract=1,
            machine_argument_words=6,source_sha256=PINNED[PROVIDER_SOURCE])],
        original_inputs={p:dict(bytes=len(raw),sha256=sha(raw)) for p,raw in inputs.items()},
        unchanged_validation=dict(original_provider_called_once_before_any_adapter_store=True,
            complete_original_shape_checks=True,original_phase_required=8,
            original_request_version=1,original_geometry=True,
            original_initial_empty_intervals=[[0,4096],[8192,40960]],
            error_order=original['error_order'],all_nonzero_u64_statuses_propagated=True,
            actual_pointer_introspection=False,pointer_identity_is_caller_obligation=True),
        publication=dict(magic_bytes='HKVMC002',magic=str(MAGIC),version=2,
            replacement_words=[dict(offset=offset,value=str(value)) for offset,value in UPDATES],
            every_other_original_header_word_unchanged=True,magic_written_last_by_adapter=True,
            only_combined_write_interval=[0,256],request_unchanged=True,phase_unchanged=True,
            all_refusals_preserve_all_roots=True,whole_state_atomic_publication=False),
        consumer=dict(source=CONSUMER,source_sha256=PINNED[CONSUMER],checks=checks,
            matches_original_ac_config_and_sc_config_extra=True,
            pool_relative=40960,claim_relative=53312,owner_envelope_bytes=65600,
            original_tables_bytes=24576,all_original_geometry_retained=True),
        required_boot_order=[
            'Acquire the accepted immutable image and phase8 through the existing boot chain.',
            'Call this configuration adapter with a fresh shared context before any writes into [0,4096) or [8192,40960).',
            'Only after successful configuration may Slice A bootstrap publish its protected policy at [1280,1408).',
            'Derive accepted load ranges at1168/32 and the independent initial byte ceiling at1200, then initialize shared ownership through the existing admitted path before routing any brk request.',
        ],
        caller_contract=[
            'The caller supplies resident complete roots65600/8/32, pairwise disjoint and disjoint from active frames, under exclusive BSP ownership.',
            'Request.base is the actual address of the supplied state root, request.root is the exact original page-table root, and request.end is the actual protected image end. Numeric equality and range validation do not authenticate these identities.',
            'No concurrent observer may see the intermediate v1 header or the individual v2 byte stores. This adapter has no rollback or global atomicity claim.',
            'The same live system allocation supplies the context+0/40960, pool+40960/12288 and claim+53312/12288 views checked by the unchanged shared coordinator.',
            'Production cold-call/return proof, image linking, stack closure and actual singleton policy initialization order remain separate pending obligations.',
        ],
        future_native_graph=dict(objects=2,abi_records=3,external_call_relocations=1,
            original_provider_modified=False,ordinary_buffer_exports=2),
        qualification=dict(native_compilation=False,native_execution=False,guest_execution=False,
            model_execution=False,model_evidence_report_required=True,boot_coupling=False,
            actual_pointer_binding=False,physical_ownership=False,default_runtime_adopted=False),
        full_linux_acceptance='HOLD')
    abi=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    return {SOURCE:source,ABI:abi}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=ROOT)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args();rows=[]
    for path,raw in generated(args.root).items():
        target=args.root/path
        if args.check:assert target.read_bytes()==raw,path
        else:
            target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        rows.append(dict(path=str(path),bytes=len(raw),sha256=sha(raw)))
    print(json.dumps(dict(status='SOURCE_BINDING_PASS' if args.check else 'AUTHORED',
        files=rows,native_compilations=0,target_calls=0,guest_executions=0)))

if __name__=='__main__':
    main()
