#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check source-only syscall59 routing and the missing live exec consumer."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location('exec_frame_source_model',ROOT/'tests/test_disk_init_exec_frame_reserve_source_v1.py')
model=importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name]=model
SPEC.loader.exec_module(model)
SOURCES={
 'usercopy':'src/disk_init_usercopy_frame.hepta',
 'vm':'src/disk_init_vm_frame.hepta',
 'vfs':'src/x86_linux_vfs_dispatch.hepta',
 'callback':'arch/x86_64/disk_init_callback_dispatch_boot.S',
 'runtime':'tools/build_disk_init_runtime.py',
 'composition':'tools/build_disk_init_memory_commit_runtime_v1.py',
 'entry':'tools/ensure_hia_production_boot_v2.py',
 'make':'Makefile',
 'prepare':'src/disk_init_exec_commit_prepare_v1.hepta',
 'legacy_publish':'src/vfs_exec_image.hepta',
 'claim':'src/disk_init_user_memory_claim.hepta',
 'allocator':'src/pmm_multi_arena.hepta',
 'nonblock':'src/disk_init_nonblock.hepta'}
sha=lambda b:hashlib.sha256(b).hexdigest()


class BoundaryRoute(model.SourceInterpreter):
    def __init__(self,source,target,sentinel):
        super().__init__(source=source)
        self.target,self.sentinel,self.boundaries=target,sentinel,[]
    def run(self,name,args):
        if name==self.target:
            self.boundaries.append(dict(target=name,buffer_lengths=[v.size for v in args],returned_sentinel=self.sentinel))
            return self.sentinel
        return super().run(name,args)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    raw={key:(ROOT/path).read_bytes() for key,path in SOURCES.items()}
    manifest={SOURCES[key]:dict(bytes=len(b),sha256=sha(b),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()) for key,b in raw.items()}
    for key,b in raw.items():
        dest=out/'sources'/SOURCES[key];dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b)
    checks={
      'default_runtime104':b'all: production-kernel-v2\n' in raw['make'],
      'v2_selects_runtime104_builder':b'BUILDER = "tools/build_disk_init_memory_commit_runtime_v1.py"' in raw['entry'],
      'runtime104_imports_original_runtime':b'import build_disk_init_runtime as original' in raw['composition'],
      'callback_calls_original_usercopy':b'bridge_call_site:\n    call native_disk_init_usercopy_frame\n' in raw['callback'],
      'runtime_bridge_target_retained':b"CALLS['callback_dispatch']=native.EXPORTS['callback_dispatch']" in raw['runtime'],
      'private_prepare_readonly_inputs':b'fn native_disk_init_exec_commit_prepare_v1(raw:readbuf,context:readbuf,packet:mutbuf)' in raw['prepare'],
      'private_prepare_no_hardware_operations':b'x86.' not in raw['prepare'],
      'legacy_hardware_publisher_requires_raw_scalar_addresses':b'fn exec_publish(start_q:u64,start_r:u64,start_s:u64)' in raw['legacy_publish'],
      'legacy_hardware_publisher_has_parent_cas':b'x86.atomic.cmpxchg64(exchange_pdpt,exchange_expected,exchange_candidate)' in raw['legacy_publish'],
      'legacy_publisher_not_imported_by_default_usercopy':b'exec_publish' not in raw['usercopy'],
      'legacy_claim_requires_pristine_metadata_match':b'function":"um_metadata_match"' in raw['claim'],
    }
    assert all(checks.values()),checks
    results=[]
    for nr in (59,0x10000003b,0xffffffff0000003b):
        frame=bytearray(160);model.put(frame,112,nr)
        for key,export,target,context_bytes,sentinel in (
          ('usercopy','native_disk_init_usercopy_frame','native_disk_init_vm_frame',122880,0x12345678),
          ('vm','native_disk_init_vm_frame','native_vfs_frame_bridge',81920,0x87654321)):
            vm=BoundaryRoute(raw[key],target,sentinel)
            roots=[model.root(frame,'raw',True),model.root(bytes(4096),'user',True),model.root(bytes(context_bytes),'context',True)]
            status=vm.run(export,roots)
            assert status==sentinel and len(vm.boundaries)==1
            assert all(not r.storage.writes and not r.storage.loans for r in roots)
            results.append(dict(kind='actual_source_selector_with_import_sentinel',number=nr,
              export=export,status=status,boundaries=vm.boundaries,instructions=vm.instructions,
              note='Sentinel proves the selected import only; it is not a provider success or live syscall execution.'))
        request=bytearray(224);model.put(request,0,nr)
        vm=model.SourceInterpreter(source=raw['vfs'])
        roots=[model.root(request,'request',True),model.root(bytes(4192),'arena',True),model.root(bytes(9024),'state',True)]
        status=vm.run('native_linux_vfs_dispatch',roots)
        assert status==model.NEG(38)
        assert not roots[1].storage.writes and not roots[2].storage.writes
        assert roots[0].storage.data==bytearray(model.words(59)+bytes(216))
        assert not vm.provider_calls
        results.append(dict(kind='actual_source_dispatch_result',number=nr,status=status,signed_status=-38,
                            instructions=vm.instructions,external_provider_calls=0))
    report=dict(schema='heptakernel.disk-init-exec-live-route-source.v1',status='PASS',
      source_commit='13f535de77b4e22ebb565691bea2321ac11f0df8',sources=manifest,checks=checks,cases=results,
      live_exec_consumer_implemented=False,default_exec59_adopted=False,live_page_publications=0,
      new_native_subject_executions=0,new_guest_executions=0,
      route_scope='Two real source selectors with explicit import sentinels and the final real ordinary dispatcher; not a composed native or guest call.')
    (out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',cases=len(results),default59_errno=-38,
      live_exec_consumer_implemented=False,new_native_subject_executions=0,new_guest_executions=0)))


if __name__=='__main__':main()
