#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check real assembled runtime103 layouts with explicitly unexecuted stubs."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retirement image-layout controls require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_loader_retire_start_layout as layout
import disk_init_loader_retire_start_transport_binding as owner
import test_disk_init_import_start_image_layout as prior_test

def command(output,name,argv):
    result=subprocess.run(list(map(str,argv)),capture_output=True,timeout=60)
    (output/(name+'.stdout')).write_bytes(result.stdout)
    (output/(name+'.stderr')).write_bytes(result.stderr)
    (output/(name+'.command.json')).write_text(json.dumps(dict(argv=list(map(str,argv)),
        returncode=result.returncode),indent=2,sort_keys=True)+'\n')
    assert result.returncode==0,(name,result.returncode,result.stderr)
    return result.stdout

def fixture(output,name,source):
    obj=output/(name+'.o')
    command(output,name+'-assemble',['cc','-m64','-c','-nostdlib','-fno-pie',source,'-o',obj])
    symbols={line.split()[-1] for line in command(output,name+'-symbols',['nm','-u',obj]).decode().splitlines()}
    symbols-={'__kernel_start','__kernel_end'}
    symbols|={owner.ORIGINAL,owner.previous.TIMER,'native_disk_init_import_prepare',
              'ext2_vfs_import','native_disk_init_stop_report'}
    assert all(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',symbol) for symbol in symbols)
    stub=output/(name+'-unexecuted-layout-stubs.S')
    stub.write_text('.section .text\n'+''.join(
        f'.global {s}\n.type {s},@function\n{s}:\n ret\n.size {s},.-{s}\n' for s in sorted(symbols))
        +'.section .note.GNU-stack,"",@progbits\n')
    stub_obj=output/(name+'-unexecuted-layout-stubs.o')
    command(output,name+'-stubs',['cc','-m64','-c','-nostdlib','-fno-pie',stub,'-o',stub_obj])
    linked,converted=output/(name+'.elf'),output/(name+'.elf32')
    command(output,name+'-link',['ld','-nostdlib','-T',layout.LINKER,obj,stub_obj,'-o',linked])
    command(output,name+'-convert',['objcopy','-O','elf32-i386',linked,converted])
    return obj,(linked,converted),owner.legacy.physical_binding(linked)

def run(output):
    output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    source=layout.source_contract()
    integration=layout.integration_binding()
    alias_projection=owner.alias_source_binding()
    old_obj,old_images,old_physical=fixture(output,'original102',layout.predecessor.BOOT)
    new_obj,images,physical=fixture(output,'candidate103',layout.BOOT)
    storage=layout.bind_storage_objects(old_obj.read_bytes(),new_obj.read_bytes())
    symbols=physical['symbols']
    views=owner.physical_views(*images,symbols,original_images=old_images)
    binding=owner.binding(*images,symbols)
    observation=owner.boot_observe_binding(*images,symbols)
    calls=layout.call_binding(*images,symbols)
    retained={}
    for name in prior_test.RETAINED_BOUNDARIES:
        if name in ('loader_alias_retire_binding','boot_observe_binding','pages_start_alias_binding'):
            continue
        retained[name]=getattr(layout.predecessor,name)(*images,symbols)
    for name in ('import_start_binding','boot_progress_binding'):
        retained[name]=getattr(layout.predecessor,name)(*images,symbols)
    assert len(retained)==26
    pages_alias=owner.pages_start_alias_binding(*images,symbols)
    assert owner.REMOVED<=set(old_physical['symbols']) and not owner.REMOVED&set(symbols)
    controls=[]
    def reject(name,operation):
        try:
            operation()
        except (AssertionError,KeyError,ValueError,struct.error) as error:
            controls.append(dict(name=name,rejected=True,exception=type(error).__name__))
        else:
            raise AssertionError(('invalid runtime103 integration accepted',name))
    for before,after,name in (
        ('leaq paging_request(%rip),%rdi','leaq paging_request(%rip),%rsi','wrong-request-register'),
        ('leaq pml4(%rip),%rsi','leaq pml4(%rip),%rdx','wrong-tables-register'),
        ('leaq loader_alias_retire_receipt(%rip),%rdx','leaq loader_alias_retire_receipt(%rip),%rcx','wrong-receipt-register'),
        ('leaq loader_alias_retire_state(%rip),%rcx','leaq loader_alias_retire_state(%rip),%r8','wrong-observation-register'),
        ('testq %rax,%rax','testl %eax,%eax','truncated-status'),
        ('jne fatal_status','je fatal_status','inverted-status')):
        changed=layout.BOOT.read_bytes().replace(layout.NEW_RETIRE.encode(),
            layout.NEW_RETIRE.replace(before,after,1).encode(),1)
        reject('source-'+name,lambda changed=changed:layout.restore(changed))
    for index,path in enumerate(images):
        parsed=owner.elf(path.read_bytes())
        text=parsed['sections']['.text']
        site=symbols['loader_retire_start_arguments_site']
        for name,address,delta in (
            ('request-offset',site+3,8),('tables-offset',site+10,4096),
            ('receipt-offset',site+17,8),('observation-offset',site+24,8),
            ('call-target',symbols['loader_retire_start_call_site']+1,1)):
            raw=bytearray(path.read_bytes())
            offset=text['offset']+address-text['address']
            value=struct.unpack_from('<i',raw,offset)[0]
            struct.pack_into('<i',raw,offset,value+delta)
            changed=output/(str(parsed['bits'])+'-'+name+'.elf')
            changed.write_bytes(raw)
            pair=list(images);pair[index]=changed
            reject(str(parsed['bits'])+'-'+name,lambda pair=pair:owner.binding(*pair,symbols))
        for name,address,value in (
            ('truncate-status-test',symbols['loader_retire_start_call_return'],0x90),
            ('invert-status-guard',symbols['loader_retire_start_call_return']+4,0x84),
            ('invert-fill-guard',symbols['pages_call_return']+4,0x84)):
            raw=bytearray(path.read_bytes())
            raw[text['offset']+address-text['address']]=value
            changed=output/(str(parsed['bits'])+'-'+name+'.elf')
            changed.write_bytes(raw)
            pair=list(images);pair[index]=changed
            reject(str(parsed['bits'])+'-'+name,lambda pair=pair:owner.binding(*pair,symbols))
        start,end=symbols['loader_alias_retire_state'],symbols['loader_alias_retire_state']+16
        load=owner.import_transport._owner(parsed,start,end,6)
        ordinal=parsed['segments'].index(load)
        for field,value in (('address',load['address']+4096),
                            ('physical',load['physical']+4096),('flags',5)):
            changed=prior_test.changed_load(path,parsed,ordinal,field,value,output)
            pair=list(images);pair[index]=changed
            reject(str(parsed['bits'])+'-load-'+field,
                lambda pair=pair:owner.physical_views(*pair,symbols,original_images=old_images))
    reject('historical-three-call-retirement-rejected',lambda:owner.legacy.loader_alias_retire_binding(*images,symbols))
    reject('historical-three-observer-binding-rejected',lambda:owner.previous.boot_observe_binding(*images,symbols))
    reject('historical-pages-alias-binding-rejected',lambda:owner.legacy.pages_start_alias_binding(*images,symbols))
    assert len(controls)==31
    report=dict(schema='heptakernel.loader-retire-start-image-layout-regression.v1',
        status='PASS_UNEXECUTED_ELF_LAYOUT',source_contract=source,integration_binding=integration,
        storage_binding=storage,physical_views=views,retirement_binding=binding,
        exact_alias_source_projection=alias_projection,
        boot_observe_binding=observation,native_call_binding=calls,retained_boundary_bindings=retained,
        pages_alias_binding=pages_alias,
        rejected_controls=controls,actual_elf_bits=[64,32],assembly_fixture_compilations=4,
        linked_layout_images=4,hia_compilations=0,native_object_binding_performed=False,
        whole_runtime_stack_proofs_performed=False,stubs_executed=False,
        native_entries=0,guest_executions=0,runtime_qualified=False)
    (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    report=run(parser.parse_args().output)
    print(json.dumps(dict(status=report['status'],call_sites=len(report['native_call_binding']),
        preserved_boundaries=len(report['retained_boundary_bindings']),controls=len(report['rejected_controls']),
        native_entries=0,guest_executions=0)))
if __name__=='__main__':
    main()
