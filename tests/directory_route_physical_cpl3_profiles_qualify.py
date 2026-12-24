#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete text relocation and actual caller-stack binding for the combined image."""
from __future__ import annotations
import argparse,json,shutil,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_owner_v2_adoption_stack as a
import directory_workspace327_owner_v2_atomic_stack as atom
import ext2_dir_whole_call_cpl3_stack as c
import ext2_dir_whole_call_dispatch_v1_cpl3_build as d
identity,sha,elf=a.identity,a.sha,a.elf

def qualify(out):
    out=Path(out).resolve();linked=out/'image.elf64';converted=out/'image.elf32';p=elf(linked.read_bytes())
    fs=p['sections'];symbols=p['symbols'];sym={n:r['value'] for n,r in symbols.items()}
    assert not [r for r in symbols.values() if r['section']==0]
    p32=a.sections32(converted.read_bytes());alloc={n for n,r in fs.items() if r['flags']&2}
    assert alloc=={n for n,r in p32.items() if r['flags']&2}
    for n in alloc:
        assert all(fs[n][k]==p32[n][k] for k in ('type','flags','address','size','alignment')),n
        if fs[n]['type']!=8:assert fs[n]['data']==p32[n]['data'],n
    assert a.programs(linked.read_bytes())==a.programs(converted.read_bytes())
    intervals=[];bound={};all_objects=sorted(out.glob('adopt_*.o'))+sorted(out.glob('route_*.o'))
    all_objects=[x for x in all_objects if x.name!='adopt_lease.o']
    def final_section(base,size):
        matches=[r for r in fs.values() if r['flags']&2 and r['type']!=8 and r['address']<=base<base+size<=r['address']+r['size']]
        assert len(matches)==1,(hex(base),size);return matches[0]
    def check_section(parsed,name,base,targets):
        raw=parsed['sections'][name];expected=bytearray(raw['data']);calls=[]
        for relname,rel in parsed['sections'].items():
            if rel['type']!=4 or not rel['size'] or relname!='.rela'+name:continue
            for off,info,add in struct.iter_unpack('<QQq',rel['data']):
                typ=info&0xffffffff;s=parsed['records'][info>>32]
                value=targets(s)+add
                if typ in (2,4):value-=base+off
                assert typ in (1,2,4,10,11)
                fmt={1:'<Q',2:'<i',4:'<i',10:'<I',11:'<i'}[typ]
                struct.pack_into(fmt,expected,off,value);calls.append((off,typ,s['name'],value))
        sec=final_section(base,len(expected));at=base-sec['address']
        assert sec['data'][at:at+len(expected)]==expected,(name,hex(base))
        return dict(base=base,bytes=len(expected),sha256=sha(expected),relocations=calls)
    for obj in all_objects:
        src=elf(obj.read_bytes());exports={n:r for n,r in src['symbols'].items() if r['info']==18 and r['section']!=0}
        assert exports,obj
        bases={sym[n]-r['value'] for n,r in exports.items()};assert len(bases)==1,obj;base=bases.pop()
        row=check_section(src,'.text',base,lambda r:sym[r['name']] if r['section']==0 else base+r['value'])
        intervals.append((base,base+row['bytes']));bound[obj.stem]=row
    ordinary=[];ordinary_names=[];metadata=[]
    for obj in all_objects:
        parsed=elf(obj.read_bytes())
        if '.hia.abi' not in parsed['sections']:continue
        ordinary_names.append(obj.name)
        ordinary.extend(d.common.abi_records(obj))
        metadata.append(parsed['sections']['.hia.abi']['data'])
    exports={r['name']:r for r in ordinary if r['kind']==2}
    assert len(exports)==sum(r['kind']==2 for r in ordinary)
    imports=[r for r in ordinary if r['kind']==1]
    for r in imports:
        target=exports[r['name']]
        for field in ('contract','parameters','result','effects','register_words'):
            assert r[field]==target[field],(r['name'],field)
    # Actual ordinary metadata contents, independently partition the final
    # section without assuming object order from a different graph.
    retained=fs['.hia.abi']['data'];remaining=list(metadata);cursor=0
    while remaining:
        matches=[i for i,v in enumerate(remaining) if retained[cursor:cursor+len(v)]==v]
        assert len(matches)==1;v=remaining.pop(matches[0]);cursor+=len(v)
    assert cursor==len(retained)
    caller=d.caller.inspect_object((out/'route_copyout.o').read_bytes())
    caller_bind=d.base.userviews_contract.bind_ordinary_providers(caller,ordinary)
    assert {x['name'] for x in caller_bind}==set(d.caller.IMPORTS)-{'native_disk_init_usercopy'}
    assert ('route_domain_plan.o' in ordinary_names)!=('route_plan.o' in ordinary_names)
    typed=dict(ordinary_objects=len(ordinary_names),ordinary_records=len(ordinary),ordinary_imports=len(imports),
        unique_exports=len(exports),nonprivileged_dispatch_imports=caller_bind,
        ordinary_metadata_exact=True,combined_cap24_gate_claimed=False)
    src=elf((out/'fixture.o').read_bytes());by_index={r['index']:n for n,r in src['sections'].items()}
    anchors={'.text.adoption':'directory327_boot_admit','.rodata.adoption':'directory327_lease_config',
             '.text.route':'directory_route_load_user','.rodata.route':'directory_route_gdt'}
    bases={n:fs[n]['address'] for n in ('.multiboot','.text.boot','.data.boot')}
    for n,anchor in anchors.items():bases[n]=sym[anchor]-src['symbols'][anchor]['value']
    def target(r):
        if r['section']==0:return sym[r['name']]
        if r['section']==0xfff1:return r['value']
        return bases[by_index[r['section']]]+r['value']
    fixtures={n:check_section(src,n,base,target) for n,base in bases.items()}
    for n in ('.text.adoption','.text.route'):
        row=fixtures[n];intervals.append((row['base'],row['base']+row['bytes']))
    intervals.sort();assert all(x[1]<=y[0] for x,y in zip(intervals,intervals[1:]))
    decoder=Path(shutil.which('objdump')).resolve()
    instructions={}
    for n in ('.text','.route_text'):
        s=fs[n];instructions.update(a.build.stack.decode(s['data'],s['address'],decoder))
    assert atom.verify_exact_extension();controls=atom.atomic_controls()
    # Every native entry invoked by the selected route and by boot is proved
    # against actual final instruction bytes and bound exact object spans.
    roots=['directory327_boot_admit','directory327_adoption_prepare','native_ext2_snapshot','native_ext2_dir_fd_init',
      'native_ext2_dir_fd_open','directory327_lease','native_disk_init_syscall_start',
      'native_disk_init_callback_observe','native_directory_syscall_route_select_v1',
      'native_ext2_dir_whole_call_dispatch_v1','native_disk_init_callback_dispatch']
    boot_roots=roots[:7]
    if 'directory_route_transfer_controls' in sym:boot_roots.append('directory_route_transfer_controls')
    if (out/'profile.json').is_file() and json.loads((out/'profile.json').read_bytes())['profile']=='whole-cross-page-shared-cursor':boot_roots.append('native_ext2_dir_fd_dispatch')
    roots=list(dict.fromkeys(boot_roots+roots[7:]))
    measured={}
    for name in roots:
        eng=atom.AtomicAnalyzer(instructions,intervals,sym,-1,262144)
        v=eng.function(sym[name]);assert v['return_sites']>0 and not eng.handoff_sites
        measured[name]=v['bytes']
    # Capture and IRET are the exact already-qualified special architectural
    # bodies. Recheck actual linked bytes and actual capture call debt.
    adapted={**sym,'native_syscall_capture':sym['native_dir_cpl3_capture'],
             'syscall_top':0x260000,'syscall_callback':sym['syscall_callback']}
    cap=c.capture_stack.capture_entry(instructions,adapted)
    assert cap['callback_entry_debt']==168 and cap['captured_frame_bytes']==160
    assert bound['route_capture']['sha256']=='f6fc65e0b8d34c8e0919349adc879f4eb007f634aed8333b911f5307894685dd'
    assert bound['route_iret']['relocations']==[]
    callback={i:x for i,x in instructions.items() if sym['syscall_callback']<=i<fixtures['.text.route']['base']+fixtures['.text.route']['bytes']}
    names=['native_disk_init_callback_observe','native_directory_syscall_route_select_v1',
           'native_directory_workspace327_lease','native_ext2_dir_whole_call_dispatch_v1','native_disk_init_callback_dispatch']
    allowed={sym[n]:(232,232+measured['directory327_lease' if n=='native_directory_workspace327_lease' else n]) for n in names}
    cb=c.transport_cfg(callback,sym['syscall_callback'],168,allowed,
       terminals={sym['fatal_status'],sym['directory_route_terminal'],sym['process_exit']})
    assert len(cb['calls'])==8 and len(cb['returns'])==1
    cb_peak=cb['maximum_stack_debt'];cb_required=3*cb_peak+4096
    assert cb_required<=262144
    # Boot main has a single canonical prologue, calls only independently
    # proved returning entries, and uses the unchanged nonreturning IRET.
    main={i:x for i,x in instructions.items() if sym['directory327_route_main']<=i<sym['directory327_route_main']+symbols['directory327_route_main']['size']}
    direct=[(k,a.build.stack.direct_target(i)) for k,i in main.items() if i.operation=='call']
    allowed_boot={sym[n] for n in boot_roots}|{sym['native_dir_cpl3_iret']}
    assert all(target in allowed_boot for _,target in direct)
    ops=c.stack_operations(main)
    # One canonical RBP save/leave, HCALL trace PUSHF/POP pairs only.
    assert ops[0][:2]==('push','rbp') and ops[-2][:2]==('leave','') and ops[-1][:2]==('ret','')
    assert all(v[:2] in (('pushf',''),('pop','r11')) for v in ops[1:-2])
    assert len(ops[1:-2])%2==0
    assert all(ops[i][:2]==('pushf','') and ops[i+1][:2]==('pop','r11') for i in range(1,len(ops)-2,2))
    boot_peak=24+max(measured[n] for n in boot_roots);boot_required=3*boot_peak+4096
    assert boot_required<=65536
    result=dict(status='PASS',image=identity(linked),converted=identity(converted),native_texts=bound,fixture=fixtures,
      complete_allocated_sections_equal=True,complete_text_relocation_binding=True,atomic_controls=controls,typed=typed,
      native_stack_bytes=measured,callback_stack_peak=cb_peak,callback_required=cb_required,callback_capacity=262144,
      boot_peak=boot_peak,boot_required=boot_required,boot_capacity=65536,callback=cb,
      original_iret_text_bound=True,physical_guest_executions=0)
    a.write(out/'qualification.json',result);return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--build',required=True);x=p.parse_args();r=qualify(x.build)
 print(json.dumps({k:r[k] for k in ('status','callback_required','boot_required')}))
