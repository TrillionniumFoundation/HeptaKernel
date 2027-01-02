#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original analyzers on complete native/C paths plus locked Capture/IRET."""
from __future__ import annotations
from pathlib import Path
import directory_workspace327_fd_cpl3_guest_v1_support as build
import ext2_dir_whole_call_dispatch_v1_cpl3_stack as original_cpl3
from test_guest_workspace_activation import atomic_projection
stack,elf=build.adoption.stack,build.elf

def prove(image,binding,graph,decoder):
    parsed=elf(Path(image).read_bytes());text=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items() if n}
    decoded=stack.decode(text['data'],text['address'],decoder);modeled=dict(decoded);atomics=[]
    rows=binding['objects']
    spans=[(r['start'],r['end']) for r in rows.values() if r['kind'] not in ('capture','iret')]
    for address,i in decoded.items():
        if i.operation=='lock':
            assert sum(a<=address<b for a,b in spans)==1
            modeled[address]=atomic_projection(i);atomics.append(dict(address=address,raw=i.raw.hex()))
    native=stack.Analyzer(modeled,spans,symbols,-1,262144)
    exports={n:a for r in rows.values() if r['kind'] not in ('capture','iret') for n,a in r['exports'].items()}
    native_rows={n:native.function(a) for n,a in exports.items()}
    allspans=[(r['start'],r['end']) for r in rows.values()]
    functions={r['value']:(n,r['size']) for n,r in parsed['symbols'].items()
      if r['info']&15==2 and r['size'] and r['section']==text['index'] and not any(a<=r['value']<b for a,b in allspans)}
    caller=build.lease_support.TransportStack(modeled,symbols,functions,native)
    phases={}
    for name,entry,call_label,return_label,bottom,top,capacity in (
      ('original','directory327_guest_main','guest_call','guest_return','stack_bottom','stack_top',65536),
      ('setup','directory327_fd_cpl3_main','directory_guest_call','directory_guest_return',
       'directory_stack_bottom','directory_stack_top',262144)):
        row=caller.analyze(symbols[entry]);call=decoded[symbols[call_label]]
        assert stack.direct_target(call)==symbols[entry] and call.following==symbols[return_label]
        bound=row['bytes']+8;required=3*bound+4096
        assert required<=capacity,(name,bound,required,capacity)
        assert symbols[top]-symbols[bottom]==capacity
        phases[name]=dict(complete_caller_bytes=bound,required_stack_bytes=required,
          capacity=capacity,capacity_multiple=3,reserve=4096)
    cb=caller.analyze(symbols['directory327_fd_cpl3_callback'])
    aliases={'native_syscall_capture':'native_dir_cpl3_capture','syscall_top':'directory_stack_top',
      'syscall_callback':'directory_capture_callback'}
    capture=original_cpl3.capture_stack.capture_entry(decoded,{**symbols,**{k:symbols[v] for k,v in aliases.items()}})
    assert capture['callback_entry_debt']==168 and capture['captured_frame_bytes']==160
    caprow=rows['capture'];lock=original_cpl3.json.loads(original_cpl3.capture_stack.CAPTURE_LOCK.read_bytes())
    assert caprow['original_sha256']==caprow['linked_sha256']==lock['terminal_text_sha256']
    assert not caprow['relocations']
    assert build.identity(graph['entries']['capture']['compiler']['path'])['sha256']==lock['compiler_sha256']
    begin,end=symbols['directory_capture_callback'],symbols['directory_capture_callback_end']
    cbins={a:i for a,i in decoded.items() if begin<=a<end}
    ops=original_cpl3.stack_operations(cbins)
    expected=[('push',r) for r in ('rbx','rbp','r12','r13','r14','r15')]+[
      ('sub','rsp,0x8'),('pushf',''),('pop','rax'),('add','rsp,0x8')]+[
      ('pop',r) for r in ('r15','r14','r13','r12','rbp','rbx')]+[('ret','')]
    assert [(op,args) for op,args,*_ in ops]==expected
    peak=232+cb['bytes']
    cfg=original_cpl3.transport_cfg(cbins,begin,168,
      {symbols['directory327_fd_cpl3_callback']:(232,peak)},terminals={symbols['directory_cpl3_stopped']})
    assert len(cfg['calls'])==len(cfg['returns'])==1 and not cfg['back_edges']
    assert cfg['calls'][0]['address']==symbols['directory_callback_call']
    assert decoded[symbols['directory_callback_call']].following==symbols['directory_callback_return']
    required=3*max(peak,cfg['maximum_stack_debt'])+4096
    assert required<=262144,(peak,required)
    phases['capture_callback']=dict(c_entry_debt=232,complete_caller_bytes=cb['bytes'],
      actual_stack_peak=peak,required_stack_bytes=required,capacity=262144,capacity_multiple=3,reserve=4096)
    iret=rows['iret'];site=symbols['initial_iret_call_site'];after=symbols['initial_iret_return_site']
    built={'binding':{'native':{'iret':dict(text_start=iret['start'],text_bytes=iret['bytes'],
      text_sha256=iret['linked_sha256'],relocations=iret['relocations'])},
      'call_sites':{'initial_iret':dict(call_site=site,return_site=after,entry=symbols['native_dir_cpl3_iret'])}}}
    initial=original_cpl3.initial_iret_proof(parsed,decoded,{'objects':{'iret':graph['entries']['iret']}},built)
    assert initial['actual_initial_path_peak']==888
    assert sum(c['target']=='intentional-NX-fetch-only' for f in caller.cache.values() for c in f['calls'])==1
    return dict(status='PASS',phases=phases,native_exports=native_rows,native_function_count=len(native.functions),
      transport_functions={str(k):v for k,v in sorted(caller.cache.items())},atomic_sites=atomics,
      capture=capture,capture_aliases=aliases,callback_operations=ops,callback_cfg=cfg,initial_iret=initial,
      original_native_analyzer=build.identity(Path(stack.__file__)),
      original_transport_analyzer=build.identity(Path(build.lease_support.__file__)),
      original_capture_analyzer=build.identity(Path(original_cpl3.capture_stack.__file__)),
      original_65536_policy_preserved=True,all_normal_subject_calls_direct=True,
      complete_capture_lock=build.identity(original_cpl3.capture_stack.CAPTURE_LOCK),
      generic_indirect_calls_admitted=False,interrupts_masked_bsp_only=True)
