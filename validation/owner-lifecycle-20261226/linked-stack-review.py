#!/usr/bin/env python3
"""Read-only focused stack review of the frozen sequential lifecycle guest."""
import importlib.util,json,re,shutil,struct,sys
from pathlib import Path

ROOT=Path('/tmp/heptakernel-f6ac-local/HeptaKernel')
INSPECTOR=Path('/tmp/heptakernel-f6ac-owner/patch/tools/inspect_x86_owner_current_frame_stack.py')
CAMPAIGN=Path('/tmp/heptakernel-f6ac-owner-lifecycle/campaign-r3/report.json')
OUT=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('owner_stack_private',INSPECTOR)
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
require=m.require;identity=m.identity
require(identity(INSPECTOR)['sha256']=='5f879bfd3ea5a3135ec4c543a92c5ef0ae69728a5a67e6cac16409ce58412efa','owner inspector differs')
campaign=json.loads(CAMPAIGN.read_bytes());require(campaign['status']=='PASS','completed lifecycle report required')
base=m.load_base(ROOT);decoder=Path(shutil.which('objdump')).resolve()
owner=Path(campaign['build']['binding']['native_object']['path'])
require(identity(owner)==campaign['build']['binding']['native_object'] and
        identity(owner)['sha256']=='605b390c472448427269ddbadef2db9af6b5eb355357ce02a04cca3816dbc19a','full owner object differs')
obj,owner_text,exports=m.object_text(base,owner)
native_insns=base.decode(owner_text,0,decoder)
for ins in native_insns.values():
    if ins.operation=='lock':require(ins.raw==m.LOCK_CMPXCHG64 and ins.operands=='cmpxchg QWORD PTR [rdx],rcx','unmodeled atomic instruction')
native=base.Analyzer(native_insns,[(0,len(owner_text))],{},-1,1<<20)
roots={name:native.function(exports[m.ALIASES[name]]['value']) for name in ('f19','f21')}
require({name:8+row['bytes'] for name,row in roots.items()}=={'f19':7520,'f21':5760},'native entry bound changed')

image=CAMPAIGN.parent/'build/guest.elf';image32=CAMPAIGN.parent/'build/guest32.elf'
initial={str(path.resolve()):identity(path) for path in (CAMPAIGN,owner,image,image32,INSPECTOR,decoder,Path(__file__))}
for path in set(base.source_paths())|{Path(base.elf.__globals__['__file__']).resolve()}:
    initial[str(path.resolve())]=identity(path)
for path in (image,image32):
    require(identity(path) in campaign['build'].values(),'linked lifecycle image receipt differs')
images=[base.elf(path.read_bytes()) for path in (image,image32)]
elf=images[0];symbols=elf['symbols'];text=elf['sections']['.text'];start=text['address']
owner_base=symbols['hia_owner_lease_initialize']['value']-exports['hia_owner_lease_initialize']['value']
for parsed in images:
    loaded=parsed['sections']['.text'];offset=owner_base-loaded['address']
    require(loaded['data'][offset:offset+len(owner_text)]==owner_text,'complete native text is not present in both images')
    for name,row in exports.items():
        require(parsed['symbols'][name]['value']==owner_base+row['value'] and parsed['symbols'][name]['size']==row['size'],
                'full native export binding differs')
require(images[0]['sections']['.text']['data']==images[1]['sections']['.text']['data'],'image text differs')
instructions=base.decode(text['data'],start,decoder)
def at(address,size):
    for section in elf['sections'].values():
        if section['type']!=8 and section['address']<=address and address+size<=section['address']+section['size']:
            off=address-section['address'];return section['data'][off:off+size]
    raise ValueError('unbound loaded bytes')

wrapper=symbols['owner_lifecycle_invoke'];waddr=wrapper['value'];wraw=at(waddr,wrapper['size'])
require(wraw.hex()=='554889e54989fb4989f2498b3a498b7208498b5210498b4a184d8b42204d8b4a2841ffd3fa5dc3',
        'native invocation wrapper differs')
require(symbols['owner_lifecycle_indirect_call']['value']==waddr+33 and
        symbols['owner_lifecycle_call_return']['value']==waddr+36,'wrapper call/return labels differ')
native_targets={symbols[m.ALIASES[name]]['value']:name for name in roots}
helper_names=('panic','context','core','copy_text','owner_lifecycle_main')
helper_addresses={symbols[name]['value']:name for name in helper_names}
summaries={};active=set();indirect_jumps=[];stack_writes=[];invocations=[]
ordinary=set(base.ORDINARY)|{'sti','cs','data16','movsxd','sar','dec','neg','not'}

def function(name):
    if name in summaries:return summaries[name]
    require(name not in active,'recursive C observer call');active.add(name)
    symbol=symbols[name];begin=symbol['value'];end=begin+symbol['size']
    queue=[(begin,0,None)];seen=set();debts={};peak=0;returns=set();calls=set();halt_sites=set()
    while queue:
        pc,debt,rdi=queue.pop();state=(pc,debt,rdi)
        if state in seen:continue
        require(begin<=pc<end and pc in instructions,'C branch escaped complete function')
        require(pc not in debts or debts[pc]==debt,'different stack debts merge at a C instruction')
        debts[pc]=debt;seen.add(state);ins=instructions[pc];op,args=ins.operation,ins.operands
        require(ins.following<=end,'C instruction crosses function boundary')
        destinations=[ins.following]
        if op=='push':base.push_pop_register(ins,True);debt+=8
        elif op=='pushf':require(ins.raw==b'\x9c','push flags width differs');debt+=8
        elif op=='pop':base.push_pop_register(ins,False);debt-=8
        elif op=='ret':
            require(ins.raw==b'\xc3' and debt==0,'unbalanced C return');returns.add(pc);destinations=[]
        elif op=='call':
            target=base.direct_target(ins);calls.add((pc,target))
            if target==waddr:
                require(name=='owner_lifecycle_main' and rdi in native_targets,'invocation target not restricted to the two qualified entries')
                entry=native_targets[rdi];child=8+8+roots[entry]['bytes']
                # Child excludes the C->wrapper CALL, includes wrapper RBP and
                # its own indirect CALL. Native analyzer excludes its caller RA.
                peak=max(peak,debt+8+child)
                item=dict(call=pc,main_debt=debt,entry=entry,wrapper_peak_excluding_c_call=child)
                if item not in invocations:invocations.append(item)
            else:
                require(target in helper_addresses,'unbound C helper call')
                child=function(helper_addresses[target]);peak=max(peak,debt+8+child['bytes'])
                if not child['return_sites']:destinations=[]
            rdi=None
        elif op=='jmp':
            if ins.raw.startswith(bytes.fromhex('ff24fd')):
                require(name=='owner_lifecycle_main' and len(ins.raw)==7,'unmodeled indirect C jump')
                prev=[instructions[q] for q in sorted(instructions) if begin<=q<pc][-3:]
                require([(p.operation,p.operands) for p in (prev[0],prev[2])]==
                        [('cmp','QWORD PTR [rax],0x5'),('mov','rdi,QWORD PTR [rax]')] and
                        prev[1].operation=='ja' and prev[0].following==prev[1].address and
                        prev[1].following==prev[2].address and prev[2].following==pc,
                        'six-entry C switch is not guarded')
                table=int.from_bytes(ins.raw[3:],'little');destinations=list(struct.unpack('<6Q',at(table,48)))
                require(all(begin<=p<end and p in instructions for p in destinations),'switch table leaves the observer function')
                binding=dict(address=pc,table=table,bytes_hex=at(table,48).hex(),targets=destinations)
                if binding not in indirect_jumps:indirect_jumps.append(binding)
            else:destinations=[base.direct_target(ins)]
        elif op in base.CONDITIONAL:destinations.append(base.direct_target(ins))
        elif op=='hlt':halt_sites.add(pc)
        else:
            require(op in ordinary,'unmodeled C instruction: '+op+' '+args)
            first=args.split(',')[0]
            if first in base.SP_NAMES:
                require(first=='rsp' and op in ('sub','add'),'unmodeled C stack-pointer write')
                amount=base.immediate(args);debt+=amount if op=='sub' else -amount
                item=dict(address=pc,operation=op,bytes=amount)
                if item not in stack_writes:stack_writes.append(item)
            if first in ('rdi','edi','di','dil') and op not in base.READ_ONLY:
                match=re.fullmatch(r'(?:rdi|edi),(0x[0-9a-f]+)',args)
                rdi=int(match[1],16) if op in ('mov','movabs') and match else None
            if op in ('cs','data16'):require('nop ' in args,'unmodeled prefixed C opcode')
            for expression in re.findall(r'\[([^]]+)\]',args):
                if re.search(r'\b(?:rsp|esp|sp)\b',expression):
                    match=re.fullmatch(r'rsp(?:\+(0x[0-9a-f]+))?',expression)
                    require(match is not None,'dynamic C stack-relative memory expression')
                    offset=int(match[1],16) if match[1] else 0
                    require(0<=offset<debt,'C stack-relative reference is outside its active allocation')
        require(0<=debt<=65504,'C stack allocation out of bounds');peak=max(peak,debt)
        queue.extend((target,debt,rdi) for target in destinations)
    result=dict(bytes=peak,return_sites=len(returns),halt_sites=sorted(halt_sites),
        reachable_instruction_count=len(debts),max_local_debt=max(debts.values()),
        direct_calls=[dict(address=a,target=t) for a,t in sorted(calls)],
        function=dict(address=begin,bytes=symbol['size'],sha256=base.sha(at(begin,symbol['size']))))
    summaries[name]=result;active.remove(name);return result

main=function('owner_lifecycle_main')
require(len(indirect_jumps)==1 and len(invocations)==2 and {r['entry'] for r in invocations}=={'f19','f21'},
        'observer call-site domain changed')
require({r['main_debt'] for r in invocations}=={152},'C observer native-call stack debt changed')
boot_calls=[i for i in instructions.values() if symbols['long64']['value']<=i.address<waddr and
            i.operation=='call' and base.direct_target(i)==symbols['owner_lifecycle_main']['value']]
require(len(boot_calls)==1,'bootstrap main call inventory differs')
# Exact long64 prefix: segment setup followed by RIP-relative RSP initialization.
setup=instructions[symbols['long64']['value']]
cursor=setup.address;setup_rows=[]
while cursor<boot_calls[0].address:
    ins=instructions[cursor];setup_rows.append(ins);cursor=ins.following
sp=[ins for ins in setup_rows if ins.operands.split(',')[0] in base.SP_NAMES]
require(len(sp)==1 and sp[0].operation=='lea' and sp[0].raw[:3]==bytes.fromhex('488d25') and
        sp[0].following+int.from_bytes(sp[0].raw[3:],'little',signed=True)==symbols['control_stack_top']['value'],
        'bootstrap control-stack top assignment differs')
require(not any(i.operation in ('push','pushf','pop','call','enter','leave','iret','iretq') for i in setup_rows),
        'bootstrap accumulated stack debt before its main call')
capacity=symbols['control_stack_top']['value']-symbols['control_stack']['value']
require(capacity==65536 and symbols['control_stack_top']['value']%16==0,'control-stack geometry differs')
require(main['bytes']+8==7696,'whole lifecycle main peak changed')
inputs=dict(initial)
for row in campaign['sources'].values():
    if isinstance(row,dict) and set(row)>={'path','bytes','sha256'}:
        require(identity(row['path'])==row,'frozen lifecycle source changed');inputs[row['path']]=row
for path,row in inputs.items():require(identity(path)==row,'review input changed')
report=dict(schema='heptakernel.owner-lifecycle-focused-linked-stack-review.v1',status='PASS',
    inputs=inputs,native_entries=roots,native_bytes_including_caller_return={'f19':7520,'f21':5760},
    complete_native_text_bound_in_both_images=True,observer_functions=summaries,guarded_indirect_switch=indirect_jumps,
    invocation_sites=invocations,explicit_stack_pointer_writes=stack_writes,wrapper_hex=wraw.hex(),
    stack=dict(address=symbols['control_stack']['value'],top=symbols['control_stack_top']['value'],bytes=capacity,
        bottom_guard_bytes=32,usable_bytes=capacity-32,boot_call_return_bytes=8,main_saved_gprs_bytes=48,
        main_private_bytes=104,c_to_wrapper_return_bytes=8,wrapper_saved_rbp_bytes=8,
        f19_total_bytes=7696,f21_total_bytes=5936,maximum_bytes=7696,usable_spare_bytes=capacity-32-7696),
    source_or_guest_mutations=0,guest_executions_added=0,native_target_executions_added=0,
    scope='Frozen sequential lifecycle observer plus its two native entries; no task-stack switch, IRQ or nested-exception proof',
    complete_runtime_stack_qualified=False,all_inputs_reread=True)
(OUT/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status='PASS',report=identity(OUT/'report.json'),stack=report['stack']),sort_keys=True))
