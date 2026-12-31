#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic whole-integer contract/corpus; no subject or C execution."""
from __future__ import annotations
import copy

MASK=(1<<64)-1
U32=(1<<32)-1
MAX_VIEW=(1<<63)-1
BAD=(1<<64)-22
EXPORTS={op:'native_linux_timecounter_'+op+'_v1' for op in ('init','read','cyc2time')}
SCALAR_FIELDS={'init':(), 'read':('cycle',), 'cyc2time':('cycle',)}
STATE_WORDS=('version','cycle_mask','mult','shift','last','nsec','frac_mask','frac')

def u64(value):
    if type(value) is not int or not 0<=value<=MASK: raise ValueError('full u64 required')
    return value

def packed(*values):
    return b''.join(u64(x).to_bytes(8,'little') for x in values)

def request(mask=255,mult=1,shift=2,now=0,nsec=100):
    return packed(mask,mult,shift,now,nsec)

def state(mask=255,mult=1,shift=2,last=0,nsec=100,frac=0):
    if not 0<=shift<64: raise ValueError('canonical shift')
    return packed(1,mask,mult,shift,last,nsec,(1<<shift)-1,frac)

def replace_word(data,index,value):
    data=bytearray(data); data[index*8:(index+1)*8]=packed(value); return bytes(data)

def case(label,operation,first,second,*,cycle=0,prefixes=(0,0),tails=(3,5),lengths=None):
    if operation not in EXPORTS: raise ValueError('operation')
    roots=[]; views=[]
    for index,payload in enumerate((bytes(first),bytes(second))):
        prefix=bytes([0x71+index])*prefixes[index]
        suffix=bytes([0xD3+index])*tails[index]
        roots.append((prefix+payload+suffix).hex())
        length=len(payload) if lengths is None else lengths[index]
        if not 0<=length<=len(payload): raise ValueError('captured extent outside owner')
        views.append({'root':index,'offset':len(prefix),'length':length})
    return {'id':label,'label':label,'operation':operation,'entry':EXPORTS[operation],
            'roots_hex':roots,'views':views,'cycle':u64(cycle)}

def admission(operation,first_length,second_length):
    if operation not in EXPORTS: raise ValueError('operation')
    minimum=(40,64) if operation=='init' else (64,8)
    lengths=(u64(first_length),u64(second_length))
    return {'admitted':all(lo<=n<=MAX_VIEW for lo,n in zip(minimum,lengths)),
            'minimum_extents':list(minimum),'lengths':list(lengths)}

def _roots_views(row,override=None):
    roots=[bytearray.fromhex(x) for x in (row['roots_hex'] if override is None else override)]
    if len(row['views'])!=2 or not 2<=len(roots)<=3: raise ValueError('owner/view inventory')
    views=row['views']
    if views[0]['root']==views[1]['root']: raise ValueError('caller-disjoint owners required')
    for view in views:
        r,o,n=view['root'],view['offset'],view['length']
        if type(r) is not int or not 0<=r<len(roots): raise ValueError('root index')
        u64(o); u64(n)
        if o>len(roots[r]) or n>len(roots[r])-o: raise ValueError('captured view outside root')
    return roots,views

def _calculate(row,override=None,variant=None):
    roots,views=_roots_views(row,override); op=row['operation']; cycle=u64(row['cycle'])
    before=[bytes(x).hex() for x in roots]
    shape=admission(op,*(v['length'] for v in views))
    result={'admitted':False,'return_u64':BAD,'roots_after_hex':before,
            'timestamp_u64':None,'callback_count':None,'callback_return':None,'direction':None}
    if not shape['admitted']: return result
    first=views[0]; second=views[1]
    raw=roots[first['root']][first['offset']:first['offset']+first['length']]
    words=[int.from_bytes(raw[i:i+8],'little') for i in range(0,40 if op=='init' else 64,8)]
    if op=='init':
        mask,mult,shift,now,nsec=words
        if variant!='init-mult-not-low32': mult&=U32
        if variant!='init-shift-not-low32': shift&=U32
        if shift>=64: return result
        fraction_mask=(1<<shift)-1
        if variant=='init-fraction-mask-off-by-one': fraction_mask+=1
        after=packed(1,mask,mult,shift,now,nsec,fraction_mask,0)
        roots[second['root']][second['offset']:second['offset']+64]=after
        result.update(callback_count=1,callback_return=now)
    else:
        version,mask,mult,shift,last,nsec,fraction_mask,fraction=words
        if (version!=1 and variant!='ignores-state-version') or mult>U32 or shift>=64:
            return result
        if fraction_mask!=(1<<shift)-1 or fraction>fraction_mask: return result
        delta=(cycle-last)&MASK
        if variant!='read-delta-unmasked' or op!='read': delta&=mask
        if op=='read':
            carry=0 if variant=='read-drops-old-fraction' else fraction
            scaled=(((delta*mult)&MASK)+carry)&MASK
            next_fraction=scaled&fraction_mask
            if variant=='read-clears-new-fraction': next_fraction=0
            value=(nsec+(scaled>>shift))&MASK
            if variant=='read-drops-nsec-increment': value=nsec
            next_last=last if variant=='read-keeps-old-cycle' else cycle
            changed=packed(version,mask,mult,shift,next_last,value,fraction_mask,next_fraction)
            roots[first['root']][first['offset']:first['offset']+64]=changed
            result.update(callback_count=1,callback_return=cycle,direction='advance')
        else:
            backwards=delta>mask//2
            if variant=='query-half-cycle-inclusive': backwards=delta>=mask//2
            if backwards:
                back_delta=((last-cycle)&MASK)&mask
                product=(back_delta*mult)&MASK
                scaled=(product+fraction if variant=='query-back-adds-fraction' else product-fraction)&MASK
                value=(nsec-(scaled>>shift))&MASK
            else:
                carry=0 if variant=='query-forward-drops-fraction' else fraction
                scaled=(((delta*mult)&MASK)+carry)&MASK
                value=(nsec+(scaled>>shift))&MASK
            if variant=='query-result-plus-u32-limit': value=(value+(1<<32))&MASK
            result.update(callback_count=0,callback_return=0,direction='backwards' if backwards else 'forward')
        roots[second['root']][second['offset']:second['offset']+8]=packed(value)
        result['timestamp_u64']=value
    result.update(admitted=True,return_u64=(1<<32) if variant=='query-wide-success-status' else 0,
                  roots_after_hex=[bytes(x).hex() for x in roots])
    return result

def cases():
    result=[]
    masks=(0,1,15,255,U32,1<<63,MASK-1,MASK,0xA5A5A5A5A5A5A5A5)
    multipliers=(0,1,3,U32,1<<32,(1<<32)+3,MASK)
    shifts=(0,1,2,7,31,32,63,64,U32,1<<32,(1<<32)+2,MASK)
    for mi,mask in enumerate(masks):
        for ui,mult in enumerate(multipliers):
            for si,shift in enumerate(shifts):
                now=((mi+1)*0x123456789ABCDEF+si)&MASK
                nsec=(MASK-ui*123456789)&MASK
                result.append(case(f'init-{mi}-{ui}-{si}','init',request(mask,mult,shift,now,nsec),
                                   bytes([0xA6])*64,prefixes=((mi+si)%8,(ui+si)%8)))
    for op in ('read','cyc2time'):
        for last in range(16):
            for now in range(16):
                for mult,shift in ((1,0),(1,2),(7,0),(7,2)):
                    frac=(1<<shift)-1
                    result.append(case(f'four-bit-{op}-{last}-{now}-{mult}-{shift}',op,
                                       state(15,mult,shift,last,100+last,frac),b'\xA5'*8,cycle=now,
                                       prefixes=(last%8,now%8)))
        for last in (0,127,255):
            for now in range(256):
                result.append(case(f'byte-domain-{op}-{last}-{now}',op,
                                   state(255,17,7,last,MASK-3,127),b'\xA5'*8,cycle=now,
                                   prefixes=(last%8,now%8)))
    edges=(0,1,127,128,255,256,U32,1<<32,1<<63,MASK-1,MASK)
    for op in ('read','cyc2time'):
        for mi,mask in enumerate(masks):
            for ei,last in enumerate(edges):
                for pi,(mult,shift) in enumerate(((U32,0),(U32,31),(3,32),(U32,63))):
                    now=edges[(ei+pi+3)%len(edges)]; frac=(1<<shift)-1
                    result.append(case(f'wide-{op}-{mi}-{ei}-{pi}',op,
                                       state(mask,mult,shift,last,edges[(ei+5)%len(edges)],frac),
                                       b'\xA5'*8,cycle=now,prefixes=(ei%8,pi%8)))
        for value in (0,BAD,MASK,1<<63):
            result.append(case(f'full-result-{op}-{value}',op,state(MASK,1,0,7,value,0),b'\xA5'*8,cycle=7))
        for field,value in ((0,0),(0,2),(0,MASK),(2,1<<32),(2,MASK),(3,64),(3,MASK),
                            (6,0),(6,4),(6,MASK),(7,4),(7,MASK)):
            malformed=replace_word(state(),field,value)
            result.append(case(f'malformed-{op}-{field}-{value}',op,malformed,b'\xA5'*8,cycle=9))
    for stamp,value in ((126,13835058055282163813),):
        row=case('unsigned-backwards-underflow','cyc2time',state(255,1,2,127,100,3),b'\xA5'*8,cycle=stamp)
        row['independent_known_timestamp']=value; result.append(row)
    for stamp,value in ((127,132),(128,69)):
        row=case(f'exact-half-threshold-{stamp}','cyc2time',state(255,1,2,0,100,3),b'\xA5'*8,cycle=stamp)
        row['independent_known_timestamp']=value; result.append(row)
    for op in EXPORTS:
        first=request() if op=='init' else state()
        second=b'\xA5'*(64 if op=='init' else 8)
        for n in range(len(first)):
            result.append(case(f'short-first-{op}-{n}',op,first[:n],second,cycle=1,prefixes=(n%8,3)))
        for n in range(len(second)):
            result.append(case(f'short-second-{op}-{n}',op,first,second[:n],cycle=1,prefixes=(5,n%8)))
        for phase in (0,7):
            result.append(case(f'long-captures-{op}-{phase}',op,first+b'\x69'*8193,
                               second+b'\xB4'*8193,cycle=255,prefixes=(phase,7-phase)))
    return result

def protected_cases():
    result=[]
    for op in EXPORTS:
        for phase in range(8):
            first=request(MASK,U32,63,MASK-3,MASK) if op=='init' else state(MASK,U32,63,MASK-3,MASK,(1<<63)-1)
            second=b'\xA5'*(64 if op=='init' else 8)
            row=case(f'guard-exact-{op}-{phase}',op,first,second,cycle=MASK,prefixes=(phase,phase),tails=(0,0))
            row['protected']=True; result.append(row)
        for owner in (0,1):
            first=request() if op=='init' else state(); second=b'\xA5'*(64 if op=='init' else 8)
            for missing in (1,7,len(first) if owner==0 else len(second)):
                pair=[first,second]; pair[owner]=pair[owner][:-missing]
                row=case(f'guard-short-{op}-{owner}-{missing}',op,*pair,cycle=7,tails=(0,0))
                row['protected']=True; result.append(row)
    return result

def raw_pointer_cases():
    result=[]
    huge=(MAX_VIEW+1,MASK)
    for op in EXPORTS:
        minima=(40,64) if op=='init' else (64,8)
        lengths=tuple(dict.fromkeys((0,1,7,8,39,40,63,64,*huge)))
        for a in lengths:
            for b in lengths:
                if admission(op,a,b)['admitted']: continue
                label=f'raw-null-{op}-{a}-{b}'
                result.append({'id':label,'label':label,'operation':op,'entry':EXPORTS[op],
                               'lengths':[a,b],'cycle':MASK,'null_pointer':True,'no_access':True})
    return result

def raw_result(row):
    if row.get('null_pointer') is not True or row.get('no_access') is not True:
        raise ValueError('raw shape-only NULL contract')
    if admission(row['operation'],*row['lengths'])['admitted']:
        raise ValueError('Do not create a shape-valid NULL state/request')
    return {'return_u64':BAD,'original_c_admitted':False,'original_c_return':None,
            'original_c_trace_words':None,'no_access':True}

def persistent_sessions():
    group='retained-timecounter-state-and-independent-C-result'
    roots=[(b'\x31'*3+request(255,3,2,250,MASK-4)+b'\xD0'*13).hex(),
           (b'\x32'*5+b'\xA5'*64+b'\xD1'*17).hex(),
           (b'\x33'*7+b'\xB6'*8+b'\xD2'*19).hex()]
    initial=copy.deepcopy(roots)
    plans=[('init',0,[]),('read',254,[]),('read',255,[]),('read',0,[]),
           ('cyc2time',255,[]),('cyc2time',127,[]),('read',4,[]),
           ('read',5,[{'root':1,'offset':5,'bytes_hex':packed(0).hex()}]),
           ('cyc2time',3,[]),
           ('read',5,[{'root':1,'offset':5,'bytes_hex':packed(1).hex()}]),
           ('cyc2time',4,[{'root':2,'offset':7,'bytes_hex':b'\xCC'.hex()*8}]),
           ('init',0,[{'root':0,'offset':3,'bytes_hex':request(MASK,U32,63,MASK-2,MASK-100).hex()}]),
           ('read',MASK,[]),('read',0,[]),('cyc2time',MASK-1,[]),
           ('cyc2time',MASK,[{'root':1,'offset':5+56,'bytes_hex':packed((1<<63)-1).hex()}]),
           ('read',1,[]),('cyc2time',0,[]),('read',1,[]),('cyc2time',1,[])]
    rows=[]
    for index,(op,cycle,updates) in enumerate(plans):
        buffers=[bytearray.fromhex(x) for x in roots]
        for update in updates:
            raw=bytes.fromhex(update['bytes_hex']); start=update['offset']; target=buffers[update['root']]
            if start+len(raw)>len(target): raise ValueError('caller update outside root')
            target[start:start+len(raw)]=raw
        roots=[bytes(x).hex() for x in buffers]
        views=([{'root':0,'offset':3,'length':40},{'root':1,'offset':5,'length':64}] if op=='init'
               else [{'root':1,'offset':5,'length':64},{'root':2,'offset':7,'length':8}])
        label=f'{group}-{index:02d}-{op}'
        row={'id':label,'label':label,'operation':op,'entry':EXPORTS[op],
             'roots_hex':roots,'views':views,'cycle':cycle,'retained_group':group,
             'step':index,'caller_updates':copy.deepcopy(updates)}
        rows.append(copy.deepcopy(row))
        roots=model(row)['roots_after_hex']
    return [{'id':group,'initial_roots_hex':initial,'steps':rows,
             'contract':'Retain all three physical owners. Each side uses its own previous actual roots plus the listed caller updates. C result owner remains independent and unused by its ABI.'}]

def persistent_cases():
    return [row for session in persistent_sessions() for row in session['steps']]

def _mutate(source,function,old,new):
    start=source.index('fn '+function+'('); end=source.index('\nend\n',start)+5
    body=source[start:end]
    if body.count(old)!=1: raise ValueError(('mutation anchor',function,old))
    return source[:start]+body.replace(old,new)+source[end:]

def variants(source):
    init=lambda label,req:case(label,'init',req,b'\xA5'*64)
    read=lambda label,st,cy:case(label,'read',st,b'\xA5'*8,cycle=cy)
    query=lambda label,st,cy:case(label,'cyc2time',st,b'\xA5'*8,cycle=cy)
    mutations=[
        ('init-mult-not-low32',EXPORTS['init'],'mult:u64 = bit.and(raw_mult,u32_mask)',
         'mult:u64 = bit.or(raw_mult,raw_mult)',init('wrong-init-mult',request(mult=(1<<32)+1))),
        ('init-shift-not-low32',EXPORTS['init'],'shift:u64 = bit.and(raw_shift,u32_mask)',
         'shift:u64 = bit.or(raw_shift,raw_shift)',init('wrong-init-shift',request(shift=(1<<32)+2))),
        ('init-fraction-mask-off-by-one',EXPORTS['init'],'frac_mask:u64 = int.sub.wrap(scale,one)',
         'frac_mask:u64 = bit.or(scale,scale)',init('wrong-init-mask',request())),
        ('read-delta-unmasked',EXPORTS['read'],'delta:u64 = bit.and(raw_delta,mask)',
         'delta:u64 = bit.or(raw_delta,raw_delta)',read('wrong-read-mask',state(15,1,2),16)),
        ('read-drops-old-fraction',EXPORTS['read'],'scaled:u64 = int.add.wrap(product,fraction)',
         'scaled:u64 = bit.or(product,product)',read('wrong-read-old-frac',state(frac=3),1)),
        ('read-keeps-old-cycle',EXPORTS['read'],'call(state_out,to_now,now)',
         'call(state_out,to_now,previous)',read('wrong-read-last',state(),1)),
        ('read-clears-new-fraction',EXPORTS['read'],'new_fraction:u64 = bit.and(scaled,fraction_mask)',
         'new_fraction:u64 = const() {"value":0}',read('wrong-read-new-frac',state(),1)),
        ('read-drops-nsec-increment',EXPORTS['read'],'new_nsec:u64 = int.add.wrap(base_nsec,ns_offset)',
         'new_nsec:u64 = bit.or(base_nsec,base_nsec)',read('wrong-read-nsec',state(),4)),
        ('query-half-cycle-inclusive',EXPORTS['cyc2time'],'backwards:bool = compare.gt(delta,half)',
         'backwards:bool = compare.ge(delta,half)',query('wrong-query-half',state(frac=3),127)),
        ('query-back-adds-fraction',EXPORTS['cyc2time'],'back_scaled:u64 = int.sub.wrap(back_product,back_frac)',
         'back_scaled:u64 = int.add.wrap(back_product,back_frac)',query('wrong-query-subtract',state(last=127,frac=3),126)),
        ('query-forward-drops-fraction',EXPORTS['cyc2time'],'forward_scaled:u64 = int.add.wrap(forward_product,forward_frac)',
         'forward_scaled:u64 = bit.or(forward_product,forward_product)',query('wrong-query-frac',state(frac=3),1)),
        ('query-result-plus-u32-limit',EXPORTS['cyc2time'],
         '  _ = call(out,to_value,value) {"function":"timecounter_store_le64"}',
         '  extra:u64 = const() {"value":4294967296}\n  wide_value:u64 = int.add.wrap(value,extra)\n  _ = call(out,to_value,wide_value) {"function":"timecounter_store_le64"}',
         query('wrong-query-wide-value',state(),0)),
        ('query-wide-success-status',EXPORTS['cyc2time'],'okay:u64 = const() {"value":0}',
         'okay:u64 = const() {"value":4294967296}',query('wrong-query-wide-status',state(),0)),
        ('ignores-state-version','timecounter_state_valid','version_ok:bool = compare.eq(version,one)',
         'version_ok:bool = compare.eq(one,one)',read('wrong-state-version',replace_word(state(),0,0),4)),
    ]
    for name,function,old,new,witness in mutations:
        yield name,_mutate(source,function,old,new),witness

def incorrect_outcome(name,witness):
    return model(witness,variant=name)

def model(row,*,roots_hex=None,variant=None):
    correct=_calculate(row,roots_hex)
    result=_calculate(row,roots_hex,variant) if variant is not None else dict(correct)
    c_roots=copy.deepcopy(correct['roots_after_hex'])
    if row['operation']!='init':
        # The original C returns the timestamp; it never stores to the HIA result owner.
        index=row['views'][1]['root']
        c_roots[index]=(row['roots_hex'] if roots_hex is None else roots_hex)[index]
    result.update(original_c_admitted=correct['admitted'],original_c_roots_after_hex=c_roots,
                  original_c_return=correct['timestamp_u64'],
                  original_c_return_type='void' if row['operation']=='init' else 'unsigned-long-long64',
                  original_c_trace_words=([correct['callback_count'],correct['callback_return']]
                                          if correct['admitted'] else None))
    return result
