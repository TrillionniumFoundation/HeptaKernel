# SPDX-License-Identifier: GPL-2.0-only
"""Independent IRQ geometry model; original seven transfer operations retained."""
import tls_taskpair_transfer_v2_oracle as old
MASK,LIMIT,STATE=old.MASK,old.LIMIT,old.STATE
word,words,put,replace,packed=old.word,old.words,old.put,old.replace,old.packed
changes,apply_changes=old.changes,old.apply_changes
OPERATIONS=(*old.OPERATIONS,'observe_irq','activate_irq')


def sizes(operation):
    if operation=='observe_irq':return (128,3584)
    if operation=='activate_irq':return (1280,128,3584)
    return old.sizes(operation)


def indices(operation,slot):
    if operation=='observe_irq':return (1,4)
    if operation=='activate_irq':return (3-slot,1,4)
    return old.indices(operation,slot)


def hardware_valid(witness,state,slot,activating):
    w=words(witness[:128]);config=words(state[128:256]);previous=word(state,64)
    return (w[0]==2 and w[1]==0 and w[2]==config[8+slot] and w[3]==config[10]
        and w[4]<LIMIT and w[5]<LIMIT and w[6]==0 and w[7]==0
        and w[8]&2==2 and w[8]&0x600==0
        and w[9]==config[12] and w[10]==config[13] and w[11]==32
        and w[12]==config[12]-160 and w[13]==config[12]-168
        and w[15]==slot and (w[14]==previous if activating else w[14]>previous))


def prediction(operation,before,lengths,slot=0):
    if operation not in ('observe_irq','activate_irq'):
        return old.prediction(operation,before,lengths,slot)
    assert slot in (0,1)
    if tuple(lengths)!=sizes(operation):return -22&MASK,before
    config,witness,owner0,owner1,state=before
    def done(status,value=state):
        rows=list(before);rows[4]=value
        return status&MASK,tuple(rows)
    wanted=1 if operation=='observe_irq' else 6
    status=old.phase_status(state,wanted)
    if status:return done(status)
    if operation=='observe_irq':
        if word(state,24)==MASK:return done(-75)
        current=word(state,32)
        if not hardware_valid(witness,state,current,False):return done(-116)
        value=replace(state,256,witness[:128])
        for at,n in ((64,word(witness,112)),(40,1-current),(48,-115),(56,0),(16,2)):
            value=put(value,at,n)
        return done(0,value)
    incoming=owner1 if slot==0 else owner0
    target,serial=word(state,40),word(state,24)
    if not (incoming[:1280]==state[2304:3584]
            and hardware_valid(witness,state,target,True)
            and incoming[336:368]==witness[32:64] and serial<MASK):
        return done(-116,put(put(put(state,48,-116),56,1),16,9))
    value=replace(state,704,witness[:128])
    for at,n in ((24,serial+1),(32,target),(48,0),(56,0),(16,1)):
        value=put(value,at,n)
    return done(0,value)


def witness_for(before,slot,serial):
    c=words(before[0][:128]);owner=before[2+slot]
    return packed(2,0,c[8+slot],c[10],*words(owner[336:368]),2,c[12],c[13],32,
                  c[12]-160,c[12]-168,serial,slot)+before[1][128:]


def cases(seed):
    rows=old.cases(seed);saved={};fixtures={}
    def add(name,operation,before,lengths=None,slot=0,previous=None):
        lengths=sizes(operation) if lengths is None else tuple(lengths)
        updates=[] if previous is None else changes(saved[previous],before)
        case=dict(name=name,operation=operation,before=tuple(before),lengths=lengths,
                  slot=slot,previous=previous,fixture_updates=updates)
        assert name not in saved
        result,after=prediction(operation,tuple(before),lengths,slot)
        rows.append(case);saved[name]=after
        return result,after
    sequence=('observe_irq','prepare','snapshot_ready','fs_finish','gs_finish','activate_irq')
    configurations=(('nonzero',((0x40005000,0x40006000),(0x40007000,0x40008000)),(3,5)),
        ('zero',((0,0),(0x40007000,0x40008000)),(0,5)),
        ('same-base',((0x40005000,0x40006000),(0x40005000,0x40006000)),(9,7)),
        ('largest',((LIMIT-1,1),(1,LIMIT-1)),(MASK-1,MASK-1)))
    for label,bases,generations in configurations:
        base=old.fixture(seed,'irq-'+label,bases,generations)
        previous='irq-'+label+'-initialize'
        status,current=add(previous,'initialize',base);assert status==0
        for turn in range(4):
            slot=turn%2;current=list(current)
            current[1]=witness_for(tuple(current),slot,turn+1);current=tuple(current)
            for operation in sequence:
                if operation in ('snapshot_ready','fs_finish','gs_finish'):
                    current=old.injected(current,operation,slot)
                elif operation=='activate_irq':
                    changed=list(current);changed[1]=witness_for(current,1-slot,word(current[4],64));current=tuple(changed)
                if label=='nonzero' and turn==0:fixtures[operation]=current
                name=f'irq-{label}-{turn}-{operation}'
                status,current=add(name,operation,current,slot=slot,previous=previous)
                assert status==0,(name,status)
                previous=name
            assert current[2:4]==base[2:4] and word(current[4],24)==turn+2
    for operation in ('observe_irq','activate_irq'):
        base=fixtures[operation]
        for i,length in enumerate(sizes(operation)):
            for wanted in (0,length-1,length+1,MASK):
                declared=list(sizes(operation));declared[i]=wanted
                status,after=add(f'irq-shape-{operation}-{i}-{wanted}',operation,base,declared)
                assert status==(-22&MASK) and after==base
        for at in range(0,128,8):
            changed=old.alter(base,1,at,word(base[1],at)^1)
            add(f'irq-hardware-{operation}-{at}',operation,changed)
        for label,value in (('old-syscall',old.witness_for(base,0 if operation=='observe_irq' else 1,
                                                       word(base[1],112))),
                            ('wrong-version',put(base[1],0,1)),
                            ('old-frame',put(base[1],96,word(base[0],88)-160)),
                            ('old-callback',put(base[1],104,word(base[0],88)-224))):
            changed=list(base);changed[1]=value
            status,_=add(f'irq-cross-path-{operation}-{label}',operation,tuple(changed))
            assert status==(-116&MASK)
        for phase in (0,2,3,4,5,9,MASK):
            if phase==(1 if operation=='observe_irq' else 6):continue
            add(f'irq-wrong-phase-{operation}-{phase}',operation,old.alter(base,4,16,phase))
        for serial in (0,MASK):
            add(f'irq-transfer-serial-{operation}-{serial}',operation,old.alter(base,4,24,serial))
            add(f'irq-authority-serial-{operation}-{serial}',operation,old.alter(base,1,112,serial))
        old_operation='observe' if operation=='observe_irq' else 'activate'
        status,_=add(f'irq-original-refuses-{operation}',old_operation,base)
        assert status==(-116&MASK)
    active=fixtures['activate_irq']
    for at in range(0,1280,8):
        changed=old.alter(active,3,at,word(active[3],at)^1)
        status,after=add(f'irq-frozen-incoming-{at}','activate_irq',changed)
        assert status==(-116&MASK) and word(after[4],16)==9 and word(after[4],56)==1
    assert len({row['name'] for row in rows})==len(rows)
    return rows
