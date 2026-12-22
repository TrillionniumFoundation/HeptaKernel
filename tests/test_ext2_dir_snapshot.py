#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native ext2 snapshot calls, actual dirent64 composition and saved replay."""
from __future__ import annotations
import argparse,base64,ctypes as C,json,lzma,platform,struct,sys,time
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('ext2 snapshot verification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_snapshot_support as native
from test_linux_dirent64_batch import artifact_inventory
MASK=(1<<64)-1
SLOT=4128
SCHEMA='heptakernel.native-ext2-dir-snapshot-runtime.v1'
def encoded(raw):return base64.b64encode(raw).decode('ascii')
def decoded(value):return base64.b64decode(value,validate=True)
def poison(length,salt=153):return bytes((salt+37*i)&255 for i in range(length))
def request(block=1024,cursor=0,inodes=0xffffffff,feature=1,capacity=64,outcount=0xFEDCBA9876543210):
    return struct.pack('<QQQQQQ',block,cursor,inodes,feature,capacity,outcount)
def dtype(raw,feature):
    return (0,8,4,2,6,1,12,10)[raw] if feature and raw<8 else 0

def parse_directory(data,block,inodes):
    """Independent flat-record parser, not a transliteration of HIA CFG."""
    entries=[];position=0
    while position<len(data):
        if len(data)-position<12:raise ValueError('short tail')
        ino,length,namesize,kind=struct.unpack_from('<IHBB',data,position)
        end=position+length
        if length<12 or length%4 or length<8+namesize or end>len(data):
            raise ValueError('record size')
        if position//block != (end-1)//block or ino>inodes:
            raise ValueError('block or inode')
        entries.append(dict(offset=position,inode=ino,reclen=length,name=data[position+8:position+8+namesize],raw_type=kind))
        position=end
    return entries

def oracle(data,state,before):
    if len(state)!=48:return (-22)&MASK,state,before
    block,cursor,inodes,feature,capacity,_=struct.unpack('<QQQQQQ',state)
    if block not in (1024,2048,4096) or not 1<=inodes<=0xffffffff or feature not in (0,1) or not 1<=capacity<=64:
        return (-22)&MASK,state,before
    if not 0<len(data)<=1048576 or len(data)%block or cursor>len(data) or len(before)!=capacity*SLOT:
        return (-22)&MASK,state,before
    try:entries=parse_directory(data,block,inodes)
    except ValueError:return (-5)&MASK,state,before
    if cursor not in {r['offset'] for r in entries}|{len(data)}:
        return (-22)&MASK,state,before
    live=[r for r in entries if r['offset']>=cursor and r['inode']]
    count=min(capacity,len(live));after=bytearray(before)
    for index,row in enumerate(live[:count]):
        cookie=live[index+1]['offset'] if index+1<len(live) else len(data)
        at=index*SLOT
        struct.pack_into('<QQIIQ',after,at,row['inode'],cookie,len(row['name']),dtype(row['raw_type'],feature),0)
        after[at+32:at+33+len(row['name'])]=row['name']+b'\0'
    updated=bytearray(state)
    next_cursor=live[count]['offset'] if count<len(live) else len(data)
    struct.pack_into('<Q',updated,8,next_cursor);struct.pack_into('<Q',updated,40,count)
    return count,bytes(updated),bytes(after)

def selected_rows(data,state,count):
    block,cursor,inodes,feature,capacity,_=struct.unpack('<QQQQQQ',state)
    live=[r for r in parse_directory(data,block,inodes) if r['offset']>=cursor and r['inode']]
    assert count==min(capacity,len(live))
    return [dict(inode=r['inode'],name=r['name'],dtype=dtype(r['raw_type'],feature),
                 cookie=live[i+1]['offset'] if i+1<len(live) else len(data))
            for i,r in enumerate(live[:count])]

def direct_dirent_oracle(rows,state,before):
    """Direct ext2-record -> dirent reference; no decoded native snapshot."""
    count,cursor,cookie,capacity=struct.unpack('<QQQQ',state)
    assert count==len(rows) and cursor<=count and capacity<=len(before)
    after=bytearray(before);used=0;next_index=cursor;next_cookie=cookie;error=0
    for index in range(cursor,count):
        row=rows[index];name=row['name']
        if not name or b'/' in name:error=-5;break
        size=((20+len(name)+7)//8)*8
        if size>capacity-used:error=-22;break
        header=struct.pack('<QQHB',row['inode'],row['cookie'],size,row['dtype'])
        after[used:used+19+len(name)+1]=header+name+b'\0'
        used+=size;next_index=index+1;next_cookie=row['cookie']
    if not used:return error&MASK,state,before
    updated=bytearray(state);struct.pack_into('<QQ',updated,8,next_index,next_cookie)
    return used,bytes(updated),bytes(after)

def record(name=b'x',inode=1,kind=1,length=None):
    assert len(name)<=255
    minimum=max(12,((8+len(name)+3)//4)*4)
    size=minimum if length is None else length
    assert size>=8+len(name)
    raw=bytearray(b'\x6b'*size);struct.pack_into('<IHBB',raw,0,inode,size,len(name),kind)
    raw[8:8+len(name)]=name
    return bytes(raw)

def one_block(block,entries):
    if not entries:return record(b'',0,0,block)
    sizes=[max(12,((8+len(name)+3)//4)*4) for inode,name,kind in entries]
    assert sum(sizes)<=block
    sizes[-1]+=block-sum(sizes)
    return b''.join(record(name,inode,kind,size) for (inode,name,kind),size in zip(entries,sizes))

def directory(block,entries):
    groups=[];current=[];size=0
    for row in entries:
        needed=max(12,((8+len(row[1])+3)//4)*4)
        if size+needed>block:
            groups.append(one_block(block,current));current=[];size=0
        current.append(row);size+=needed
    groups.append(one_block(block,current))
    return b''.join(groups)

def cross_block_control():
    return record(b'a',7,1,1040)+record(b'b',9,1,1008)

def tombstone_example(block=1024):
    return one_block(block,[(7,b'first',1),(0,b'deleted',0)])+one_block(block,[(0,b'',0),(9,b'last',2),(0,b'tail',0)])
def model_cases():
    for feature in (0,1):
        for kind in range(256):
            data=one_block(1024,[(0xffffffff,b'type',kind)])
            yield f'dtype-{feature}-{kind}',data,request(feature=feature,capacity=1),poison(SLOT),kind in tuple(range(9))+(255,)
    names=[b'',b'/',b'a/b',b'a\0/b',b'a\0b',b'\0',b'\xff\xfe']+[b'N'*n for n in (1,2,3,4,7,8,31,127,254,255)]
    for block in (1024,2048,4096):
        for index,name in enumerate(names):
            data=one_block(block,[(13,name,7)])
            yield f'name-{block}-{index}',data,request(block,capacity=1),poison(SLOT),True
        data=tombstone_example(block)
        positions=[r['offset'] for r in parse_directory(data,block,0xffffffff)]
        for capacity in (1,2,3,63,64):
            for cursor in positions+[len(data),len(data)-1]:
                yield f'cursor-{block}-{capacity}-{cursor}',data,request(block,cursor,capacity=capacity),poison(capacity*SLOT),cursor==0 and capacity in (1,64)
        for deleted in (False,True):
            for reclen in (0,4,8,11,13,block+4,65535):
                bad=bytearray(one_block(block,[(0 if deleted else 1,b'x',1)]))
                struct.pack_into('<H',bad,4,reclen)
                yield f'reclen-{block}-{deleted}-{reclen}',bytes(bad),request(block,capacity=1),poison(SLOT),False
        bad=bytearray(one_block(block,[(1,b'x',1)]))
        struct.pack_into('<H',bad,4,12);bad[6]=255
        yield f'name-overrun-{block}',bytes(bad),request(block,capacity=1),poison(SLOT),False
        for short in (4,8):
            bad=bytearray(one_block(block,[(1,b'x',1)]));struct.pack_into('<H',bad,4,block-short)
            yield f'trailing-sliver-{block}-{short}',bytes(bad),request(block,capacity=1),poison(SLOT),False
        bad=bytearray(one_block(block,[(1,b'first',1)])+one_block(block,[(2,b'late',2)]))
        struct.pack_into('<H',bad,block+4,0)
        for cursor in (0,1,block,len(bad)):
            yield f'corrupt-tail-preflight-{block}-{cursor}',bytes(bad),request(block,cursor,capacity=1),poison(SLOT),False
        yield f'inode-limit-{block}',one_block(block,[(2,b'x',1)]),request(block,inodes=1,capacity=1),poison(SLOT),False
        yield f'all-tombstones-{block}',one_block(block,[(0,b'/',255),(0,b'',0)]),request(block,capacity=64),poison(64*SLOT),True
    good=one_block(1024,[(1,b'x',1)])
    for size in (0,1,8,16,24,32,40,47,49,64):
        yield f'request-shape-{size}',good,poison(size),poison(SLOT),False
    for block in (0,1,512,1023,8192,65536,MASK):
        yield f'block-shape-{block}',good,request(block,capacity=1),poison(SLOT),False
    for inodes in (0,0x100000000,MASK):
        yield f'inode-field-{inodes}',good,request(inodes=inodes,capacity=1),poison(SLOT),False
    for feature in (2,255,MASK):
        yield f'feature-field-{feature}',good,request(feature=feature,capacity=1),poison(SLOT),False
    for capacity in (0,65,MASK):
        yield f'capacity-field-{capacity}',good,request(capacity=capacity),poison(SLOT),False
    for cursor in (1025,MASK):
        yield f'cursor-outside-{cursor}',good,request(cursor=cursor,capacity=1),poison(SLOT),False
    for size in (0,1,SLOT-1,SLOT+1):
        yield f'output-shape-{size}',good,request(capacity=1),poison(size),False
    for size in (0,1,12,1023,1025,1049600):
        data=(good*((size+1023)//1024))[:size]
        yield f'directory-shape-{size}',data,request(capacity=1),poison(SLOT),False
    yield 'cross-block-record',cross_block_control(),request(capacity=1),poison(SLOT),False
    maximum=one_block(1024,[(1,b'maximum',1)])*1024
    for cursor in (0,1047552,1048576):
        yield f'maximum-directory-{cursor}',maximum,request(cursor=cursor,capacity=64),poison(64*SLOT),True
    many=directory(1024,[(i+1,b'Z'*255,i%8) for i in range(64)])
    yield 'maximum-slot-count-and-name',many,request(capacity=64),poison(64*SLOT),True

def snapshot_call(function,case,report,log,*,origin='synthetic',expect_match=True):
    name,data,state,before,_=case;expected=oracle(data,state,before)
    report['snapshot_call_attempts']+=1
    observed=native.observe(function,data,state,before,expected)
    report['snapshot_calls_completed']+=1
    report['subject_snapshot_calls' if expect_match else 'control_snapshot_calls']+=1
    row=dict(kind='snapshot',ordinal=report['snapshot_calls_completed'],name=name,origin=origin,
        directory=encoded(data),request=encoded(state),before=encoded(before),
        expected_return=expected[0],actual_return=observed['actual'],
        request_after=encoded(observed['request_after']),output_after=encoded(observed['output_after']),
        input_unchanged=observed['snapshot_unchanged'],whole_buffer_oracle_matches=observed['whole_buffer_oracle_matches'],
        guarded_memory=observed['guarded_memory'],expected_to_match=expect_match)
    log.write(json.dumps(row,sort_keys=True)+'\n');log.flush()
    assert observed['snapshot_unchanged'],name
    assert observed['whole_buffer_oracle_matches'] is expect_match,(name,observed['actual'],expected[0])
    return row

def emitter_call(function,parent,state,before,report,log,label):
    count=parent['actual_return'];assert 0<=count<=64
    data=decoded(parent['directory']);original_state=decoded(parent['request'])
    rows=selected_rows(data,original_state,count)
    snapshot=decoded(parent['output_after'])[:count*SLOT]
    expected=direct_dirent_oracle(rows,state,before)
    report['emitter_call_attempts']+=1
    observed=native.observe(function,snapshot,state,before,expected)
    report['emitter_calls_completed']+=1
    row=dict(kind='emitter',ordinal=report['emitter_calls_completed'],name=label,
        parent_snapshot_ordinal=parent['ordinal'],snapshot=encoded(snapshot),request=encoded(state),
        before=encoded(before),expected_return=expected[0],actual_return=observed['actual'],
        request_after=encoded(observed['request_after']),output_after=encoded(observed['output_after']),
        input_unchanged=observed['snapshot_unchanged'],whole_buffer_oracle_matches=observed['whole_buffer_oracle_matches'],
        guarded_memory=observed['guarded_memory'])
    log.write(json.dumps(row,sort_keys=True)+'\n');log.flush()
    assert observed['snapshot_unchanged'] and observed['whole_buffer_oracle_matches'],label
    return row
def parse_dirents(raw,length):
    rows=[];offset=0
    while offset<length:
        inode,cookie,reclen,kind=struct.unpack_from('<QQHB',raw,offset)
        assert reclen>=24 and reclen%8==0 and offset+reclen<=length
        tail=raw[offset+19:offset+reclen];assert b'\0' in tail
        name=tail.split(b'\0',1)[0]
        rows.append(dict(inode=inode,cookie=cookie,dtype=kind,name=encoded(name)))
        offset+=reclen
    assert offset==length
    return rows

def fixture_walk(snapshot_function,emitter_function,report,log):
    fixtures,reference=native.fixture_reference()
    report['fixture_reference']=reference
    evidence=[]
    for fixture in fixtures:
        name=fixture['name'];meta=fixture['metadata'];data=fixture['directory']
        parsed=parse_directory(data,meta['block_bytes'],meta['inode_count'])
        live=[r for r in parsed if r['inode']]
        listed=[];tombstones=0
        for line in fixture['listing'].splitlines():
            if not line:continue
            fields=line.split(b'/')
            assert len(fields)==8 and fields[0]==fields[-1]==b''
            if int(fields[1])==0:tombstones+=1;continue
            listed.append((int(fields[1]),fields[5],(int(fields[2],8)>>12)&15))
        assert [(r['inode'],r['name'],dtype(r['raw_type'],int(meta['has_filetype']))) for r in live]==listed
        expected=[dict(inode=r['inode'],name=encoded(r['name']),dtype=dtype(r['raw_type'],int(meta['has_filetype'])),
                       cookie=live[i+1]['offset'] if i+1<len(live) else len(data)) for i,r in enumerate(live)]
        state=request(meta['block_bytes'],inodes=meta['inode_count'],feature=int(meta['has_filetype']),capacity=1)
        observed_entries=[];snapshot_start=report['subject_snapshot_calls'];emitter_start=report['emitter_calls_completed']
        for batch in range(512):
            capacity=(1,2,7,64,3)[batch%5]
            state=state[:32]+struct.pack('<Q',capacity)+state[40:]
            case=(name+'-batch-'+str(batch),data,state,poison(capacity*SLOT,batch&255),True)
            parent=snapshot_call(snapshot_function,case,report,log,origin='fixture:'+name)
            count=parent['actual_return'];assert count<=capacity
            cookie=struct.unpack_from('<Q',state,8)[0]
            emit_state=struct.pack('<QQQQ',count,0,cookie,0)
            for step in range(512):
                done=struct.unpack_from('<Q',emit_state,8)[0]==count
                available=0 if done else (0,23,24,32,64,280,4096)[step%7]
                emit_state=emit_state[:24]+struct.pack('<Q',available)
                call=emitter_call(emitter_function,parent,emit_state,poison(available+17,step&255),
                                  report,log,name+'-batch-'+str(batch)+'-emit-'+str(step))
                returned=call['actual_return']
                if returned>=(1<<63):
                    assert returned==((-22)&MASK)
                    continue
                emit_state=decoded(call['request_after'])
                if returned==0:
                    assert done
                    break
                observed_entries.extend(parse_dirents(decoded(call['output_after']),returned))
            else:raise AssertionError('bounded emitter drain failed')
            state=decoded(parent['request_after'])
            if count==0:
                assert struct.unpack_from('<Q',state,8)[0]==len(data)
                break
        else:raise AssertionError('bounded fixture snapshot walk failed')
        assert observed_entries==expected
        evidence.append(dict(name=name,original_raw_receipt=meta['raw'],listing_sha256=native.sha(fixture['listing']),
                             live_records=len(live),debugfs_tombstones=tombstones,
                             snapshot_calls=report['subject_snapshot_calls']-snapshot_start,
                             emitter_calls=report['emitter_calls_completed']-emitter_start,
                             all_debugfs_inode_name_types_match=True,all_composed_records_match=True,
                             composed=observed_entries))
    return evidence

def mutation_sources():
    source=native.SOURCE.read_text()
    changes={
      'crossblock':('block_valid:bool = compare.le(reclen,block_remaining)',
                    'block_valid:bool = compare.eq(record_block,record_block)'),
      'unknown_dtype':('dtype_unknown:u64 = const() {"value":0}',
                       'dtype_unknown:u64 = const() {"value":8}'),
      'tombstone_cookie':('any:bool = compare.gt(count,zero)',
                          'any:bool = compare.lt(count,zero)')}
    result={}
    for name,(old,new) in changes.items():
        assert source.count(old)==1
        result[name]=source.replace(old,new).encode()
    return result

def control_cases():
    return {
      'crossblock':('crossblock',cross_block_control(),request(capacity=1),poison(SLOT),False),
      'unknown_dtype':('unknown_dtype',one_block(1024,[(7,b'unknown',255)]),request(capacity=1),poison(SLOT),False),
      'tombstone_cookie':('tombstone_cookie',tombstone_example(),request(capacity=1),poison(SLOT),False)}

def controls(gate,compiler,output,report):
    evidence=[];cases=control_cases()
    for name,source in mutation_sources().items():
        directory=output/name;directory.mkdir(parents=True,exist_ok=False)
        compiled=native.compile_twice(compiler,directory/'objects',source,name)
        library,function,linked=native.admit_link(gate,compiled,directory/'admission',report)
        with (directory/'observation.jsonl').open('w') as log:
            snapshot_call(function,cases[name],report,log,origin='compiled-mutation',expect_match=False)
        evidence.append(dict(name=name,compiled=compiled,linked=linked,
                             observation=native.identity(directory/'observation.jsonl'),
                             actual_control_calls=1,discrepancy_detected=True))
    return evidence

def initial_report(output,mode):
    return dict(schema=SCHEMA,status='RUNNING',mode=mode,output=str(output),started_unix=time.time(),
        argv=sys.argv,host=list(platform.uname()),snapshot_call_attempts=0,snapshot_calls_completed=0,
        subject_snapshot_calls=0,control_snapshot_calls=0,emitter_call_attempts=0,emitter_calls_completed=0,
        actual_native_gate_calls=0,actual_snapshot_compilations=None,actual_emitter_compilations=None,
        actual_control_compilations=None,actual_gate_compilations=None,actual_guest_executions=0,
        new_linux_ext2_mount_or_syscall_calls=0,new_e2fsprogs_commands=0,default_runtime_integrated=False,
        full_linux_acceptance='HOLD',emitter_recompiled_from_existing_source=mode=='new-native-campaign',
        diagnostic_compilations_included=False)

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=initial_report(output,'new-native-campaign');native.write_json(output/'report.json',report)
    try:
        built,handles=native.build(args.core_compiler,args.views_compiler_dir,output/'build',report)
        gate_library,gate,library,function,elibrary,emitter=handles
        report['build_report']=native.identity(output/'build/build-report.json')
        journal=output/'native-cases.jsonl.xz'
        with lzma.open(journal,'wt',encoding='utf-8',preset=3) as log:
            for case in model_cases():
                row=snapshot_call(function,case,report,log)
                if case[4] and row['actual_return']<=64:
                    count=row['actual_return'];initial_cookie=struct.unpack_from('<Q',case[2],8)[0]
                    state=struct.pack('<QQQQ',count,0,initial_cookie,4096)
                    emitter_call(emitter,row,state,poison(4113),report,log,case[0]+'-direct-composition')
            report['synthetic_snapshot_calls']=report['subject_snapshot_calls']
            report['synthetic_emitter_calls']=report['emitter_calls_completed']
            report['fixtures']=fixture_walk(function,emitter,report,log)
        report['case_journal']=native.identity(journal)
        report['controls']=controls(gate,Path(args.views_compiler_dir).resolve()/'compiler-rebuilt-2',output/'controls',report)
        assert report['control_snapshot_calls']==3 and report['actual_native_gate_calls']==5
        assert report['snapshot_call_attempts']==report['snapshot_calls_completed']==report['subject_snapshot_calls']+3
        assert report['emitter_call_attempts']==report['emitter_calls_completed']
        native.verify_build(built)
        report.update(status='PASS',whole_buffer_oracle=True,actual_two_hia_composition=True,
                      complete_text_bound=True,all_six_fixture_walks_complete=True,
                      maximum_directory_bytes_tested=1048576)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        report.update(native.compilation_counts(output))
        report['artifacts']=artifact_inventory(output)
        report.update(finished_unix=time.time(),seconds=time.time()-report['started_unix'])
        native.write_json(output/'report.json',report)
    return report
def replay_gate(gate,compiled,linked,output,activity):
    output.mkdir(parents=True,exist_ok=False)
    payload=Path(linked['bundle']['path']).read_bytes()
    assert payload==native.bundle([Path(compiled['object']['path']).read_bytes()])
    code,result,workspace,memory=native.gate_call_guarded(gate,payload)
    activity['actual_native_gate_calls']+=1
    (output/'output.bin').write_bytes(result);(output/'workspace.bin').write_bytes(workspace)
    assert code==0 and result==Path(linked['gate_output']['path']).read_bytes()
    assert workspace==Path(linked['gate_workspace']['path']).read_bytes()
    return dict(code=code,full_bytes_match=True,output=native.identity(output/'output.bin'),
                workspace=native.identity(output/'workspace.bin'))

def saved_verify(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=initial_report(output,'saved-native-replay');native.write_json(output/'report.json',report)
    try:
        original_path=args.verify_only.resolve();original_receipt=native.identity(original_path)
        original=json.loads(original_path.read_bytes())
        assert original['schema']==SCHEMA and original['status']=='PASS' and original['mode']=='new-native-campaign'
        assert original['artifacts']==artifact_inventory(original['output'])
        assert original['actual_snapshot_compilations']==original['actual_emitter_compilations']==2
        assert original['actual_control_compilations']==6 and original['actual_gate_compilations']==1
        assert original['actual_native_gate_calls']==5 and original['control_snapshot_calls']==3
        assert original['actual_guest_executions']==0 and not original['default_runtime_integrated']
        assert native.identity(original['build_report']['path'])==original['build_report']
        built=json.loads(Path(original['build_report']['path']).read_bytes());native.verify_build(built)
        report['original']=original_receipt
        gate_library,gate,binding=native.common.load_shared(built['gate']['shared']['path'],built['gate']['object']['path'],'f0',C.c_uint32)
        assert binding==built['gate']['binding']
        report['gate_replays']=[];functions={};libraries=[]
        for name in ('snapshot','emitter'):
            compiled,linked=built[name+'_compiled'],built[name+'_linked']
            report['gate_replays'].append(replay_gate(gate,compiled,linked,output/('gate-'+name),report))
            library,function,binding=native.common.load_shared(linked['shared']['path'],compiled['object']['path'],compiled['export'])
            assert binding==linked['binding'];functions[name]=function;libraries.append(library)
        journal=output/'native-replay.jsonl.xz';parent=None
        with lzma.open(original['case_journal']['path'],'rt',encoding='utf-8') as source:
            with lzma.open(journal,'wt',encoding='utf-8',preset=3) as target:
                for line in source:
                    row=json.loads(line)
                    if row['kind']=='snapshot':
                        case=(row['name'],decoded(row['directory']),decoded(row['request']),decoded(row['before']),False)
                        parent=snapshot_call(functions['snapshot'],case,report,target,origin=row['origin'])
                        assert parent==row
                    else:
                        assert row['kind']=='emitter' and parent is not None
                        assert row['parent_snapshot_ordinal']==parent['ordinal']
                        replayed=emitter_call(functions['emitter'],parent,decoded(row['request']),decoded(row['before']),report,target,row['name'])
                        assert replayed==row
        report['case_journal']=native.identity(journal)
        assert report['subject_snapshot_calls']==original['subject_snapshot_calls']
        assert report['emitter_calls_completed']==original['emitter_calls_completed']
        mutations=mutation_sources();assert len(original['controls'])==3
        assert {r['name'] for r in original['controls']}==set(mutations)
        for control in original['controls']:
            name=control['name'];compiled=control['compiled'];linked=control['linked']
            native.verify_compiled(compiled,mutations[name])
            report['gate_replays'].append(replay_gate(gate,compiled,linked,output/('gate-'+name),report))
            library,function,binding=native.common.load_shared(linked['shared']['path'],compiled['object']['path'],native.EXPORT)
            assert binding==linked['binding']
            row=json.loads(Path(control['observation']['path']).read_bytes())
            case=(row['name'],decoded(row['directory']),decoded(row['request']),decoded(row['before']),False)
            with (output/(name+'.jsonl')).open('w') as log:
                replayed=snapshot_call(function,case,report,log,origin=row['origin'],expect_match=False)
            assert replayed==row
        assert report['control_snapshot_calls']==3 and report['actual_native_gate_calls']==5
        assert report['snapshot_call_attempts']==report['snapshot_calls_completed']==report['subject_snapshot_calls']+3
        assert report['emitter_call_attempts']==report['emitter_calls_completed']
        assert native.identity(original_path)==original_receipt
        assert original['artifacts']==artifact_inventory(original['output']);native.verify_build(built)
        report.update(status='PASS',complete_saved_replay=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        report.update(native.compilation_counts(output));report['artifacts']=artifact_inventory(output)
        report.update(finished_unix=time.time(),seconds=time.time()-report['started_unix'])
        native.write_json(output/'report.json',report)
    return report
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--views-compiler-dir',type=Path)
    parser.add_argument('--verify-only',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.verify_only:
        if args.core_compiler is not None or args.views_compiler_dir is not None:
            parser.error('saved replay accepts only --verify-only and a fresh --output')
        report=saved_verify(args)
    else:
        if args.core_compiler is None or args.views_compiler_dir is None:
            parser.error('a new campaign requires --core-compiler and --views-compiler-dir')
        report=campaign(args)
    print(json.dumps(dict(status=report['status'],report=native.identity(args.output/'report.json'),
        subject_snapshot_calls=report['subject_snapshot_calls'],control_snapshot_calls=report['control_snapshot_calls'],
        emitter_calls=report['emitter_calls_completed'],native_gate_calls=report['actual_native_gate_calls'],
        actual_guest_executions=0),sort_keys=True))

if __name__=='__main__':
    main()
