# SPDX-License-Identifier: GPL-2.0-only
"""Whole-call guest stimuli and complete-root model transitions.

Flat directory rows independently predict public records/results; actual guest
roots returned by the binary observer feed every subsequent model step.
"""
from __future__ import annotations
from collections import Counter
import hashlib
from pathlib import Path
import ext2_dir_whole_call_reference as reference

enumeration, fd = reference.enumeration, reference.enumeration.fd
MASK = (1 << 64) - 1
ENTRY_LABELS = ('snapshot','fd_init','fd_open','fd_dispatch','begin','probe','copy','replay','finalize')

def sha(raw): return hashlib.sha256(raw).hexdigest()
def compact(value):
    if isinstance(value,bytes): return dict(bytes=len(value),hex=value.hex())
    if isinstance(value,dict): return {str(k):compact(v) for k,v in value.items()}
    if isinstance(value,(tuple,list)): return [compact(v) for v in value]
    return value
def source_paths(): return sorted(set(reference.source_paths()) | {Path(__file__).resolve()})
def source_binding():
    path=Path(reference.__file__).resolve()
    assert (reference.BEGIN,reference.COPY)==('native_ext2_dir_whole_call_begin','native_ext2_dir_whole_call_copy')
    return dict(reference=dict(path=str(path),bytes=path.stat().st_size,sha256=sha(path.read_bytes())),
        new_author_imported=False,native_executions=0,guest_executions=0)

def _expectations(image_case,frames):
    """Unbounded flat-record public results; batching never limits this oracle."""
    block,inodes,feature=fd.coordinator.metadata(image_case['image'])
    live=[row for row in fd.coordinator.model.parse_directory(image_case['payload'],block,inodes) if row['inode']]
    records=[dict(inode=row['inode'],name=fd.coordinator.model.encoded(row['name']),
        dtype=fd.coordinator.model.dtype(row['raw_type'],feature),
        cookie=live[i+1]['offset'] if i+1<len(live) else len(image_case['payload'])) for i,row in enumerate(live)]
    cursor=0;output=[]
    for frame in frames:
        count=reference.signed_count(frame);indices=[i for i,row in enumerate(live) if row['offset']>=cursor]
        used=0;emitted=[]
        if not indices: cursor=len(image_case['payload']);value=0
        else:
            cursor=live[indices[0]]['offset']
            for index in indices:
                width=(20+len(live[index]['name'])+7)//8*8
                if used+width>count: break
                used+=width;emitted.append(records[index]);cursor=records[index]['cookie']
            value=used if emitted else -22
        output.append(dict(result=value&MASK,signed_result=value,cursor=cursor,records=emitted,raw_count=reference.get(frame,88)))
    return output,records

def specifications(image_cases):
    images={row['name']:row for row in image_cases}
    real=images['real-1024'];template=images['tombstones'];frame=reference.raw_frame
    def generated(name,payload):
        return dict(template,name=name,image=fd.coordinator.with_payload(payload),payload=payload,
            payloads={2:payload},kind='independent-raw-format-whole-call-image')
    short65=generated('whole-short65',reference.payload([b'a']*65))
    short129=generated('whole-short129',reference.payload([b'b']*129))
    long24=generated('whole-long24',reference.payload([b'x'*255]*24))
    boundary_payload=(fd.coordinator.model.one_block(1024,[(11,b'a',1)]*64+[(0,b'',0)])
        +fd.coordinator.model.one_block(1024,[(11,b'last',1),(0,b'',0)]))
    boundary=generated('whole-cookie-boundary',boundary_payload)
    definitions=[('whole-real-root',real,[frame(count=65536),frame(count=0)]),
        ('whole-65-records',short65,[frame(count=8192),frame(count=0)]),
        ('whole-129-records',short129,[frame(count=(0xfedcba98<<32)|8192),frame(count=0)]),
        ('whole-over-4096',long24,[frame(count=8192),frame(count=0)]),
        ('whole-exact-count-cookie',boundary,[frame(count=1536),frame(count=8192),frame(count=0)]),
        ('whole-small-remainder',boundary,[frame(count=1537),frame(count=8192),frame(count=0)])]
    result=[]
    for name,image_case,frames in definitions:
        predictions,records=_expectations(image_case,frames)
        assert [record for row in predictions for record in row['records']]==records
        result.append(dict(name=name,image_case=image_case,frames=frames,expected_transactions=predictions,
            expected_records=records,coverage=['single-public-call','cross-batch-predecessor','full-raw-binding',
            'aggregate-prefix','filesystem-final-cookie'],complete_directory_walk=True,
            fully_mapped_bounded_write_window=True,injected_provider_controls=False,
            large_count_single_call_equivalence=True))
    return result

def cases(build):
    source_binding(); assert tuple(build.ENTRY_LABELS)==ENTRY_LABELS
    owners=reference.owner_fixture();result=[]
    for spec in specifications(build.fd_guest.cases()):
        item=build.make_case(spec['name'],spec['image_case'],owners,spec['frames'])
        system=bytearray(item['system']);system[reference.OUTER:reference.OUTER+128]=bytes(128);item['system']=bytes(system)
        item.update({key:spec[key] for key in ('expected_transactions','expected_records','coverage','complete_directory_walk',
            'fully_mapped_bounded_write_window','injected_provider_controls','large_count_single_call_equivalence')})
        result.append(item)
    return result

def _read_output(system,pages,address,length):
    return b''.join(reference.read_virtual(system[:65600],pages,address+at,min(4096,length-at))
                    for at in range(0,length,4096))

def _transaction_check(case,index,frame,before_pages,current,events):
    wanted=case['expected_transactions'][index]
    raw,system,owner=current['raw'],current['system'],current['owner']
    value=reference.get(raw,112)
    assert value==wanted['result'],(case['name'],index,value,wanted)
    assert raw[:112]==frame[:112] and raw[120:]==frame[120:]
    assert system[reference.SAVED:reference.SAVED+128]==reference.saved_frame(frame)
    assert system[reference.RAW_SNAPSHOT:reference.RAW_SNAPSHOT+160]==frame
    assert owner[:128]==owner[enumeration.PROTOCOL+192:enumeration.PROTOCOL+320]
    assert reference.get(owner,40)==enumeration.pget(owner,'raw_original_count')<=4096
    assert reference.outer(system,16)==2 and reference.control_phase(system)==reference.DONE
    assert reference.control_get(system,'fatal_reason')==0
    assert enumeration.pget(owner,'sequence')==reference.control_get(system,'sequence')
    assert reference.outer(system,80)+reference.outer(system,72)==reference.control_get(system,'sequence')
    assert enumeration.selected(owner)[1]==wanted['cursor']
    assert reference.outer(system,64)==wanted['cursor']
    assert reference.outer(system,32)==max(0,wanted['signed_result'])
    assert reference.outer(system,40)==len(wanted['records'])
    assert sum(event['operation']=='publication' for event in events)==1
    batch=[]
    if wanted['signed_result']>0:
        data=_read_output(system,current['physical'],reference.get(frame,80),value)
        batch=fd.coordinator.model.parse_dirents(data,value)
        assert batch==wanted['records']
        assert sum(event.get('field')=='final_d_off' and event['operation']=='terminal' for event in events)==1
    else:
        assert current['physical']==before_pages
        assert [event['operation'] for event in events]==['publication']
    return dict(index=index,return_code=value,signed_return=wanted['signed_result'],cursor=wanted['cursor'],
        raw_count=wanted['raw_count'],records=compact(batch),published=True,
        committed_bytes=reference.outer(system,32),committed_records=reference.outer(system,40),
        continued_batches=reference.outer(system,72),raw_and_saved_count_preserved=True,
        final_patch_count=sum(event.get('field')=='final_d_off' and event['operation']=='terminal' for event in events),
        model_operation_counts=dict(Counter(event['operation'] for event in events))),batch

def drive(case,visit):
    """visit(entry, transaction, u64_status, complete_roots, events)->actual_roots."""
    current=dict(raw=case['raw'],system=case['system'],owner=case['owner'],physical=dict(case['physical']))
    counts,transactions,walked=Counter(),[],[]
    def step(entry,transaction,code,expected,events=()):
        counts[ENTRY_LABELS[entry]]+=1
        actual=visit(entry,transaction,code,expected,events)
        assert set(actual)=={'raw','system','owner','physical'}
        assert tuple(len(actual[k]) for k in ('raw','system','owner'))==(160,122880,1336192)
        assert set(actual['physical'])==set(expected['physical'])
        return actual
    current=step(0,MASK,0,current)
    for entry,nr,descriptor,argument,count in case['setup']:
        before=fd.request(current['owner'],nr,descriptor,argument,count)
        code,owner,stage=fd.oracle(fd.EXPORTS[entry],case['image'],before,
            current['system'][reference.STAGE:reference.STAGE+4096],
            linear_return=len(case['payload']),linear_payload=case['payload'])
        assert code<1<<63
        system=bytearray(current['system']);system[reference.STAGE:reference.STAGE+4096]=stage
        current=step(entry+1,MASK,code,dict(current,owner=owner,system=bytes(system)))
    for index,frame in enumerate(case['frames']):
        before_pages=dict(current['physical']);current=dict(current,raw=frame)
        action,raw,system,owner=reference.begin(frame,current['system'],current['owner'])
        assert action==1
        current=step(4,index,action,dict(current,raw=raw,system=system,owner=owner));events=[]
        for stage_index in range(100000):
            if action not in (1,2):break
            provider=enumeration.probe if action==1 else enumeration.replay
            entry,copy_entry=(5,6) if action==1 else (7,8)
            code,owner,system=provider(case['image'],current['owner'],current['system'],
                linear_return=len(case['payload']),linear_payload=case['payload'])
            assert code in (0,1)
            current=step(entry,index,code,dict(current,owner=owner,system=system))
            action,raw,system,owner,pages,observed=reference.copy(current['raw'],current['system'],current['owner'],current['physical'])
            current=step(copy_entry,index,action,dict(raw=raw,system=system,owner=owner,physical=pages),observed)
            events.extend(observed)
            if action in (1,2):
                assert current['raw']==frame,'intermediate architectural publication'
                assert not any(event.get('field')=='final_d_off' for event in observed),'intermediate final patch'
        else:raise AssertionError('whole-call progress bound')
        assert action==0
        transaction,records=_transaction_check(case,index,frame,before_pages,current,events)
        transactions.append(transaction);walked.extend(records)
    assert walked==case['expected_records']==fd.coordinator.live_records(case['image'],case['payload'])
    return dict(entries=dict(counts),transactions=transactions,complete_directory_walk=True,directory_record_count=len(walked),
        final_raw_sha256=sha(current['raw']),final_system_sha256=sha(current['system']),final_owner_sha256=sha(current['owner']),
        final_physical={hex(page):sha(payload) for page,payload in current['physical'].items()},retained_states_consumed=True,
        fully_mapped_bounded_write_window=True,signed_negative_results_are_published_errno=True,
        original_raw_count_preserved=True,internal_budget_bound_separately=True,large_count_single_call_equivalence=True,
        scope='One public request across private stages under exclusive stable ownership')

def preflight(case):
    return dict(drive(case,lambda entry,transaction,code,expected,events:expected),mode='independent-model-only',
        actual_hia_compiler_processes=0,actual_guest_executions=0,actual_native_calls=0)
