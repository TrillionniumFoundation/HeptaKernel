#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original whole-call inputs and independent public expectations for owner-v2.
No expected return is encoded into a guest input; no legacy domain is built.
"""
from __future__ import annotations
import ast,hashlib,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_whole_call_guest_cases as complete
import ext2_dir_whole_call_dispatch_v1_cpl3_cases as original
import ext2_dir_fd_owner_guest_support as fd_guest
import ext2_dir_linear_support as linear
reference=complete.reference
directory=reference.enumeration.fd
MASK=(1<<64)-1
SNAPSHOT_ADDRESS,SNAPSHOT_CAPACITY=0x4000000,0x800000
MAGIC=int.from_bytes(b'D3CMAT02','little')
NAMES=('whole-real-root','whole-65-records','whole-129-records',
 'whole-over-4096','whole-exact-count-cookie','whole-small-remainder',
 'whole-NUL-fault-before-body-retry','whole-partial-second-NUL-retry',
 'whole-cross-page-shared-cursor','whole-errors-before-complete-retry')
sha=lambda data:hashlib.sha256(data).hexdigest()

def source_binding():
    path=Path(original.__file__).resolve();raw=path.read_bytes()
    tree=ast.parse(raw,filename=str(path))
    fun=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='cases')
    nodes=[n for n in fun.body if isinstance(n,ast.Assign)
      and any(isinstance(t,ast.Name) and t.id=='definitions' for t in n.targets)]
    assert len(nodes)==1
    expression=nodes[0].value
    assert isinstance(expression,ast.List) and len(expression.elts)==4
    allowed=(ast.List,ast.Tuple,ast.Constant,ast.Name,ast.Load,ast.Call,ast.keyword,
      ast.BinOp,ast.UnaryOp,ast.Add,ast.Sub,ast.LShift,ast.BitOr,ast.USub)
    for node in ast.walk(expression):
        assert isinstance(node,allowed),type(node).__name__
        if isinstance(node,ast.Call):
            assert isinstance(node.func,ast.Name) and node.func.id=='frame' and not node.args
            assert all(x.arg in ('number','descriptor','address','count') for x in node.keywords)
        if isinstance(node,ast.Name):assert node.id in ('frame','edge','MASK')
    definitions=eval(compile(ast.Expression(expression),str(path),'eval'),
      {'__builtins__':{}},{'frame':reference.raw_frame,'edge':0x40008000,'MASK':MASK})
    assert tuple(x[0] for x in definitions)==NAMES[6:]
    binding=dict(original_cases=dict(path=str(path),bytes=len(raw),sha256=sha(raw)),
      definitions_ast_sha256=sha(ast.dump(expression,include_attributes=False).encode()),
      complete_cases_sha256=sha(Path(complete.__file__).read_bytes()),
      legacy_domain_fixture_called=False,guest_expected_results_supplied=False)
    return definitions,binding

def catalog():
    fixtures,receipt=linear.image_reference()
    root=next(r for r in fixtures if r['inode']==2 and r['metadata']['block_bytes']==1024)
    tomb=directory.coordinator.tombstone_payload()
    images=[dict(name='real-1024',image=root['image'],payload=root['directory'],
      payloads={2:root['directory']},kind='locked-unmounted-e2fsprogs-image',fixture_receipt=receipt),
      dict(name='tombstones',image=directory.coordinator.with_payload(tomb),payload=tomb,
      payloads={2:tomb},kind='independent-raw-format-tombstone-image',
      fixture_receipt=fd_guest.original.linear_reference.source_check())]
    definitions,binding=source_binding();canonical=fd_guest.canonical();result=[]
    for spec in complete.specifications(images):
        image=spec['image_case']
        result.append(dict(name=spec['name'],image=image['image'],payload=image['payload'],
          canonical=canonical,image_kind=image['kind'],fixture_receipt=image['fixture_receipt'],
          input_frames=tuple(spec['frames']),setup=((0,0,0,0,0),(1,0,2,0,0)),
          expected_transactions=spec['expected_transactions'],expected_records=spec['expected_records'],
          public_expectation_kind='unbounded-flat-records',coverage=tuple(spec['coverage']),
          fully_mapped_bounded_write_window=True,large_count_single_call_equivalence=True))
    image=images[1];block,inodes,feature=directory.coordinator.metadata(image['image'])
    live=[r for r in directory.coordinator.model.parse_directory(tomb,block,inodes) if r['inode']]
    assert [r['name'] for r in live]==[b'a',b'second',b'z']
    assert [r['offset'] for r in live]==[12,1036,1052] and len(tomb)==2048
    records=[dict(inode=r['inode'],name=directory.coordinator.model.encoded(r['name']),
      dtype=directory.coordinator.model.dtype(r['raw_type'],feature),
      cookie=live[i+1]['offset'] if i+1<len(live) else len(tomb)) for i,r in enumerate(live)]
    assert records==directory.coordinator.live_records(image['image'],tomb)
    for name,frames,setup,predictions,coverage in definitions:
        wanted=[dict(result=value&MASK,signed_result=value,cursor=cursor,
          records=records[start:end],raw_count=reference.get(frame,88),copy_fault=fault)
          for frame,(value,cursor,(start,end),fault) in zip(frames,predictions,strict=True)]
        result.append(dict(name=name,image=image['image'],payload=tomb,canonical=canonical,
          image_kind=image['kind'],fixture_receipt=image['fixture_receipt'],
          input_frames=tuple(frames),setup=((0,0,0,0,0),(1,0,2,0,0),*setup),
          expected_transactions=wanted,expected_records=records,
          public_expectation_kind='explicit-fault-and-shared-cursor',
          coverage=('single-public-call','full-raw-binding',*coverage),
          fully_mapped_bounded_write_window=False,large_count_single_call_equivalence=False))
    assert tuple(r['name'] for r in result)==NAMES
    for index,row in enumerate(result):
        row.update(index=index,split_after=1,complete_directory_walk=True,
          injected_provider_controls=False,source_binding=binding)
        n=len(row['input_frames'])
        assert 2<=n<=6 and len(row['expected_transactions'])==n
        assert all(len(raw)==160 for raw in row['input_frames'])
        assert [r for t in row['expected_transactions'] for r in t['records']]==row['expected_records']
        assert len(row['image'])%512==0 and 0<len(row['image'])<=SNAPSHOT_CAPACITY
        assert len(row['canonical'])==8992
        assert row['setup'][:2]==((0,0,0,0,0),(1,0,2,0,0))
        assert row['setup'][2:] in ((),((2,32,0,0,0),))
        assert all(reference.get(raw,112)&0xffffffff==217 for raw in row['input_frames'])
    assert sum(len(r['input_frames']) for r in result)==31
    assert sum(len(r['setup']) for r in result)==21
    return result

def selected(name):
    rows=[r for r in catalog() if r['name']==name];assert len(rows)==1
    return rows[0]

def task_frames(case,task):
    assert task in (0,1) and case['split_after']==1
    return tuple(case['input_frames'][:1] if task else case['input_frames'][1:])

def guest_inputs(case):
    descriptor=struct.pack('<8Q',MAGIC,2,case['index'],len(case['input_frames']),
      1,len(case['setup']),len(case['image']),0)
    setup=b''.join(struct.pack('<5Q',*row) for row in case['setup'])
    return dict(directory_image=case['image'],directory_canonical=case['canonical'],
      directory_case=descriptor,directory_setup=setup)

def schedule(case):
    rows=[];captures={}
    def add(kind,task,entry,result,token,operation,root):
        rows.append((kind,task,entry,result&MASK,token,operation,root))
    add(0,1,0,0,16,0,1)
    for task in (0,1):
        add(2,task,task,0,16,0,1);add(3,task,task,0,16,0,1)
    add(1,1,0,0,16,1,1);add(0,1,1,0,19,0,1)
    for index,request in enumerate(case['setup']):
        entry,nr,descriptor,argument,count=request
        add(1,1,0,0,19,2,1);add(4,1,entry,1 if entry==2 else 0,19,index,1)
    for control in range(8):
        length=192+(1<<32) if control==4 else 192;root=0 if control==1 else 1
        add(8,1,control,0,19,0,1);add(9,1,control,0,19,length,root)
        add(10,1,control,-22 if control in (0,4,5) else -5,19,length,root)
    add(0,1,3,0,19,0,1)
    for task in (1,0):
        token=19 if task else 21
        for index,frame in enumerate(task_frames(case,task)):
            captures[len(rows)]=(task,index)
            add(1,task,0,0,token,2,task);add(5,task,217,0,token,0,task)
        captures[len(rows)]=(task,None);add(6,task,task,0,token,0,task)
        if task:
            add(1,1,0,-11,19,2,0);add(1,1,0,0,19,3,1);add(1,1,0,0,20,1,0)
            add(0,0,2,0,21,0,0)
    add(1,0,0,0,21,3,0);add(7,0,0,0,24,0,1)
    assert len(rows)==40+2*len(case['setup'])+2*len(case['input_frames'])
    assert len(captures)==len(case['input_frames'])+2
    return tuple(rows),captures

def metrics(case):
    n,s=len(case['input_frames']),len(case['setup'])
    return dict(original_lease_public_returns=50,new_lease_calls=s+n+5,
      new_fd_calls=s,whole_calls=n,plan_calls=8,terminal_refusals=8,vm_calls=4,
      syscall_start_calls=1,initial_iret_entries=1,capture_entries=n+2,
      normal_user_returns=n,new_public_returns=26+2*s+2*n,
      total_public_returns=76+2*s+2*n,trace_records=len(schedule(case)[0]),
      original_whole_call_public_requests=n)

def receipt(case):
    return dict(name=case['name'],index=case['index'],image_bytes=len(case['image']),
      image_sha256=sha(case['image']),payload_bytes=len(case['payload']),
      payload_sha256=sha(case['payload']),canonical_sha256=sha(case['canonical']),
      frames=[raw.hex() for raw in case['input_frames']],setup=[list(x) for x in case['setup']],
      split_after=1,snapshot_address=SNAPSHOT_ADDRESS,source_binding=case['source_binding'],
      coverage=list(case['coverage']),expected_transactions=complete.compact(case['expected_transactions']),
      expected_records=complete.compact(case['expected_records']),
      public_expectation_kind=case['public_expectation_kind'],metrics=metrics(case),
      no_new_hia_source_required=True,guest_expected_results_supplied=False)
