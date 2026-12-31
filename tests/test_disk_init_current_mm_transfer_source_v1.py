#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only owned-byte tests of transfer metadata, never transfer execution.

Only the named metadata functions may be interpreted. av_load64 is an explicit
observer over registered immutable Python arrays. Numeric labels are not
dereferenced. No x86 opcode is implemented: entry/mode/CR3/copier stay refused.
The actual ordinary planner produces the test plans. Page-table arrays are
synthetic derived bytes, not a dump or hardware observation.
"""
from __future__ import annotations
import argparse, hashlib, json, lzma, re, struct, sys, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_current_mm_usercopy_transfer_v1 as author
import test_disk_init_current_mm_source_v1 as ordinary
model=ordinary.model
MASK=(1<<64)-1;NX=1<<63
PBASE=0x4c2000;OBASE=0x401000;SBASE=0x4c3000;RBASE=0x41f000
ALLOWED=frozenset(('mt_plan','mt_header','mt_record','mt_zero','mt_parents','mt_segment',
 'ut_plan','ut_segment','ut_zero_records','ut_identity','ut_initial_index','av_numeric','av_disjoint','av_parent','av_load64'))
FORBIDDEN=('f0','mt_legacy_transfer','mt_context','ut_context','av_mode',
 'ut_copy','ut_copy_bytes','ut_byte','ut_store_byte')
TRACE=[];OUTPUT=None;PLAN_CACHE={}
sha=lambda b:hashlib.sha256(b).hexdigest()
word=lambda b,a=0:struct.unpack_from('<Q',b,a)[0]
put=ordinary.put

class MetadataOnly(model.SourceInterpreter):
    def __init__(self,source,regions):
        super().__init__(source=source);self.regions=regions;self.observations=[];self.calls=[]
        for i,(name,base,raw) in enumerate(regions):
            assert type(raw) is bytes and type(base) is int and 0<=base<=base+len(raw)<=MASK
            for _,prior,old in regions[:i]:
                assert base>=prior+len(old) or prior>=base+len(raw)
        self.original=tuple((n,b,sha(r)) for n,b,r in regions)
    def run(self,name,args):
        assert name in ALLOWED,'forbidden transfer or hardware entry '+name
        self.calls.append(name)
        if name=='av_load64':
            assert len(args)==2 and all(type(x) is int and 0<=x<=MASK for x in args)
            address=sum(args);assert address<=MASK and address%8==0
            rows=[(n,b,r) for n,b,r in self.regions if b<=address and address+8<=b+len(r)]
            assert len(rows)==1,('observer address not in exactly one owned byte array',address)
            n,b,r=rows[0];value=word(r,address-b)
            self.observations.append(dict(region=n,offset=address-b,bytes=8,value=value))
            assert len(self.observations)<10000,'bounded metadata observer budget'
            return value
        return super().run(name,args)

def arrays(owners,plan,legacy=False):
    """Owned synthetic tables; these bytes were never installed or executed."""
    root=word(owners,32);assert root==RBASE and word(owners,64)==OBASE
    static=bytearray(24576);put(static,0,root+4096|7);put(static,2048,root+4096|3)
    put(static,4096,root+8192|7)
    for i in range(512):put(static,8192+8*i,(i<<21)|0x83)
    if legacy:
        frames=[word(owners,53440+8*i) for i in range(6)]
        pd=root+16384;pt=root+20480;put(static,4104,pd|7);put(static,16384,pt|7)
        put(static,16392,OBASE+32768+4096*word(owners,280)|7)
        for slot,index in [(0,1),(2,0),(4,2),(5,3),(6,4),(7,5)]:
            put(static,20480+8*slot,frames[index]|(5 if index==1 else NX|7))
        extra=[]
    else:
        frames=[word(owners,10368+8*i) for i in range(8)];pd,pt=frames[6:]
        put(static,4104,pd|7);directory=bytearray(4096);table=bytearray(4096)
        put(directory,0,pt|7);put(directory,8,OBASE+32768+4096*word(owners,280)|7)
        for slot,index in [(0,1),(2,0),(4,2),(5,3),(6,4),(7,5)]:
            put(table,8*slot,frames[index]|(5 if index==1 else NX|7))
        extra=[('new-pd',pd,bytes(directory)),('new-pt',pt,bytes(table))]
    return [('plan',PBASE,bytes(plan)),('owners',OBASE,bytes(owners)),
        ('stage',SBASE,bytes(4096)),('static-tables',root,bytes(static))]+extra

def change(regions,label,offset,value):
    changed=[]
    for n,b,r in regions:
        if n==label:
            out=bytearray(r);put(out,offset,value);r=bytes(out);changed.append(n)
        yield n,b,r
    assert changed==[label]

def evaluate(name,entry,args,regions,expected):
    vm=MetadataOnly(author.SOURCE.read_bytes(),regions);result=vm.run(entry,args)
    assert tuple((n,b,sha(r)) for n,b,r in regions)==vm.original and not vm.provider_calls
    row=dict(name=name,entry=entry,args=args,result=result,expected=expected,instructions=vm.instructions,
        calls=vm.calls,observations=vm.observations,source_sha256=sha(author.SOURCE.read_bytes()),writes=0,
        regions=[dict(name=n,numeric_label=b,bytes=len(r),sha256=sha(r)) for n,b,r in regions])
    TRACE.append(row)
    if OUTPUT:
        folder=OUTPUT/('metadata-'+str(len(TRACE)).zfill(3));folder.mkdir()
        for n,_,raw in regions:(folder/(n+'.bin')).write_bytes(raw)
        (folder/'trace.json').write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
    assert type(result) is bool and result==expected,(name,result,expected)
    return row

def get_plan(owners,request=None,legacy=False):
    request=ordinary.request() if request is None else request;key=(sha(owners),sha(request),legacy)
    if key not in PLAN_CACHE:
        result=ordinary.invoke_plan(owners,request,'transfer-plan-'+str(len(PLAN_CACHE)+1),legacy)
        assert result[0]==0,(result[0],request.hex());PLAN_CACHE[key]=result[1][2]
    return PLAN_CACHE[key]

def chain(name,o,p):
    regions=arrays(o,p)
    evaluate(name+'-plan','mt_plan',[PBASE],regions,True)
    evaluate(name+'-header','mt_header',[PBASE,OBASE,SBASE],regions,True)
    evaluate(name+'-parents','mt_parents',[PBASE,OBASE,SBASE,RBASE,word(o,280)],regions,True)
    for i in range(word(p,48)):evaluate(name+'-segment-'+str(i),'mt_segment',[PBASE,OBASE,i],regions,True)

class CurrentMMTransferMetadata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original=lzma.decompress((ROOT/'tests/fixtures/runtime105-current-mm-owned-bytes-v1.bin.xz').read_bytes())
        assert len(cls.original)==65600 and sha(cls.original)=='fd7ce1717f2b5855e0055d7b1eecc2f41cfc74b31a0d6da0c218e5163c4c3261'
        cls.current,cls.frames=ordinary.current(cls.original);cls.plan=get_plan(cls.current)
        cls.regions=arrays(cls.current,cls.plan)

    def test_source_binding_and_complete_inverse(self):
        source,contract=author.compose();self.assertEqual(source,author.SOURCE.read_bytes())
        self.assertEqual(contract,json.loads(author.ABI.read_bytes()))
        original=author.ORIGINAL.read_bytes();old=author.functions(original);new=author.functions(source)
        header=original[:original.index(b'fn ')]
        inverse=header+b''.join(author.renamed(new['mt_legacy_transfer'],'mt_legacy_transfer','f0')
                               if name=='f0' else new[name] for name in old)
        self.assertEqual(inverse,original);self.assertEqual(len(original),38195)
        for name in old:
            if name!='f0':self.assertEqual(new[name],old[name])
        self.assertEqual(source.count(b'x86.mmio.write32('),1)
        self.assertTrue(set(re.findall(rb'"function":"(\w+)"',source))<=set(n.encode() for n in new))
        self.assertEqual(contract['non_user_frame_indices'],[6,7])
        for f in ['full_pmm_graph_revalidation','runtime_qualified','privileged_success_executed_on_host',
                  'original_files_modified','default_integration_changed',
                  'existing_build_pins_changed','privileged_allowlist_changed']:self.assertFalse(contract[f])
        first=source[:source.index(b'fn mt_plan(')]
        for token in [b'x86.rflags.read()',b'"function":"av_mode"',b'"function":"av_numeric"',
                      b'"function":"av_disjoint"',b'"function":"mt_legacy_transfer"']:self.assertIn(token,first)

    def test_observer_refuses_hardware_and_transport(self):
        vm=MetadataOnly(author.SOURCE.read_bytes(),self.regions)
        for name in FORBIDDEN:
            with self.subTest(name=name),self.assertRaisesRegex(AssertionError,'forbidden'):vm.run(name,[])
        self.assertEqual(vm.instructions,0);self.assertEqual(vm.calls,[])
        for op in ['x86.cr3.read','x86.rflags.read','x86.mmio.read32','x86.mmio.write32']:
            with self.subTest(op=op),self.assertRaisesRegex(AssertionError,'unrecognized'):vm.operation(op,[],'u64',{})
        with self.assertRaisesRegex(AssertionError,'not in exactly one'):vm.run('av_load64',[0x7fff00000000,0])
        self.assertEqual(vm.observations,[])

    def test_actual_plans_all_six_and_prefixes(self):
        for label,direction,address,count in [('stack',1,0x40002000,32),('code',0,0x40000000,32),
          ('data0',1,0x40004000,32),('data1',0,0x40005000,32),('data2',1,0x40006000,32),
          ('data3',0,0x40007000,32),('two-pages',1,0x40004ff0,32),
          ('guard-prefix',0,0x40000ff0,32),('zero',0,MASK,0)]:
            with self.subTest(label=label):chain(label,self.current,get_plan(self.current,ordinary.request(direction,address,count)))

    def test_anonymous_reused_history_and_multiple_arenas(self):
        o,_=ordinary.current(self.original,anon=True);chain('anonymous',o,get_plan(o,ordinary.request(1,0x40200000,16)))
        o,_=ordinary.current(self.original,reuse_boot=True);chain('historical-reused',o,get_plan(o,ordinary.request(1,0x40004000,16)))
        o,_=ordinary.current(ordinary.synthetic([(0xc01000,8),(0x1000000,16)]))
        chain('two-arenas',o,get_plan(o))

    def test_legacy_metadata_retained(self):
        o=ordinary.synthetic();p=get_plan(o,ordinary.request(1,0x40004ff0,32),True);regions=arrays(o,p,True)
        evaluate('legacy-plan','ut_plan',[PBASE],regions,True)
        for i in range(word(p,48)):evaluate('legacy-selected-'+str(i),'ut_segment',[PBASE,OBASE,i],regions,True)
        evaluate('old-plan-not-current','mt_plan',[PBASE],regions,False)
        evaluate('old-owner-not-current','mt_header',[PBASE,OBASE,SBASE],regions,False)

    def test_pending_roots_generations_and_role_shape(self):
        pending,_=ordinary.current(self.original,phase=1);regions=arrays(pending,self.plan)
        evaluate('pending-record','mt_record',[OBASE],regions,False)
        evaluate('pending-header','mt_header',[PBASE,OBASE,SBASE],regions,False)
        mutations=[('config-magic',0,0),('publication-magic',256,0),('record-magic',10240,0),
          ('record-version',10248,2),('record-phase',10256,1),('record-page',10264,8192),
          ('record-count',10272,6),('record-users',10280,8),('record-tables',10288,0),
          ('record-purpose',10296,3),('exec-gen-zero',10304,0),('exec-gen-max',10304,MASK),
          ('exec-gen-future',10304,word(self.current,272)+1),('publication-stale',272,word(self.current,272)+1),
          ('book-stale',8208,word(self.current,8208)+1),('record-pml4',10312,RBASE+4096),
          ('record-pdpt',10320,RBASE+8192),('record-kernel-pd',10328,RBASE+4096),
          ('record-new-pd',10336,self.frames[0]),('record-new-pt',10344,self.frames[0]),
          ('config-new-pd',56,RBASE+16384),('reserved-head',10352,1),('reserved-tail',10744,1),
          ('frame-unaligned',10368,self.frames[0]+1),('frame-range',10368,0x4000000),
          ('frame-duplicate',10368,self.frames[1]),('arena-range',10432,word(self.current,41000))]
        for label,at,value in mutations:
            with self.subTest(label=label):evaluate(label,'mt_header',[PBASE,OBASE,SBASE],
                list(change(self.regions,'owners',at,value)),False)

    def test_complete_plan_fields_and_unused_words(self):
        mutations=[('magic',0,0,'mt_plan'),('version',8,1,'mt_plan'),('direction',16,2,'mt_plan'),
          ('address',24,0,'mt_plan'),('count',32,4097,'mt_plan'),('prefix',40,33,'mt_plan'),
          ('segments',48,3,'mt_plan'),('generation',56,word(self.plan,56)+1,'mt_header'),
          ('page',64,0x40004000,'mt_plan'),('physical',72,self.frames[2],'mt_segment'),
          ('offset',80,1,'mt_plan'),('record-count',88,31,'mt_plan'),('stage-offset',96,1,'mt_plan'),
          ('owner-kind',104,0,'mt_segment'),('owner-index',112,6,'mt_segment'),
          ('pte',120,word(self.plan,120)|NX,'mt_segment')]
        mutations += [('unused-'+str(at),at,1,'mt_plan') for at in range(128,192,8)]
        for label,at,value,entry in mutations:
            args={'mt_plan':[PBASE],'mt_header':[PBASE,OBASE,SBASE],'mt_segment':[PBASE,OBASE,0]}[entry]
            with self.subTest(label=label):evaluate('full-plan-'+label,entry,args,
                list(change(self.regions,'plan',at,value)),False)

    def test_table_frames_are_never_data_candidates(self):
        for table in (6,7):
            p=bytearray(self.plan);put(p,72,self.frames[table]);put(p,120,self.frames[table]|5)
            row=evaluate('table-as-code-'+str(table),'mt_segment',[PBASE,OBASE,0],arrays(self.current,p),False)
            self.assertFalse(any(x['region'] in ('new-pd','new-pt') for x in row['observations']))
            o,_=ordinary.current(self.original,anon=True)
            p=bytearray(get_plan(o,ordinary.request(1,0x40200000,16)))
            put(p,72,self.frames[table]);put(p,120,self.frames[table]|NX|7)
            o=bytearray(o);put(o,8224,self.frames[table]);put(o,32768+4096*word(o,280),self.frames[table]|NX|7)
            row=evaluate('table-as-anon-'+str(table),'mt_segment',[PBASE,OBASE,0],arrays(o,p),False)
            self.assertFalse(any(x['region'] in ('new-pd','new-pt') for x in row['observations']))

    def test_actual_parent_bytes_and_identity_first(self):
        args=[PBASE,OBASE,SBASE,RBASE,word(self.current,280)]
        for label,region,at in [('pml4-low','static-tables',0),('pml4-high','static-tables',2048),
          ('pdpt-kernel','static-tables',4096),('pdpt-user','static-tables',4104),
          ('pd-initial','new-pd',0),('original-joint-shadow-empty-anon-parent','new-pd',8)]:
            with self.subTest(label=label):evaluate(label,'mt_parents',args,
                list(change(self.regions,region,at,0)),False)
        regions=self.regions
        for region,at in [('static-tables',0),('static-tables',2048),('static-tables',4096),
                          ('static-tables',4104),('new-pd',0),('new-pd',8)]:
            value=next(word(raw,at) for n,_,raw in regions if n==region)
            regions=list(change(regions,region,at,value|0x20))
        evaluate('parent-accessed-bits','mt_parents',args,regions,True)
        regions=list(change(self.regions,'static-tables',8192+8*(self.frames[6]>>21),0))
        row=evaluate('table-identity-refused-before-dereference','mt_parents',args,regions,False)
        self.assertFalse(any(x['region'] in ('new-pd','new-pt') for x in row['observations']))

    def test_permissions_and_leaf_ad_bits(self):
        p=self.plan
        for label,value in [('code-write',word(p,120)|2),('code-nx',word(p,120)|NX),
                            ('expected-ad',word(p,120)|0x60),('pte-large',word(p,120)|0x80)]:
            evaluate(label,'mt_segment',[PBASE,OBASE,0],list(change(self.regions,'plan',120,value)),False)
        evaluate('actual-leaf-ad','mt_segment',[PBASE,OBASE,0],
                 list(change(self.regions,'new-pt',0,word(p,120)|0x60)),True)
        evaluate('actual-code-writable','mt_segment',[PBASE,OBASE,0],
                 list(change(self.regions,'new-pt',0,word(p,120)|2)),False)
        o,_=ordinary.current(self.original,anon=True)
        p=bytearray(get_plan(o,ordinary.request(0,0x40200000,16)));pa=word(p,72)
        o=bytearray(o);put(o,32768+4096*word(o,280),pa|NX|5);put(p,120,pa|NX|5)
        regions=arrays(o,p);evaluate('anonymous-read-only','mt_segment',[PBASE,OBASE,0],regions,True)
        evaluate('anonymous-write-refused','mt_segment',[PBASE,OBASE,0],
                 list(change(regions,'plan',16,1)),False)

def main():
    global OUTPUT
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    OUTPUT=a.output.resolve();OUTPUT.mkdir(parents=True,exist_ok=False)
    ordinary.OUTPUT=OUTPUT/'planner-inputs';ordinary.OUTPUT.mkdir()
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CurrentMMTransferMetadata))
    sources=[author.SOURCE,author.ABI,Path(author.__file__),author.ORIGINAL,author.ORIGINAL_ABI,
      author.PLAN,author.OWNER,Path(__file__),Path(ordinary.__file__),ordinary.MODEL,
      ROOT/'src/disk_init_usercopy_plan.hepta',ROOT/'src/disk_init_anon_ownership.hepta',
      ROOT/'src/pmm_multi_arena.hepta',ROOT/'tools/author_disk_init_exec_joint_frames_v1.py',
      ROOT/'tools/author_disk_init_usercopy_plan.py',ROOT/'tools/author_disk_init_usercopy_transfer.py',
      ROOT/'tools/disk_init_resource_layout.py',
      ROOT/'tools/author_disk_init_current_mm_ownership_v1.py',
      ROOT/'tools/author_disk_init_current_mm_usercopy_plan_v1.py',
      ROOT/'tests/fixtures/runtime105-current-mm-owned-bytes-v1.bin.xz',
      ROOT/'tests/fixtures/runtime105-current-mm-owned-bytes-v1.json']
    report=dict(schema='heptakernel.current-mm-transfer-metadata-source.v1',
      status='PASS' if result.wasSuccessful() else 'FAIL',tests=result.testsRun,
      failures=len(result.failures),errors=len(result.errors),metadata_invocations=len(TRACE),
      ordinary_planner_invocations=len(ordinary.TRACE),
      metadata_instruction_max=max((r['instructions'] for r in TRACE),default=0),
      ordinary_instruction_max=max((r['instructions'] for r in ordinary.TRACE),default=0),
      instruction_limit_per_interpreter=20000000,observer_read_limit_per_interpreter=10000,
      metadata_allowed_functions=sorted(ALLOWED),forbidden_functions=list(FORBIDDEN),
      metadata_observer='bounded immutable Python byte arrays; av_load64 boundary only',
      page_table_arrays='synthetic derived byte arrays, not actual hardware observations',
      original_fixture_sha256=sha(CurrentMMTransferMetadata.original),
      source_inputs={str(p.relative_to(ROOT)):dict(bytes=len(p.read_bytes()),sha256=sha(p.read_bytes())) for p in sources},
      metadata_cases=[{k:v for k,v in r.items() if k not in ('observations','calls')} for r in TRACE],
      ordinary_planner_calls=ordinary.TRACE,privileged_entry_executions=0,
      generated_subject_executions=0,guest_executions=0,physical_memory_accesses=0,
      hardware_mode_simulated_as_pass=False,runtime_qualified=False,full_linux_acceptance='HOLD')
    (OUTPUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:report[k] for k in ('status','tests','metadata_invocations',
        'ordinary_planner_invocations','metadata_instruction_max','ordinary_instruction_max')}))
    return 0 if result.wasSuccessful() else 1

if __name__=='__main__':raise SystemExit(main())
