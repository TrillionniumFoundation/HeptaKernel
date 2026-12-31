#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run actual HIA bodies over owned bytes; no generated code or guest execution."""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, lzma, struct, sys, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_current_mm_ownership_v1 as owner
import author_disk_init_current_mm_usercopy_plan_v1 as planner
MODEL=ROOT/'tests/test_disk_init_exec_joint_frames_source_v1.py'
MODEL_SHA='08de68c3b52cf4bfa0e040634b815e7a667270c014b48c61037265bba43a4796'
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(MODEL.read_bytes())==MODEL_SHA
spec=importlib.util.spec_from_file_location('current_mm_model',MODEL)
model=importlib.util.module_from_spec(spec);sys.modules[spec.name]=model;spec.loader.exec_module(model)
MASK=(1<<64)-1;NX=1<<63
TRACE=[];OUTPUT=None
word=lambda b,a=0:struct.unpack_from('<Q',b,a)[0]
words=lambda *v:struct.pack('<'+'Q'*len(v),*v)
def put(b,a,v):struct.pack_into('<Q',b,a,v)

def metadata(rows,sets):
    bodies=[]
    for (base,pages),used in zip(rows,sets,strict=True):
        bits=bytearray((pages+7)//8)
        assert all(0<=i<pages for i in used)
        for i in used:bits[i//8]|=1<<(i%8)
        bodies.append(words(3552580688320940353,pages,base,0,pages-len(used),0,0,0)+bits)
    offsets=[32+8*len(rows)]
    for b in bodies:offsets.append(offsets[-1]+len(b))
    raw=words(int.from_bytes(b'HKMA0001','little'),1,len(rows),*offsets)+b''.join(bodies)
    assert len(raw)<=4096
    return raw+bytes(4096-len(raw))

def geometry(b):
    return [(word(b,word(b,24+8*i)+16),word(b,word(b,24+8*i)+8)) for i in range(word(b,16))]

def location(rows,pa):
    found=[(i,(pa-base)//4096) for i,(base,n) in enumerate(rows) if base<=pa<base+4096*n and pa%4096==0]
    assert len(found)==1
    return found[0]

def allocated(rows,frames):
    sets=[set() for _ in rows]
    for pa in frames:
        i,p=location(rows,pa);assert p not in sets[i];sets[i].add(p)
    return metadata(rows,sets)

def synthetic(rows=None):
    """Independent format fixture; not firmware or original machine evidence."""
    rows=rows or [(0xc01000,24)]
    pages=[base+4096*i for base,n in rows for i in range(n)];frames=pages[:6]
    pristine=metadata(rows,[set() for _ in rows]);used=word(pristine,24+8*len(rows));free=len(pages)
    pool=bytearray(12288)
    pool[:128]=words(int.from_bytes(b'HKPMM001','little'),1,0xc01000,0x4000000,
        used,len(rows),free,1,0,1,4096,2,0,0,0,0)
    pool[4352:4384]=words(2,0,0,0);pool[4384:4408]=words(0,free,MASK)
    pool[4416:4416+used]=pristine[:used]
    claim=bytearray(12288)
    claim[:128]=words(int.from_bytes(b'HKUSR001','little'),1,6,4096,used,len(rows),free,free-6,
        1,2,0xc01000,0x4000000,0x40002000,0x40000000,0x40004000,0x610000)
    claim[128:176]=words(*frames);claim[176:224]=words(*(location(rows,p)[0] for p in frames))
    claim[256:288]=words(2,0,0,0);claim[288:312]=words(0,free-6,MASK)
    claim[320:4416]=allocated(rows,frames);claim[8512:8768]=claim[:256]
    o=bytearray(65600)
    cfg=[int.from_bytes(b'HKVMC001','little'),1,0x100000,0x4d2000,0x41f000,0x420000,0x421000,
        0x423000,0x401000,40960,0x409000,0x40a000,0x40200000,64,0xc01000,0x4000000,
        0x40b000,12288,0x40e040,12288,4096,544,4096]
    o[:len(cfg)*8]=words(*cfg)
    o[256:384]=words(int.from_bytes(b'HKVMR001','little'),1,1,0,used,len(rows),0,free-6,0,0,0,0,0,0,0,0)
    o[4096:8192]=allocated(rows,frames)
    o[8192:8224]=words(int.from_bytes(b'HKVM0001','little'),1,1,64)
    o[40960:53248]=pool;o[53248:53312]=words(3,0x100000,0x4d2000,0x41f000,0,0,0,0x4c2000)
    o[53312:65600]=claim
    return bytes(o)

def current(original,phase=2,reuse_boot=False,anon=False):
    """Explicitly derived test bytes, not a live publication or allocator call."""
    o=bytearray(original);rows=geometry(o[4096:8192]);boot=[word(o,53440+8*i) for i in range(6)]
    assert not any(word(o,8224+8*i) for i in range(64))
    free=[base+4096*i for base,n in rows for i in range(n) if base+4096*i not in boot]
    frames=boot+free[:2] if reuse_boot else free[:8];assert len(set(frames))==8
    gen=word(o,8208)+1
    put(o,0,planner.CONFIG_MAGIC);put(o,56,frames[6])
    record=bytearray(512)
    record[:128]=words(owner.MAGIC,1,phase,4096,8,6,2,4,gen,
        word(o,32),word(o,40),word(o,48),frames[6],frames[7],0,0)
    record[128:192]=words(*frames);record[192:256]=words(*(location(rows,p)[0] for p in frames))
    o[10240:10752]=record;o[4096:8192]=allocated(rows,sorted(set((boot if phase==1 else [])+frames)))
    if phase==2:
        put(o,8208,gen);o[8224:8736]=bytes(512);o[32768:40960]=bytes(8192)
        o[256:384]=words(planner.PUBLICATION_MAGIC,1,gen,(gen-1)&1,word(o,40992),word(o,41000),
            0,word(o,41008)-8,0,59,0,0,gen-1,0,0,0)
    if anon:
        assert phase==2
        pa=next(base+4096*i for base,n in rows for i in range(n) if base+4096*i not in frames)
        o[4096:8192]=allocated(rows,frames+[pa]);put(o,8224,pa);gen+=1
        for at,v in [(8208,gen),(272,gen),(280,(gen-1)&1),(304,1),(312,word(o,41008)-9),
                     (320,0x40200000),(328,9),(336,0),(344,1),(352,gen-1)]:put(o,at,v)
        put(o,32768+4096*((gen-1)&1),pa|NX|7)
    return bytes(o),frames

def request(direction=0,address=0x40000000,count=32):
    return words(int.from_bytes(b'HKUCQ001','little'),1,direction,address,count,0,0,0)

class VM(model.SourceInterpreter):
    def __init__(self,source):super().__init__(source=source);self.entry_calls=[]
    def run(self,name,args):
        if name.startswith('native_disk_init_'):self.entry_calls.append(name)
        return super().run(name,args)

def invoke(source,export,inputs,writable,name):
    model.WRITE_CLOCK=0;vm=VM(source)
    roots=[model.root(b,'root'+str(i),w) for i,(b,w) in enumerate(zip(inputs,writable,strict=True))]
    status=vm.run(export,roots);after=[bytes(r.storage.data) for r in roots]
    assert not vm.provider_calls and all(not r.storage.loans for r in roots)
    for a,b,w in zip(inputs,after,writable,strict=True):
        if not w:assert a==b
    row=dict(name=name,export=export,status=status,instructions=vm.instructions,source_sha256=sha(source),
      entry_calls=vm.entry_calls,provider_calls=0,roots=[dict(bytes=len(a),writable=w,before_sha256=sha(a),
      after_sha256=sha(b),reads=r.storage.reads,writes=r.storage.writes)
      for a,b,w,r in zip(inputs,after,writable,roots,strict=True)])
    TRACE.append(row)
    if OUTPUT:
        p=OUTPUT/('case-'+str(len(TRACE)).zfill(3));p.mkdir()
        for i,(a,b) in enumerate(zip(inputs,after,strict=True)):
            (p/('root'+str(i)+'.before')).write_bytes(a);(p/('root'+str(i)+'.after')).write_bytes(b)
        (p/'trace.json').write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
    return status,after,roots,row

def invoke_owner(o,name):
    return invoke(owner.SOURCE.read_bytes(),owner.EXPORT,[o[40960:53248],o[53312:65600],o[4096:12288]],
                  [False]*3,name)

def invoke_plan(o,q,name,legacy=False,output_bytes=192):
    raw=(ROOT/'src/disk_init_usercopy_plan.hepta').read_bytes() if legacy else planner.SOURCE.read_bytes()
    raw+=(ROOT/'src/disk_init_anon_ownership.hepta').read_bytes()
    if not legacy:raw+=owner.SOURCE.read_bytes()
    return invoke(raw,planner.OLD_EXPORT if legacy else planner.EXPORT,[q,o,bytes([0xa5])*output_bytes],
                  [False,False,True],name)

class CurrentMM(unittest.TestCase):
    def test_sources_and_full_legacy_inverse(self):
        for a in (owner,planner):
            raw,abi=a.compose();self.assertEqual(raw,a.SOURCE.read_bytes())
            self.assertEqual(abi,json.loads(a.ABI.read_bytes()));self.assertTrue(abi['original']['full_inverse_equal'])
            self.assertEqual(sha(a.ORIGINAL.read_bytes()),a.ORIGINAL_SHA)

    def test_complete_legacy_dispatch_plans(self):
        o=synthetic()
        for i,q in enumerate([request(),request(1),request(0,0x40001000,32),request(1,0x40004ff0,32),
            request(0,MASK,0),request(0,0,1),request(0,0x40000000,4097),request()[:-1]]):
            with self.subTest(i=i):
                a=invoke_plan(o,q,'legacy-original-'+str(i),True);b=invoke_plan(o,q,'legacy-versioned-'+str(i))
                self.assertEqual((a[0],a[1]),(b[0],b[1]));self.assertEqual(a[2][2].storage.writes,b[2][2].storage.writes)
                self.assertNotIn(owner.EXPORT,b[3]['entry_calls'])

    def test_both_phases_multi_arena_retired_and_reused_boot_six(self):
        for label,o in [('one-arena',synthetic()),('two-arenas',synthetic([(0xc01000,8),(0x1000000,16)]))]:
            for phase in (1,2):
                x,_=current(o,phase);r=invoke_owner(x,label+'-phase'+str(phase));self.assertEqual(r[0],0)
                self.assertTrue(all(not v.storage.writes for v in r[2]))
        o,_=current(synthetic(),reuse_boot=True)
        self.assertEqual(invoke_owner(o,'committed-reuses-historical-six')[0],0)
        self.assertEqual(invoke_plan(o,request(),'plan-reuses-historical-six')[0],0)
        o,_=current(synthetic(),phase=1,reuse_boot=True)
        self.owner_refusal(o,'pending-cannot-overlap-bootstrap',MASK-4)

    def test_all_six_current_pages_exclude_pd_pt(self):
        o,frames=current(synthetic())
        for direction,address,index in [(0,0x40002000,0),(0,0x40000000,1),(1,0x40004000,2),
                                       (1,0x40005000,3),(1,0x40006000,4),(1,0x40007000,5)]:
            with self.subTest(index=index):
                r=invoke_plan(o,request(direction,address,32),'current-frame-'+str(index));self.assertEqual(r[0],0)
                p=r[1][2];self.assertEqual(p[:8],b'HKUCP002');self.assertEqual(word(p,8),2)
                self.assertEqual(word(p,40),32);self.assertEqual(word(p,48),1);self.assertEqual(word(p,72),frames[index])
                self.assertEqual(word(p,104),2);self.assertEqual(word(p,112),index)
                self.assertIn(owner.EXPORT,r[3]['entry_calls']);self.assertNotIn('native_disk_init_anon_ownership',r[3]['entry_calls'])
                self.assertNotIn(word(p,72),frames[6:])
                self.assertEqual([x[0] for x in r[2][2].storage.writes[-8:]],list(range(8)))
        for i in (6,7):
            self.plan_refusal(o,'table-physical-address-as-user-'+str(i),MASK-13,request(0,frames[i],32))
        b=bytearray(o);put(b,10384,frames[6])
        self.plan_refusal(bytes(b),'table-frame-duplicated-as-data')

    def test_permissions_guards_prefix_and_zero(self):
        o,frames=current(synthetic())
        cases=[('code-write',request(1),0,0),('guard',request(0,0x40001000,32),0,0),
            ('code-to-guard',request(0,0x40000ff0,32),16,1),('two-data-pages',request(1,0x40004ff0,32),32,2),
            ('last-user-page',request(1,0x40007ff0,32),16,1),('zero-invalid-address',request(1,MASK,0),0,0)]
        for name,q,prefix,n in cases:
            with self.subTest(name=name):
                r=invoke_plan(o,q,name);self.assertEqual(r[0],0);p=r[1][2]
                self.assertEqual(word(p,40),prefix);self.assertEqual(word(p,48),n)
                if n==2:self.assertEqual(word(p,136),frames[3]);self.assertEqual(word(p,176),3)

    def test_anonymous_book_table_and_overlap(self):
        o,_=current(synthetic(),anon=True);r=invoke_plan(o,request(1,0x40200000,32),'anonymous-current')
        self.assertEqual(r[0],0);self.assertEqual(word(r[1][2],104),1);self.assertEqual(word(r[1][2],112),0)
        self.assertEqual(word(r[1][2],72),word(o,8224))
        at=32768+4096*word(o,280);b=bytearray(o);put(b,at,word(b,at)|0x60)
        self.assertEqual(invoke_plan(bytes(b),request(0,0x40200000,32),'anonymous-accessed-dirty')[0],0)
        b=bytearray(o);put(b,at,0);self.plan_refusal(bytes(b),'anonymous-table-mismatch')
        b=bytearray(o);put(b,8224,word(o,10368));self.owner_refusal(bytes(b),'anonymous-overlaps-current',MASK-4)

    def owner_refusal(self,o,name,status):
        r=invoke_owner(o,name);self.assertEqual(r[0],status);self.assertTrue(all(not v.storage.writes for v in r[2]))

    def plan_refusal(self,o,name,status=MASK-4,packet=None):
        r=invoke_plan(o,request() if packet is None else packet,name);self.assertEqual(r[0],status)
        self.assertEqual(r[1][2],bytes([0xa5])*192);self.assertFalse(r[2][2].storage.writes)

    def test_record_exact_set_and_bit_refusals(self):
        o,frames=current(synthetic());rows=geometry(o[4096:8192])
        mutations=[('record-magic',10240,0,MASK-21),('record-version',10248,2,MASK-21),
          ('unsupported-phase',10256,3,MASK-21),('page-size',10264,8192,MASK-21),
          ('frame-count',10272,6,MASK-21),('purpose',10296,3,MASK-21),('reset-generation',10304,1,MASK-21),
          ('future-generation',10304,3,MASK-21),('reserved',10352,1,MASK-21),('tail',10496,1,MASK-21),
          ('unmapped-frame',10368,0x3fff000,MASK-4),('arena-index',10432,1,MASK-4),
          ('duplicate-frame',10376,frames[0],MASK-4)]
        for name,at,value,status in mutations:
            with self.subTest(name=name):
                b=bytearray(o);put(b,at,value);self.owner_refusal(bytes(b),name,status)
        extra=next(0xc01000+4096*i for i in range(24) if 0xc01000+4096*i not in frames)
        b=bytearray(o);b[4096:8192]=allocated(rows,frames+[extra]);self.owner_refusal(bytes(b),'extra-unlisted-allocated',MASK-4)
        b=bytearray(o);b[4096:8192]=allocated(rows,frames[:-1]);self.owner_refusal(bytes(b),'missing-table-bit',MASK-4)

    def test_pending_stale_crossed_root_and_bad_shape_refusals(self):
        o,_=current(synthetic());pending,_=current(synthetic(),phase=1);self.plan_refusal(pending,'planner-refuses-pending')
        for name,at,value in [('stale-generation',272,1),('crossed-user-pd',56,word(o,10424)),
          ('config-version',8,2),('publication-magic',256,0),('exec-history',344,1),('free-count',312,word(o,312)-1)]:
            b=bytearray(o);put(b,at,value);self.plan_refusal(bytes(b),name)
        b=bytearray(o)
        for at in (10312,10320,10328):put(b,at,word(b,at)+4096)
        self.assertEqual(invoke_owner(bytes(b),'independent-aligned-roots')[0],0)
        self.plan_refusal(bytes(b),'planner-binds-configured-roots')
        self.plan_refusal(o,'short-request',MASK-21,request()[:-1]);self.plan_refusal(o[:-1],'short-owner',MASK-21)
        self.plan_refusal(o,'outside-user-window',MASK-13,request(0,0x40008000,1))
        r=invoke_plan(o,request(),'short-plan',output_bytes=191)
        self.assertEqual(r[0],MASK-21);self.assertFalse(r[2][2].storage.writes)

    def test_saved_original_and_explicit_derivations(self):
        meta=json.loads((ROOT/'tests/fixtures/runtime105-current-mm-owned-bytes-v1.json').read_bytes())
        compressed=(ROOT/'tests/fixtures/runtime105-current-mm-owned-bytes-v1.bin.xz').read_bytes()
        self.assertEqual(sha(compressed),meta['window']['compressed_sha256']);original=lzma.decompress(compressed)
        self.assertEqual(sha(original),meta['window']['sha256']);self.assertEqual(len(original),65600)
        self.assertEqual(meta['github_run'],52949703838);self.assertEqual(meta['artifact_id'],18326623437)
        a=invoke_plan(original,request(),'saved-original-legacy',True)
        b=invoke_plan(original,request(),'saved-original-versioned-legacy')
        self.assertEqual(a[0],0);self.assertEqual((a[0],a[1]),(b[0],b[1]))
        self.assertEqual(a[2][2].storage.writes,b[2][2].storage.writes)
        for phase in (1,2):
            o,frames=current(original,phase);self.assertEqual(invoke_owner(o,'saved-derived-phase'+str(phase))[0],0)
            if phase==2:
                r=invoke_plan(o,request(1,0x40004ff0,32),'saved-derived-current-two-page')
                self.assertEqual(r[0],0);self.assertEqual(word(r[1][2],40),32)
                self.assertEqual(word(r[1][2],72),frames[2]);self.assertEqual(word(r[1][2],136),frames[3])
                self.assertIn(owner.EXPORT,r[3]['entry_calls'])

def main():
    global OUTPUT
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();OUTPUT=a.output;OUTPUT.mkdir(parents=True,exist_ok=False)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CurrentMM))
    report=dict(schema='heptakernel.current-mm-owned-byte-source-checks.v1',
        status='OWNED_BYTES_SOURCE_PASS' if result.wasSuccessful() else 'OWNED_BYTES_SOURCE_FAIL',
        tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),
        interpreter_sha256=MODEL_SHA,instruction_limit=20000000,invocations=len(TRACE),
        maximum_observed_instructions=max((r['instructions'] for r in TRACE),default=0),
        native_subject_calls=0,guest_executions=0,compiler_invocations=0,
        physical_access=False,qualification='HOLD',traces=TRACE,
        failures_text=[(str(t),tb) for t,tb in result.failures],errors_text=[(str(t),tb) for t,tb in result.errors])
    (OUTPUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('traces','failures_text','errors_text')},sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)

if __name__=='__main__':main()
