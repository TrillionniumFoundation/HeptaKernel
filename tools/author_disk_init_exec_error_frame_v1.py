#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author explicit post-admit/pre-handoff error preparation and errno publication."""
from pathlib import Path
import argparse,hashlib,json,re
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/disk_init_exec_error_frame_v1.hepta"
ABI=ROOT/"compatibility/disk-init-exec-error-frame-v1-abi.json"
PREPARE="native_disk_init_exec_error_prepare_v1"
PUBLISH="native_disk_init_exec_error_publish_v1"
BOUND="native_disk_init_exec_joint_bound_context_v1"
OWNER_ABORT="native_disk_init_exec_joint_abort_v1"
FRAME="vfs_exec_return_frame"
BASE=98368
SIZE=576
REQUEST=BASE+64
SAVED=BASE+80
BEFORE=BASE+208
AFTER=BASE+368
ORIGINAL_RAW=132096+390080
MAGIC=int.from_bytes(b"HKXEF001","little")
LEASE_MAGIC=int.from_bytes(b"HKXJS001","little")
REPORT_MAGIC=int.from_bytes(b"HKXTC001","little")
MIN_ERRNO=(1<<64)-4095
PINS={
 "src/disk_init_exec_joint_path_admit_v1.hepta":"2d05d7785ddc9bca67b85cb18aacd2c8425191e7a801d8341430d248c650ef7f",
 "src/disk_init_exec_joint_frames_v1.hepta":"eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5",
 "src/disk_init_exec_joint_bound_context_v1.hepta":"a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f",
 "src/disk_init_exec_commit_frame_v1.hepta":"d0c1084a0a2fd45aca927b343bc65cf1ababadfe954c180cfe4c290e8ad760ec",
 "src/disk_init_usercopy_frame.hepta":"d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e"}
sha=lambda b:hashlib.sha256(b).hexdigest()
class F:
    def __init__(self,name,args,result="u64",effects="read,write,trap"):
        self.lines=[f"fn {name}({args}) -> ({result}) effects({effects}) entry(start)",f"block start({args})"];self.count=0
    def emit(self,s):self.lines.append(s)
    def v(self,kind,expression):
        self.count+=1;n=f"xef_v{self.count}";self.emit(f"  {n}:{kind} = {expression}");return n
    def c(self,value,kind="u64"):return self.v(kind,"const() "+json.dumps({"value":value},separators=(",",":")))
    def op(self,kind,name,*args):return self.v(kind,name+"("+",".join(args)+")")
    def call(self,kind,name,*args):return self.v(kind,"call("+",".join(args)+") "+json.dumps({"function":name},separators=(",",":")))
    def eq(self,a,b):return self.op("bool","compare.eq",a,b)
    def all(self,tests):
        result=self.c(True,"bool")
        for test in tests:result=self.op("bool","bool.and",result,test)
        return result
    def rd(self,p,at,mutable=True):return self.call("u64","xef_mread" if mutable else "xef_read",p,self.c(at,"usize"))
    def put(self,p,at,value):return self.call("u32","xef_write",p,self.c(at,"usize"),value)
    def loan(self,p,at,size,mutable=False):
        return self.op("mutbuf" if mutable else "readbuf","borrow.mut_range" if mutable else "borrow.read_range",p,self.c(at,"usize"),self.c(size,"usize"))
    def endloan(self,*views):
        for v in views:self.emit(f"  _ = loan.end({v})")
    def fill(self,p,at,size):
        a,n,z=self.c(at,"usize"),self.c(size,"usize"),self.c(0,"u8");self.emit(f"  _ = buffer.fill_range({p},{a},{n},{z})")
    def move(self,p,src,dst,size):
        r=self.loan(p,src,size);w=self.loan(p,dst,size,True);self.call("u32","xef_copy",r,w);self.endloan(w,r)
    def equal(self,p,at,q,bt,size):
        a=self.loan(p,at,size);b=self.loan(q,bt,size);same=self.call("bool","xef_equal",a,b);self.endloan(b,a);return same
    def zeros(self,p,at,size):
        r=self.loan(p,at,size);okay=self.call("bool","xef_zero",r);self.endloan(r);return okay
    def block(self,name,args=""):self.emit(f"block {name}({args})")
    def ret(self,value):self.emit(f"  ret({value})")
    def error(self,name,code):self.block(name);self.ret(self.c(code%(1<<64)))
    def text(self):return "\n".join(self.lines+["end"])+"\n"
def extract(source,name):
    m=re.search(r"^fn "+re.escape(name)+r"\([\s\S]*?^end$",source,re.M)
    assert m,name
    return m[0]
def renamed(block,names):
    source=block
    for before,after in sorted(names.items(),key=lambda x:-len(x[0])):
        source=re.sub(r"\b"+re.escape(before)+r"\b",after,source)
    inverse=source
    for before,after in sorted(names.items(),key=lambda x:-len(x[1])):
        inverse=re.sub(r"\b"+re.escape(after)+r"\b",before,inverse)
    assert inverse==block
    return source
def compose():
    original={}
    for path,pin in PINS.items():
        raw=(ROOT/path).read_bytes();assert sha(raw)==pin,path;original[path]=raw.decode()
    output=["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports("+PREPARE+","+PUBLISH+")",
        "import "+BOUND+"(u64,readbuf,readbuf) -> (u64) effects(read,trap)",
        "import "+OWNER_ABORT+"(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)",
        "import "+FRAME+"(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)"]
    def add(f):output.append(f.text().rstrip())
    f=F(PREPARE,"admit_status:u64,errno:u64,context:mutbuf,work:mutbuf")
    okay=f.eq("admit_status",f.c(0));f.emit(f"  branch {okay} request(admit_status,errno,context,work) forward(admit_status)")
    f.block("request","a:u64,e:u64,c:mutbuf,w:mutbuf")
    iszero=f.eq("e",f.c(0));f.emit(f"  branch {iszero} invalid() errno_range(a,e,c,w)")
    f.block("errno_range","ea:u64,ee:u64,ec:mutbuf,ew:mutbuf")
    okay=f.op("bool","compare.ge","ee",f.c(MIN_ERRNO));f.emit(f"  branch {okay} shape(ea,ee,ec,ew) forward(ee)")
    f.block("shape","sa:u64,se:u64,sc:mutbuf,sw:mutbuf")
    okay=f.all([f.eq(f.op("usize","buffer.len",p),f.c(n,"usize")) for p,n in [("sc",122880),("sw",522800)]])
    f.emit(f"  branch {okay} phase(sa,se,sc,sw) invalid()")
    f.block("phase","pa:u64,pe:u64,pc:mutbuf,pw:mutbuf")
    okay=f.all([f.eq(f.rd("pw",0),f.c(LEASE_MAGIC)),f.eq(f.rd("pw",96),f.c(1)),
                f.eq(f.rd("pw",123040),f.c(0)),f.eq(f.rd("pw",131912),f.c(0)),f.zeros("pw",BASE,64)])
    f.emit(f"  branch {okay} bound(pa,pe,pc,pw) busy()")
    f.block("bound","ba:u64,be:u64,bc:mutbuf,bw:mutbuf")
    cr=f.op("readbuf","borrow.read","bc");wr=f.op("readbuf","borrow.read","bw")
    status=f.call("u64",BOUND,"ba",cr,wr);f.endloan(wr,cr)
    okay=f.eq(status,f.c(0));f.emit(f"  branch {okay} build(be,bc,bw) forward({status})")
    f.block("build","fe:u64,fc:mutbuf,fw:mutbuf")
    f.fill("fw",BASE,SIZE);status=f.call("u64","xef_build_frame","fw","fe")
    okay=f.eq(status,f.c(0));f.emit(f"  branch {okay} abort(fe,fc,fw) clean(fw,{status})")
    f.block("abort","ae:u64,ac:mutbuf,aw:mutbuf")
    status=f.call("u64","xef_abort","ac","aw")
    okay=f.eq(status,f.c(0));f.emit(f"  branch {okay} verify(ae,ac,aw) clean(aw,{status})")
    f.block("verify","ve:u64,vc:mutbuf,vw:mutbuf")
    restored=f.equal("vc",4096,"vw",12288,4096);retired=f.call("bool","xef_retired","vw")
    okay=f.all([restored,retired]);f.emit(f"  branch {okay} ready(ve,vw) inconsistent(vw)")
    f.block("ready","re:u64,rw:mutbuf")
    f.fill("rw",REQUEST,144)
    for at,value in [(8,1),(24,0),(32,0),(40,0),(48,SIZE),(56,1)]:f.put("rw",BASE+at,f.c(value))
    f.put("rw",BASE+16,"re");f.put("rw",BASE,f.c(MAGIC));f.ret(f.c(0))
    f.block("inconsistent","iw:mutbuf");code=f.c((1<<64)-5);f.emit(f"  jump clean(iw,{code})")
    f.block("clean","cw:mutbuf,code:u64");f.fill("cw",BASE,SIZE);f.ret("code")
    f.block("forward","status:u64");f.ret("status")
    f.error("invalid",-22);f.error("busy",-16);add(f)
    f=F(PUBLISH,"prepare_status:u64,work:mutbuf,raw:mutbuf")
    okay=f.eq("prepare_status",f.c(0));f.emit(f"  branch {okay} shape(work,raw) diagnostic(prepare_status)")
    f.block("diagnostic","status:u64")
    collision=f.eq("status",f.c(16));f.emit(f"  branch {collision} protocol() forward(status)")
    f.block("shape","sw:mutbuf,sr:mutbuf")
    okay=f.all([f.eq(f.op("usize","buffer.len",p),f.c(n,"usize")) for p,n in [("sw",522800),("sr",160)]])
    f.emit(f"  branch {okay} phase(sw,sr) invalid()")
    f.block("phase","pw:mutbuf,pr:mutbuf")
    retired=f.call("bool","xef_retired","pw");header=f.call("bool","xef_header","pw")
    okay=f.all([retired,header]);f.emit(f"  branch {okay} match(pw,pr) busy()")
    f.block("match","mw:mutbuf,mr:mutbuf")
    same_raw=f.equal("mw",BEFORE,"mr",0,160)
    same_snapshot=f.equal("mw",BEFORE,"mw",ORIGINAL_RAW,160)
    error=f.rd("mw",BASE+16);a=f.loan("mw",BEFORE,160);b=f.loan("mw",AFTER,160)
    same_frame=f.call("bool","xef_error_frame",a,b,error);f.endloan(b,a)
    okay=f.all([same_raw,same_snapshot,same_frame]);f.emit(f"  branch {okay} publish(mw,mr,{error}) stale()")
    f.block("publish","ow:mutbuf,orr:mutbuf,errno:u64")
    # Consume the unique current candidate before the eight-byte RAX publication.
    f.put("ow",BASE,f.c(0));f.put("orr",112,"errno");f.fill("ow",BASE,SIZE);f.ret(f.c(0))
    f.block("forward","forwarded:u64");f.ret("forwarded")
    f.error("protocol",-71);f.error("invalid",-22);f.error("busy",-16);f.error("stale",-11);add(f)
    f=F("xef_build_frame","work:mutbuf,errno:u64")
    f.move("work",ORIGINAL_RAW,BEFORE,160);f.move("work",ORIGINAL_RAW,AFTER,160)
    q=f.loan("work",REQUEST,16);s=f.loan("work",SAVED,128,True);r=f.loan("work",AFTER,160,True)
    code=f.call("u32","xef_capture",q,s,r);f.endloan(r,s,q)
    wide=f.v("u64",f'int.cast({code}) '+ '{"mode":"wrap"}');okay=f.eq(wide,f.c(0))
    f.emit(f"  branch {okay} request(work,errno) forward({wide})")
    f.block("request","qw:mutbuf,qe:u64")
    f.put("qw",REQUEST,"qe");f.put("qw",REQUEST+8,f.rd("qw",BEFORE+144))
    q=f.loan("qw",REQUEST,16);s=f.loan("qw",SAVED,128,True);r=f.loan("qw",AFTER,160,True)
    code=f.call("u32",FRAME,q,s,r);f.endloan(r,s,q)
    wide=f.v("u64",f'int.cast({code}) '+ '{"mode":"wrap"}');okay=f.eq(wide,f.c(0))
    f.emit(f"  branch {okay} validate(qw,qe) forward({wide})")
    f.block("validate","vw:mutbuf,ve:u64")
    a=f.loan("vw",BEFORE,160);b=f.loan("vw",AFTER,160)
    okay=f.call("bool","xef_error_frame",a,b,"ve");f.endloan(b,a)
    f.emit(f"  branch {okay} success() inconsistent()")
    f.block("success");f.ret(f.c(0))
    f.block("forward","status:u64");f.ret("status")
    f.error("inconsistent",-5);add(f)
    f=F("xef_retired","work:mutbuf","bool","read,trap")
    tests=[f.zeros("work",0,256)]
    for at,value in [(123040,0),(131912,0),(20480,0),(132096,0),(65536,REPORT_MAGIC),(65544,1),(65552,8),
                     (65560,(1<<64)-1),(65568,(1<<64)-1),(65576,(1<<64)-1),(65584,0),(65592,0)]:
        tests.append(f.eq(f.rd("work",at),f.c(value)))
    f.ret(f.all(tests));add(f)
    f=F("xef_header","work:mutbuf","bool","read,trap")
    tests=[]
    for at,value in [(0,MAGIC),(8,1),(24,0),(32,0),(40,0),(48,SIZE),(56,1)]:
        tests.append(f.eq(f.rd("work",BASE+at),f.c(value)))
    tests.append(f.op("bool","compare.ge",f.rd("work",BASE+16),f.c(MIN_ERRNO)))
    tests.extend([f.zeros("work",REQUEST,144),f.zeros("work",BASE+528,48)])
    f.ret(f.all(tests));add(f)
    f=F("xef_copy","source:readbuf,dest:mutbuf","u32")
    z=f.c(0,"usize");f.emit(f"  jump loop(source,dest,{z})")
    f.block("loop","ls:readbuf,ld:mutbuf,li:usize")
    n=f.op("usize","buffer.len","ls");more=f.op("bool","compare.lt","li",n);f.emit(f"  branch {more} byte(ls,ld,li) done()")
    f.block("byte","bs:readbuf,bd:mutbuf,bi:usize")
    value=f.op("u8","buffer.load","bs","bi");f.emit(f"  _ = buffer.store(bd,bi,{value})")
    ni=f.op("usize","int.add.wrap","bi",f.c(1,"usize"));f.emit(f"  jump loop(bs,bd,{ni})")
    f.block("done");f.ret(f.c(0,"u32"));add(f)
    f=F("xef_equal","a:readbuf,b:readbuf","bool","read,trap")
    same=f.eq(f.op("usize","buffer.len","a"),f.op("usize","buffer.len","b"));z=f.c(0,"usize")
    f.emit(f"  branch {same} loop(a,b,{z}) no()")
    f.block("loop","la:readbuf,lb:readbuf,li:usize")
    more=f.op("bool","compare.lt","li",f.op("usize","buffer.len","la"));f.emit(f"  branch {more} byte(la,lb,li) yes()")
    f.block("byte","ba:readbuf,bb:readbuf,bi:usize")
    same=f.eq(f.op("u8","buffer.load","ba","bi"),f.op("u8","buffer.load","bb","bi"))
    ni=f.op("usize","int.add.wrap","bi",f.c(1,"usize"));f.emit(f"  branch {same} loop(ba,bb,{ni}) no()")
    f.block("yes");f.ret(f.c(True,"bool"));f.block("no");f.ret(f.c(False,"bool"));add(f)
    f=F("xef_zero","a:readbuf","bool","read,trap")
    z=f.c(0,"usize");f.emit(f"  jump loop(a,{z})")
    f.block("loop","la:readbuf,li:usize")
    more=f.op("bool","compare.lt","li",f.op("usize","buffer.len","la"));f.emit(f"  branch {more} byte(la,li) yes()")
    f.block("byte","ba:readbuf,bi:usize")
    zero=f.eq(f.op("u8","buffer.load","ba","bi"),f.c(0,"u8"))
    ni=f.op("usize","int.add.wrap","bi",f.c(1,"usize"));f.emit(f"  branch {zero} loop(ba,{ni}) no()")
    f.block("yes");f.ret(f.c(True,"bool"));f.block("no");f.ret(f.c(False,"bool"));add(f)
    f=F("xef_error_frame","before:readbuf,after:readbuf,errno:u64","bool","read,trap")
    shape=f.all([f.eq(f.op("usize","buffer.len",p),f.c(160,"usize")) for p in ["before","after"]])
    f.emit(f"  branch {shape} result(before,after,errno) no()")
    f.block("result","ra:readbuf,rb:readbuf,re:u64")
    good=f.eq(f.rd("rb",112,False),"re");z=f.c(0,"usize");f.emit(f"  branch {good} loop(ra,rb,{z}) no()")
    f.block("loop","la:readbuf,lb:readbuf,li:usize")
    more=f.op("bool","compare.lt","li",f.c(160,"usize"));f.emit(f"  branch {more} byte(la,lb,li) yes()")
    f.block("byte","ba:readbuf,bb:readbuf,bi:usize")
    low=f.op("bool","compare.ge","bi",f.c(112,"usize"));high=f.op("bool","compare.lt","bi",f.c(120,"usize"))
    skip=f.op("bool","bool.and",low,high);f.emit(f"  branch {skip} advance(ba,bb,bi) compare(ba,bb,bi)")
    f.block("compare","ca:readbuf,cb:readbuf,ci:usize")
    same=f.eq(f.op("u8","buffer.load","ca","ci"),f.op("u8","buffer.load","cb","ci"))
    f.emit(f"  branch {same} advance(ca,cb,ci) no()")
    f.block("advance","aa:readbuf,ab:readbuf,ai:usize")
    ni=f.op("usize","int.add.wrap","ai",f.c(1,"usize"));f.emit(f"  jump loop(aa,ab,{ni})")
    f.block("yes");f.ret(f.c(True,"bool"));f.block("no");f.ret(f.c(False,"bool"));add(f)
    inverse=[]
    groups=[
      ("src/disk_init_exec_joint_path_admit_v1.hepta",{
        "native_disk_init_exec_joint_path_admit_abort_v1":"xef_abort",
        "ejr_report_reset":"xef_abort_report_reset","ejr_status":"xef_abort_status",
        "ejr_finish":"xef_abort_finish","ejr_epp_epc_owned_put":"xef_abort_put"}),
      ("src/disk_init_usercopy_frame.hepta",{
        "uc_frame_adapter":"xef_capture","uc_frame_read_req":"xef_capture_read_req",
        "uc_frame_read_frame":"xef_capture_read_frame","uc_frame_write_word":"xef_capture_write_word"}),
      ("src/disk_init_exec_commit_frame_v1.hepta",{
        "er_read_req":"xef_read","er_read_frame":"xef_mread","er_write_word":"xef_write"})]
    for path,mapping in groups:
        for old,new in mapping.items():
            body=extract(original[path],old);derived=renamed(body,mapping);output.append(derived)
            inverse.append(dict(source=path,original=old,private=new,original_bytes=len(body.encode()),
                original_sha256=sha(body.encode()),private_sha256=sha(derived.encode()),complete_inverse_equal=True))
    source=("\n".join(output)+"\n").encode()
    # Structural readback complements, but never replaces, the original front end.
    functions={}
    for match in re.finditer(r"^fn (\w+)\([\s\S]*?^end$",source.decode(),re.M):
        text=match[0];name=match[1];assert name not in functions
        heads=re.findall(r"^block (\w+)\(([^)]*)\)$",text,re.M)
        assert len({h[0] for h in heads})==len(heads),name
        blocks={n:[] if not a else a.split(",") for n,a in heads}
        reached={"start"};edges={n:[] for n in blocks};current=None
        for line in text.splitlines():
            m=re.match(r"block (\w+)\(",line)
            if m:current=m[1]
            if line.strip().startswith("jump "):
                targets=re.findall(r"(\w+)\(([^)]*)\)",line)
            elif line.strip().startswith("branch "):
                targets=re.findall(r"(\w+)\(([^)]*)\)",line)
            else:continue
            for target,args in targets:
                assert target in blocks,(name,target)
                assert (0 if not args else len(args.split(",")))==len(blocks[target]),(name,target,args)
                edges[current].append(target)
        todo=["start"]
        while todo:
            for target in edges[todo.pop()]:
                if target not in reached:reached.add(target);todo.append(target)
        assert reached==set(blocks),(name,set(blocks)-reached)
        functions[name]=dict(blocks=len(blocks),all_blocks_reachable=True)
    calls=set(re.findall(r'"function":"([^"]+)"',source.decode()))
    assert calls<=set(functions)|{BOUND,OWNER_ABORT,FRAME},calls-set(functions)
    assert {BOUND,OWNER_ABORT,FRAME}<=calls
    contract=dict(schema="heptakernel.disk-init-exec-error-frame.v1",source=str(SOURCE.relative_to(ROOT)),
        source_sha256=sha(source),source_bytes=len(source),profile="hepta.hia.program.disjoint.v1",
        exports=[
          dict(name=PREPARE,parameters=["u64","u64","mutbuf","mutbuf"],register_words=6,result="u64",effects=["read","write","trap"]),
          dict(name=PUBLISH,parameters=["u64","mutbuf","mutbuf"],register_words=5,result="u64",effects=["read","write","trap"])],
        imports=[dict(name=BOUND,register_words=5,result="u64"),dict(name=OWNER_ABORT,register_words=6,result="u64"),dict(name=FRAME,register_words=6,result="u32")],
        roots=dict(context=122880,workspace=522800,raw=160),
        regions=dict(error_scratch=[BASE,BASE+SIZE],pending_candidate_and_staging=[65600,81984],
                     terminal_table_bundle=[81984,98368],capture_ready_offsets=[123040,131912],
                     packet_before_raw=[ORIGINAL_RAW,ORIGINAL_RAW+160],request=[REQUEST,REQUEST+16],
                     saved_temporary=[SAVED,SAVED+128],before=[BEFORE,BEFORE+160],after=[AFTER,AFTER+160]),
        record=dict(magic="HKXEF001",version=1,header_bytes=64,errno_offset=16,phase_offset=56,ready_phase=1,
                    all_temporary_bytes_zero_before_ready=True,ready_written_last=True,ready_cleared_before_raw_publication=True),
        status_contract=dict(admit_status="Current actual successful joint admit return, never a cached report value.",
            errno="Separately supplied current canonical negative errno (-4095 through -1) as u64.",
            prepare_zero="Private candidate constructed and original abort completed; not bridge completion.",
            publish_zero="Eight actual raw.RAX bytes delivered after complete old-frame comparison; bridge-normal completion.",
            noncanonical_nonzero_errno="Returned unchanged before root access; no implicit cleanup or errno delivery.",
            zero_errno_refusal=-22,publish_reserved_prepare_result16=-71,
            original_abort_positive_result_normalization=-5,
            frame_provider_failures="Original u32 structural status widened without truncation; private-stage failure, not user errno.",
            every_nonzero_prepare_status_skips_publication=True),
        prepare_order=["full current admit/errno scalar checks","exact extents","unique lease phase1 and revoked capture READY",
          "original full bound gate","private complete original capture and frame writer","exact candidate differs only in raw.RAX",
          "exact original abort-wrapper private closure","full PMM before readback and original report/lease revocation",
          "clear private temporaries","READY last"],
        publish_order=["full current prepare status; exact16 is protocol refusal","exact extents",
          "empty complete authoritative lease and exact revoked report/READY","complete candidate header and zero padding",
          "raw160 equals private before and original packet-before","complete after160 differs only at RAX",
          "consume READY","write only raw[112:120]","clear full private scratch","return bridge-normal zero"],
        scope="Only error after a successful current joint admit and before lease handoff or any hardware publication.",
        caller_preconditions=[
          "Context, work and raw are stable authenticated disjoint resident roots under one exclusive nonreentrant BSP interval.",
          "The same unique authoritative workspace allocation is passed through admit, prepare and publish; a byte copy or saved status is not authority.",
          "No CPU or DMA mapping of new frames exists before original abort; terminal handoff must precede any hardware install.",
          "The actual current prepare return is passed to publish; prepare zero itself is never dispatched to callback finish.",
          "Any nonzero private-stage result is a diagnostic/refusal, not a completed user errno or process-exit action.",
          "The original packet and before frame stay immutable from bound admission through error publication.",
          "The caller binds the actual captured frame and subsequently uses the separately qualified callback/architectural return route.",
          "After handoff phase2, this API must refuse; it cannot restore or deliver into an old image.",
          "Early admit failures, cross-CPU races, traps during resident writes, post-handoff lifetime repair and hardware ordering are outside this component."],
        private_closures=inverse,function_shape=functions,functions=len(functions),
        source_pins=PINS,compiler_qualified=False,source_data_qualified=False,closed_graph_qualified=False,
        runtime_qualified=False,default_runtime_adopted=False,generated_subject_executions=0,guest_executions=0,hardware_publications=0,
        full_linux_acceptance="HOLD")
    return source,(json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true");a=p.parse_args()
    source,abi=compose()
    if a.check:assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status="SOURCE_DERIVED",source_bytes=len(source),source_sha256=sha(source),
        abi_bytes=len(abi),abi_sha256=sha(abi),compiler_qualified=False,source_data_qualified=False)))
if __name__=="__main__":main()
