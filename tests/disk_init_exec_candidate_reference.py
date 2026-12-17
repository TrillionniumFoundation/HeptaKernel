#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent pathname/capsule oracle, retaining the original finite FD model.

This module does not import the new HIA author or evaluate HIA instructions.
The original FD host model is selected by exact source hash and whole Python
function bodies. No native object is loaded by this module or its case builder.
"""
from __future__ import annotations
import ast,hashlib,random,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Exec candidate oracle requires assertions')
ROOT=Path(__file__).resolve().parents[1]
import disk_init_exec_vectors_reference as user_memory
MASK=(1<<64)-1
PAGE=4096
CODE=0x40000000
STACK=0x40002000
DATA=0x40004000
ANON=0x40200000
WORK_BYTES=61216
PREFIX_BYTES=13552
R_MAGIC=int.from_bytes(b'HKEXC001','little')
FD_MODEL=ROOT/'tests/test_disk_init_exec_fd_plan.py'
FD_MODEL_SHA='a54d86d1885c489121485ad73626a2e0343fa76e4bc9f809944b3d167a21eee8'
MEMORY_SHA='3dff5914fd742c7d6868a3f2b05f6b0e94b0ce99059c6a8366b3c63984ae3db1'
FD_FUNCTIONS=('word','put','inode_at','fields','decode_graph','canonical','chosen','preflight','state','with_access')
sha=lambda raw:hashlib.sha256(raw).hexdigest()
words=user_memory.words
pattern=user_memory.pattern
put_user=user_memory.put
blank_pages=user_memory.blank_pages

def fd_model():
    raw=FD_MODEL.read_bytes();assert sha(raw)==FD_MODEL_SHA
    assert sha(Path(user_memory.__file__).read_bytes())==MEMORY_SHA
    tree=ast.parse(raw);functions={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
    chosen=[functions[name] for name in FD_FUNCTIONS]
    unit=ast.Module(body=chosen,type_ignores=[]);ast.fix_missing_locations(unit)
    namespace=dict(MASK=MASK,PIN=0x3130304558454b48,hashlib=hashlib)
    exec(compile(unit,str(FD_MODEL),'exec'),namespace)
    return namespace

FD=fd_model()

def model_binding():
    raw=FD_MODEL.read_text();tree=ast.parse(raw)
    selected={node.name:ast.get_source_segment(raw,node).encode() for node in tree.body
        if isinstance(node,ast.FunctionDef) and node.name in FD_FUNCTIONS}
    return dict(fd_model_path=str(FD_MODEL),fd_model_sha256=FD_MODEL_SHA,
        unchanged_python_functions={name:sha(body) for name,body in selected.items()},
        user_memory_path=str(Path(user_memory.__file__).resolve()),user_memory_sha256=MEMORY_SHA,
        no_hia_or_native_evaluation=True)

def directory(rows=((1,b'init'),(2,b'alt'))):
    out=bytearray(96)
    for index,(inode,name) in enumerate(rows):
        assert len(name)<=31 and b'\0' not in name
        out[index*48:index*48+16]=words(inode,len(name))
        out[index*48+16:index*48+16+len(name)]=name
    return bytes(out)

def input_bytes(pointer=DATA+128,*,directory_bytes=None,canonical_bytes=None,raw_bytes=None):
    raw=bytearray(pattern(160,77) if raw_bytes is None else raw_bytes);assert len(raw)==160
    for at,value in ((72,pointer),(80,DATA+512),(88,DATA+1024),(112,59)):raw[at:at+8]=words(value)
    if directory_bytes is None:directory_bytes=directory()
    if canonical_bytes is None:canonical_bytes=FD['state'](b'exec-candidate-default',(1,1,2,0,0,0,0,0),3)
    assert len(directory_bytes)==96 and len(canonical_bytes)==9024
    return bytes(raw)+bytes(directory_bytes)+bytes(canonical_bytes)

def initial_work(case,seed):
    out=bytearray(pattern(WORK_BYTES,seed))
    if 'before_prefix' in case:
        assert len(case['before_prefix'])==PREFIX_BYTES
        out[:PREFIX_BYTES]=case['before_prefix']
    return bytes(out)

def resolve_name(path,d):
    rows=[]
    for index in range(2):
        at=index*48;inode,length=struct.unpack_from('<QQ',d,at);name=d[at+16:at+48]
        if inode not in (1,2) or not 1<=length<=31:return -5,None
        if any(x in (0,47) for x in name[:length]) or name[length:]!=bytes(32-length):return -5,None
        rows.append((inode,name[:length]))
    if rows[0][1]==rows[1][1]:return -5,None
    # Existing ordinary provider scans exactly 64 bytes including the NUL.
    if len(path)>64:return -36,None
    text=path[:-1]
    if not text:return -2,None
    component=text[1:] if text[:1]==b'/' else text
    if not component or b'/' in component or component in (b'.',b'..'):return -95,None
    for inode,name in rows:
        if name==component:return 0,inode
    return -2,None

def expected(q,pages,before,*,lengths=None,override=None,owner_status=0):
    assert len(before)>=PREFIX_BYTES
    memory=user_memory.Memory(pages,override=override)
    def result(status,output=None,**extra):
        return dict(status=status&MASK,signed_status=status,output=bytes(before[:PREFIX_BYTES]) if output is None else output,
            trace=memory.trace,**extra)
    if lengths is None:lengths=(len(q),65600,len(before))
    if tuple(lengths)!=(9280,65600,61216):return result(-22)
    if len(q)!=9280:return result(-22)
    if int.from_bytes(q[112:120],'little')!=59:return result(-38)
    if owner_status:return result(owner_status)
    pointer=int.from_bytes(q[72:80],'little');path=bytearray()
    try:
        memory.copy(0,0)
        for index in range(4096):
            octet=memory.copy(pointer+index,1);path.extend(octet)
            if octet==b'\0':break
        else:return result(-36)
    except user_memory.Refusal as error:return result(error.status)
    error,inode=resolve_name(bytes(path),q[160:256])
    if error:return result(error,path_bytes=len(path))
    canonical=q[256:];offset=768+(inode-1)*4112
    candidate_epoch=int.from_bytes(canonical[offset:offset+8],'little')
    exec_epoch=int.from_bytes(canonical[9000:9008],'little')
    request=words(1,59,exec_epoch,inode,candidate_epoch,0)
    error=FD['preflight'](request,canonical)
    if error:return result(error,path_bytes=len(path),candidate_inode=inode)
    file_bytes=int.from_bytes(canonical[offset+8:offset+16],'little')
    argv=int.from_bytes(q[80:88],'little');envp=int.from_bytes(q[88:96],'little')
    header=words(R_MAGIC,1,9280,13552,len(path),pointer,argv,envp,inode,candidate_epoch,exec_epoch,file_bytes,59,4480,9072,0)
    out=header+q[:160]+q[160:256]+bytes(path)+bytes(4096-len(path))+request+canonical
    assert len(out)==PREFIX_BYTES and out[4480:]==request+canonical
    return result(0,out,path_bytes=len(path),candidate_inode=inode,candidate_epoch=candidate_epoch,
        exec_epoch=exec_epoch,image_input_sha256=sha(request+canonical))

def build_case(name,path=b'init',*,pointer=DATA+128,directory_bytes=None,canonical_bytes=None,wanted=0,pages=None):
    assert b'\0' not in path
    p=blank_pages() if pages is None else {k:bytearray(v) for k,v in pages.items()}
    put_user(p,pointer,path+b'\0')
    return dict(name=name,request=input_bytes(pointer,directory_bytes=directory_bytes,canonical_bytes=canonical_bytes),
        pages={k:bytes(v) for k,v in p.items()},wanted=wanted)

def mutate_q(case,name,at,value,wanted):
    q=bytearray(case['request']);q[at:at+8]=words(value)
    return dict(case,name=name,request=bytes(q),wanted=wanted)

def cases(seed=20261217101):
    out=[build_case('relative-init'),build_case('absolute-init',b'/init'),
        build_case('second-inode-short-file',b'alt'),build_case('empty-path',b'',wanted=-2),
        build_case('unknown',b'unknown',wanted=-2)]
    for path in (b'/',b'.',b'..',b'/.',b'/..',b'//init',b'init/',b'init/child',b'/bin/init'):
        out.append(build_case('unsupported-'+path.hex(),path,wanted=-95))
    for name in (b'.hidden',b'...',b'with space',b'back\\slash',b'\xff\xfe',b'n'*31):
        out.append(build_case('literal-name-'+name.hex(),name,directory_bytes=directory(((1,name),(2,b'alt')))))
    out.append(build_case('aliased-inode-directory',b'alt',directory_bytes=directory(((2,b'init'),(2,b'alt')))))
    for size in (32,62,63,64,65,4095):
        wanted=-2 if size<64 else -36
        start=DATA if size>128 else DATA+128
        out.append(build_case('complete-name-payload-'+str(size),b'a'*size,pointer=start,wanted=wanted))
    p=blank_pages();put_user(p,DATA,b'u'*4096)
    out.append(dict(name='unterminated-4096',request=input_bytes(DATA),pages={k:bytes(v) for k,v in p.items()},wanted=-36))
    p=blank_pages();put_user(p,DATA,b'q'*4095+b'\0');put_user(p,DATA+4096,b'X')
    out.append(dict(name='nul-index4095-no-read4096',request=input_bytes(DATA),pages={k:bytes(v) for k,v in p.items()},wanted=-36))
    out.append(build_case('cross-readable-page',b'/init',pointer=DATA+PAGE-3))
    out.append(build_case('readonly-code-source',b'init',pointer=CODE+64))
    out.append(build_case('nul-before-hole',b'init',pointer=STACK+PAGE-5))
    out.append(build_case('empty-nul-window-last-byte',b'',pointer=CODE+8*PAGE-1,wanted=-2))
    for base,witness in ((STACK,'hole'),(DATA+3*PAGE,'window-end')):
        p=blank_pages();put_user(p,base+PAGE-4,b'init')
        out.append(dict(name='missing-nul-at-'+witness,request=input_bytes(base+PAGE-4),
            pages={k:bytes(v) for k,v in p.items()},wanted=-14))
    p=blank_pages();put_user(p,STACK+PAGE-80,b'x'*80)
    out.append(dict(name='full-capture-fault-precedes-path64-limit',request=input_bytes(STACK+PAGE-80),
        pages={k:bytes(v) for k,v in p.items()},wanted=-14))
    for pointer in (0,1,0x600000,CODE+PAGE,0x40240000,0x8000000000000000,MASK,MASK-3,DATA+(1<<32)):
        out.append(dict(name='bad-pointer-'+hex(pointer),request=input_bytes(pointer),
            pages={k:bytes(v) for k,v in blank_pages().items()},wanted=-14))
    for prot in (1,3):
        p=blank_pages();p.update({ANON+i*PAGE:bytearray(PAGE) for i in range(2)})
        out.append(dict(build_case('anonymous-read-'+str(prot),b'init',pointer=ANON+PAGE-2,pages=p),
            anon_pages=2,anon_prot=prot))
    p=blank_pages()
    out.append(dict(name='anonymous-none',request=input_bytes(ANON),pages={k:bytes(v) for k,v in p.items()},
        anon_pages=1,anon_prot=0,wanted=-14))
    p=blank_pages();p[ANON]=bytearray(PAGE);put_user(p,ANON+PAGE-2,b'in')
    out.append(dict(name='anonymous-string-second-page-absent',request=input_bytes(ANON+PAGE-2),
        pages={k:bytes(v) for k,v in p.items()},anon_pages=1,anon_prot=3,wanted=-14))
    base=out[0]
    for field,value in ((0,0),(0,3),(8,0),(8,32),(16,47),(47,1),(48,0),(56,0)):
        q=bytearray(base['request']);at=160+field
        if field in (16,47):q[at]=value
        else:q[at:at+8]=words(value)
        out.append(dict(base,name='malformed-directory-'+str(field)+'-'+str(value),request=bytes(q),wanted=-5))
    d=directory(((1,b'init'),(2,b'init')))
    out.append(build_case('duplicate-directory-name',directory_bytes=d,wanted=-5))
    bad=bytearray(directory());bad[0:8]=words(0)
    out.append(build_case('directory-failure-precedes-empty-path',b'',directory_bytes=bad,wanted=-5))
    out.append(build_case('directory-failure-precedes-long-path',b'x'*64,directory_bytes=bad,wanted=-5))
    for nr in (0,58,60,59+(1<<32),MASK):
        out.append(mutate_q(base,'full-syscall-'+str(nr),112,nr,-38))
    for root,exact in enumerate((9280,65600,61216)):
        for size in (0,exact-1,exact+1,exact+(1<<32),MASK):
            lengths=[9280,65600,61216];lengths[root]=size
            out.append(dict(base,name='shape-'+str(root)+'-'+str(size),lengths=lengths,wanted=-22))
    live=base['request'][256:]
    for at,value in ((24,1),(256,7),(384+40,7),(776,4097),(8992,0),(9000,0),(9008,3),(9016,1)):
        changed=bytearray(live);changed[at:at+8]=words(value)
        out.append(build_case('invalid-canonical-'+str(at),canonical_bytes=changed,wanted=-5))
    writer=FD['with_access'](live,1,3)
    out.append(build_case('candidate-open-writer-text-busy',canonical_bytes=writer,wanted=-26))
    out.append(build_case('other-inode-writer-is-allowed',b'alt',canonical_bytes=writer))
    for kind in ('exec-epoch','selected-fd-generation','selected-ofd-generation'):
        changed=bytearray(live)
        if kind=='exec-epoch':changed[9000:9008]=words(MASK)
        elif kind=='selected-fd-generation':changed[0:8]=changed[256:264]=words(MASK)
        else:changed[384:392]=words(MASK)
        assert FD['canonical'](changed)
        out.append(build_case('headroom-'+kind,canonical_bytes=changed,wanted=-75))
    full=bytearray(live);full[768:776]=words(MASK);full[9000:9008]=words(1<<63)
    out.append(build_case('full-u64-candidate-epoch-and-exec-epoch',canonical_bytes=full))
    out.append(mutate_q(base,'full-u64-argv-unconsumed',80,MASK,0))
    out.append(mutate_q(base,'full-u64-envp-unconsumed',88,1<<63,0))
    for index in (1,2,6):
        for returned in (MASK,(-14)&MASK,(-16)&MASK,1<<32,0):
            if index==1 and returned==0:continue
            wanted=returned-(1<<64) if returned>>63 else -5
            out.append(dict(base,name='terminal-'+str(index)+'-'+str(returned),override=(index,returned),wanted=wanted))
    rng=random.Random(seed)
    for i in range(40):
        name=bytes(rng.choice([x for x in range(1,256) if x!=47]) for _ in range(rng.randint(1,31)))
        if name in (b'.',b'..',b'alt'):name=b'candidate'
        inode=1+i%2;d=directory(((inode,name),(3-inode,b'alt')))
        path=(b'/' if i%3==0 else b'')+name
        q=build_case('random-namespace-'+str(i),path,directory_bytes=d,pointer=DATA+17+i)
        out.append(q)
    prior=expected(base['request'],base['pages'],pattern(WORK_BYTES,993))
    assert prior['status']==0 and prior['output'][:8]==words(R_MAGIC)
    for source,name in ((next(c for c in out if c['name']=='bad-pointer-0x0'),'stale-ready-user-fault'),
                        (next(c for c in out if c['name']=='candidate-open-writer-text-busy'),'stale-ready-text-busy'),
                        (next(c for c in out if c['name']=='full-syscall-0'),'stale-ready-wrong-syscall'),
                        (next(c for c in out if c['name']=='unknown'),'stale-ready-missing-name'),
                        (next(c for c in out if c['name']=='unterminated-4096'),'stale-ready-path-too-long')):
        out.append(dict(source,name=name,before_prefix=prior['output']))
    assert len({c['name'] for c in out})==len(out)
    return out
