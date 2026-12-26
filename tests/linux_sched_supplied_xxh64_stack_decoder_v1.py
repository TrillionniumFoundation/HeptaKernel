#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Narrow fixed-frame ordinary ELF decoder, based on root's independently tested
linux_priority_arrays_stack_v1.py. Unknown instructions or frame forms HOLD.
"""
import hashlib,json,re,subprocess
def sha(x):return hashlib.sha256(x).hexdigest()
def run(*args):
    p=subprocess.run([str(a) for a in args],capture_output=True)
    if p.returncode:raise RuntimeError(f"command exit {p.returncode}: {p.stderr.decode(errors='replace')[:3000]}")
    return p.stdout
def text(*a):return run(*a).decode()
def exact_cmov(raw,operand):
    # 48 0f 45 c1 = CMOVNE rax,rcx (ModRM mod=3, reg=rax, r/m=rcx).
    # Neither operand is SP/BP; no memory operand or implicit stack change.
    return raw==bytes.fromhex('480f45c1') and operand=='%rcx,%rax'

def analyze(lib,allfn,names_expected):
    # Narrow independent ordinary-only decoder adapted from verified math v15
    # 4382246b3f555a9ce19dbcc548112505fa9c3b1d. No boot or kernel code involved.
    line=re.search(r'^\s*\[\s*\d+\]\s+\.text\s+PROGBITS\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)',text('readelf','-SW',lib),re.M)
    assert line,'missing .text'
    start,size=(int(x,16) for x in line.groups())
    stackline=next(l for l in text('readelf','-Wl',lib).splitlines() if 'GNU_STACK' in l);assert re.search(r'\bRW\b',stackline) and 'RWE' not in stackline
    assert not text('nm','-u',lib).strip() and 'NEEDED' not in text('readelf','-Wd',lib)
    ins=[];exact_cmovs=0
    for row in text('objdump','-d','-w','-z',lib).splitlines():
        m=re.match(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} +)+)\s*\t(\S+)(?:\s+(.*))?$',row)
        if not m:
            assert not re.match(r'^\s*[0-9a-f]+:',row),row
            continue
        raw=bytes.fromhex(m[2]);operand=(m[4] or '').strip()
        if m[3]=='cmovne':
            assert exact_cmov(raw,operand),('non-qualified cmovne',raw.hex(),operand)
            exact_cmovs+=1
        ins.append((int(m[1],16),len(raw),m[3],operand))
    assert ins[0][0]==start and ins[-1][0]+ins[-1][1]==start+size and all(a[0]+a[1]==b[0] for a,b in zip(ins,ins[1:]))
    allowed={'add','and','call','cmovne','cmp','cqto','cs','div','idiv','imul','jb','je','jmp','jne','lea','leave','mov','movabs','movslq','movzbl','nop','nopl','nopw','or','push','ret','sar','seta','setae','setb','setbe','sete','setg','setl','setle','setne','shl','shr','sub','test','ud2','xchg','xor'}
    assert {x[2] for x in ins}<=allowed,('unknown opcode',sorted({x[2] for x in ins}-allowed))
    starts=[i for i,x in enumerate(ins) if x[2:]==('push','%rbp')];assert len(starts)==allfn+len(names_expected),('unexpected frames',len(starts),allfn)
    byaddr={ins[i][0]:j for j,i in enumerate(starts)};frames=[];slots=probes=returns=branches=0
    for j,i in enumerate(starts):
        end=starts[j+1] if j+1<len(starts) else len(ins);assert ins[i+1][2:]==('mov','%rsp,%rbp')
        k=i+2;allocated=0;chunks=[]
        while k<end:
            a,nb,m,o=ins[k]
            if m=='sub' and re.fullmatch(r'\$0x[0-9a-f]+,%rsp',o):
                v=int(o.split(',')[0][1:],16);allocated+=v;chunks.append(v);k+=1
            elif (m,o)==('mov','(%rsp),%rax'):assert allocated>0;probes+=1;k+=1
            else:break
        assert allocated>0 and allocated%16==0 and chunks
        body=ins[k:end];last=len(body)-1
        while body[last][2] in ('nop','nopl','nopw','cs','xchg'):
            if body[last][2]=='cs':assert body[last][3].startswith('nop')
            if body[last][2]=='xchg':assert body[last][3]=='%ax,%ax'
            last-=1
        assert body[last][2]=='ret'
        bodyaddr={v[0]:v[2] for v in body[:last+1]};calls=[];retcount=0
        for q,(a,nb,m,o) in enumerate(body):
            if m=='call':target=int(o.split()[0],16);assert target in byaddr;calls.append(byaddr[target])
            if m.startswith('j'):target=int(o.split()[0],16);assert target in bodyaddr and bodyaddr[target]!='ret';branches+=1
            if m=='ret':assert not o and q>0 and body[q-1][2]=='leave';retcount+=1
            if m=='leave':assert q+1<len(body) and body[q+1][2]=='ret'
            assert m!='push' and not o.endswith('%rsp') and not o.endswith('%rbp') and '(%rsp' not in o and '(%rbp,' not in o,(m,o)
            direct=re.sub(r'(-?0x[0-9a-f]+)?\(%rbp\)','',o);assert '%rbp' not in direct and '%rsp' not in direct,(m,o)
            for offset in re.findall(r'(-?0x[0-9a-f]+)?\(%rbp\)',o):
                disp=int(offset,16) if offset else 0;assert -allocated<=disp<=-8,(allocated,disp);slots+=1
        assert retcount>0;returns+=retcount
        frames.append({'ordinal':j,'frame_bytes':allocated,'allocation_chunks':chunks,'calls':calls,'return_sites':retcount})
    cache={};visiting=set()
    def bound(i):
        if i in cache:return cache[i]
        assert i not in visiting,'recursive frame';visiting.add(i)
        child=max((bound(x) for x in frames[i]['calls']),default=(0,0,[]),key=lambda x:x[0]);out=(16+frames[i]['frame_bytes']+child[0],1+child[1],[i]+child[2]);cache[i]=out;visiting.remove(i);return out
    names={int(l.split()[0],16):l.split()[2] for l in text('nm','-n',lib).splitlines() if len(l.split())==3 and l.split()[1]=='T'}
    assert set(names.values())==names_expected
    entries={}
    for addr,name in names.items():
        assert addr in byaddr;b,h,path=bound(byaddr[addr]);engineering=3*(b+8)+4096
        entries[name]={'native_SP_excursion_bound':b,'max_byte_path_depth':h,'max_byte_path_frames':path,'old_engineering_formula_bytes':engineering,'old_16KiB_engineering_bound_pass':engineering<=16384}
    assert len(cache)==len(frames),'unreachable frame'
    return {'status':'PURE_ORDINARY_FIXED_FRAME_ANALYSIS_PASS','decoded_text_bytes':size,'decoded_instructions':len(ins),'frames':len(frames),'branches':branches,'calls':sum(len(f['calls']) for f in frames),'returns':returns,'frame_slots':slots,'page_probes':probes,'exact_register_only_cmovne_sites':exact_cmovs,'frame_graph_sha256':sha(json.dumps(frames,sort_keys=True).encode()),'entries':entries,'engineering_pass':sum(x['old_16KiB_engineering_bound_pass'] for x in entries.values()),'engineering_hold':sum(not x['old_16KiB_engineering_bound_pass'] for x in entries.values())}
