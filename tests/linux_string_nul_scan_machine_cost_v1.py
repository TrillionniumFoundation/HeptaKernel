#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only machine-code shape attribution, not dynamic instruction or causal performance proof."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA
from linux_string_move_native_v1 import native,link
import linux_string_literal_cost_native_v1 as base
import linux_string_nul_scan_unrolled_native_v1 as alt
import linux_priority_arrays_stack_v1 as strict
import argparse,json,re,tempfile,shutil,os,statistics,collections
from pathlib import Path
OLD_COST=ROOT/'validation/native-linux-string-literal-cost-v1-20261224/report.json'
NEW_COST=ROOT/'validation/native-linux-string-nul-scan-unrolled-cost-v1-20261224/report.json'
SEM=ROOT/'validation/native-linux-string-nul-scan-unrolled-v1-20261224/report.json'
NAMES={'native_linux_strlen_v1','native_linux_strnlen_v1','native_linux_strchr_v1','native_linux_strchrnul_v1','native_linux_strrchr_v1','native_linux_memchr_v1','native_linux_memchr_inv_v1','native_linux_memcmp_v1'}
FOCUS=['native_linux_'+n+'_v1' for n in base.OPS]
def decode(path,args=()):
    rows=[]
    for line in run('objdump','-d','-w','-z',*args,str(path)).decode().splitlines():
        m=re.match(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} +)+)\s*\t(\S+)(?:\s+(.*))?$',line)
        if not m:
            assert not re.match(r'^\s*[0-9a-f]+:',line),line
            continue
        rows.append((int(m[1],16),len(bytes.fromhex(m[2])),m[3],(m[4] or '').strip()))
    assert rows
    return rows
def count_shapes(rows):
    stack_ops=stack_lea=other_addr=loads=stores=0
    for _,_,op,args in rows:
        f='%rbp' in args or '%rsp' in args
        mem=bool(re.search(r'\([^)]*%r(?:bp|sp)[^)]*\)',args))
        if mem:
            if op=='lea':stack_lea+=1
            else:
                stack_ops+=1
                if op.startswith('mov'):
                    if re.match(r'^[^,]*\([^)]*%r(?:bp|sp)[^)]*\),',args):loads+=1
                    elif re.search(r',\s*[^,]*\([^)]*%r(?:bp|sp)[^)]*\)$',args):stores+=1
        if '(' in args and not f and op!='lea':other_addr+=1
    return dict(static_instruction_count=len(rows),static_text_bytes=sum(x[1] for x in rows),frame_stack_memory_operand_instructions=stack_ops,frame_stack_lea_instructions=stack_lea,frame_stack_mov_load_instructions=loads,frame_stack_mov_store_instructions=stores,other_address_operand_instructions=other_addr,branch_instruction_count=sum(x[2].startswith('j') for x in rows),call_instruction_count=sum(x[2]=='call' for x in rows))
def target(op):
    m=re.match(r'^([0-9a-f]+)\b',op);return int(m[1],16) if m else None
def machine(path):
    rows=decode(path)
    starts=[i for i,x in enumerate(rows) if x[2:]==('push','%rbp')]
    by_pc={rows[i][0]:j for j,i in enumerate(starts)}
    assert starts and starts[0]==0
    frames=[]
    for j,a in enumerate(starts):
        b=starts[j+1] if j+1<len(starts) else len(rows)
        block=rows[a:b];calls=[];backs=[]
        for i,x in enumerate(block):
            if x[2]=='call':
                t=target(x[3]);assert t in by_pc;calls.append(by_pc[t])
            if x[2].startswith('j'):
                t=target(x[3])
                if t is not None and block[0][0]<=t<x[0]:
                    at=next(k for k,v in enumerate(block) if v[0]==t)
                    shape=count_shapes(block[at:i+1]);backs.append(dict(branch_relative_pc=x[0]-block[0][0],target_relative_pc=t-block[0][0],span_static_shapes=shape))
        frames.append(dict(frame=j,relative_text_start=block[0][0]-rows[0][0],calls=calls,backedge_spans=backs,shapes=count_shapes(block)))
    names={l.split()[2]:by_pc[int(l.split()[0],16)] for l in run('nm','-n',str(path)).decode().splitlines() if len(l.split())==3 and l.split()[1]=='T'}
    assert set(names)==NAMES
    def reachable(index,r):
        if index in r:return
        r.add(index)
        for c in frames[index]['calls']:reachable(c,r)
    out={}
    for name,index in names.items():
        r=set();reachable(index,r);summ=collections.Counter()
        for i in r:summ.update(frames[i]['shapes'])
        out[name]=dict(entry_frame=index,reachable_frames=sorted(r),total_reachable_static_shapes=dict(summ))
    return dict(all_shapes=count_shapes(rows),frames=frames,exports=out)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    assert sha(OLD_COST.read_bytes())=='c687fd1765bc9748e61ac45515ba45c790af13f13306d749c3654458125cf7c1' and sha(SEM.read_bytes())=='9fcfdde7c98ad776fc344061d15c0b7fec9ae902af4c97a7ff9ebd6f5704d7bf'
    assert sha(NEW_COST.read_bytes())=='e01fafdf33f98ecaeac1c8c61066456ee018cd5d7f1915ca31c83c5975d176f7'
    old=json.loads(OLD_COST.read_text());new=json.loads(NEW_COST.read_text())
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+1*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cases=[]
        for label,pins in [('old',base.PINS),('single_alt',[r[:3] for r in alt.PINS])]:
            objects=[];roster=[]
            for m,s,o in pins:
                raw=(ROOT/'src'/(m+'.hepta')).read_bytes();assert sha(raw)==s;obj=native(comp,raw);assert sha(obj)==o;x=d/(m+'.o');x.write_bytes(obj);objects.append(x)
                roster.append(dict(module=m,source_sha256=s,object_sha256=o,object_bytes=len(obj),source_functions=len(re.findall(rb'^fn ',raw,re.M))))
            so=link(d,objects,label+'.so');assert so.read_bytes()==link(d,objects,label+'-replay.so').read_bytes()
            strict.NAMES=NAMES;st=strict.analyze(so,sum(r['source_functions'] for r in roster));assert st['engineering_pass']==8
            cost=machine(so);assert len(cost['frames'])==st['frames'] and cost['all_shapes']['static_instruction_count']==st['decoded_instructions']
            cases.append(dict(label=label,object_roster=roster,linked_sha256=sha(so.read_bytes()),linked_bytes=so.stat().st_size,strict_stack=st,static_machine=cost))
        # Rebuild exact generic C source used in measured host comparison. No invocation.
        c,seed=base.original_c(),base.original_seed();assert sha(c)==old['original_generic_C_source_sha256'] and sha(seed)==old['original_fixed_numeric_seed_source_sha256']
        (d/'original.c').write_bytes(c);(d/'seed.c').write_bytes(seed)
        run('cc','-shared','-fPIC','-O2','-fno-builtin','-fno-strict-aliasing','-ffile-prefix-map='+str(d)+'=.','original.c','seed.c','-o','original.so',cwd=d)
        original=d/'original.so';cshape={n:count_shapes(decode(original,('--disassemble=original_'+n,))) for n in base.OPS}
        summary=[]
        for op,name in zip(base.OPS,FOCUS):
            projection=[x['static_machine']['exports'][name]['total_reachable_static_shapes'] for x in cases]
            m=[r for r in new['summary'] if r['op']==op]
            observed={k:statistics.median(x[k]['median'] for x in m) for k in ('alt_over_old','alt_over_C','old_over_C')}
            summary.append(dict(op=op,old_HIA_reachable_static=projection[0],alt_HIA_reachable_static=projection[1],old_HIA_stack=cases[0]['strict_stack']['entries'][name],alt_HIA_stack=cases[1]['strict_stack']['entries'][name],original_C_export_static=cshape[op],observed_host_paired_median_across_lengths=observed))
        report=dict(status='STATIC_MACHINE_SHAPE_AND_HOST_COST_ATTRIBUTION_NOT_CAUSAL',compiler_sha256=COMPILER_SHA,prior_host_cost_sha256=sha(OLD_COST.read_bytes()),three_way_host_cost_sha256=sha(NEW_COST.read_bytes()),prior_complete_semantic_sha256=sha(SEM.read_bytes()),original_generic_C_rebuild_sha256=sha(original.read_bytes()),original_generic_C_previous_sha256=old['original_generic_C_object_sha256'],original_generic_C_rebuild_matches=sha(original.read_bytes())==old['original_generic_C_object_sha256'],original_width_load_probe=json.loads(SEM.read_text())['wide_read_probe'],machine_profiles=cases,summary=summary,scope='Only actual fixed anonymous ordinary read/string objects and exact generic C host source machine-code shape. Counts are static instruction/frame-relative memory operands and reachable function unions/backedge spans; not dynamic counts per byte or causal proof of observed timing. No execution of these functions in this audit, no compiler/code changes, no second optimization, no kernel or actual state. Original C export static counts exclude separately called bodies; HIA reachable union includes nonzero-character route where applicable. Candidate explanation: larger stack-heavy lowering and per-byte bounded loads correlate with measured gap; other effects such as branch behavior, call ABI and shared CPU remain unseparated.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        for r in summary:print(r['op'],r['old_HIA_reachable_static']['frame_stack_memory_operand_instructions'],r['alt_HIA_reachable_static']['frame_stack_memory_operand_instructions'],r['original_C_export_static']['frame_stack_memory_operand_instructions'])
if __name__=='__main__':main()
