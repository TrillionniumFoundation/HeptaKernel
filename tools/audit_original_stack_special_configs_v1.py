#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only task stack source formula crosswalk for existing CSKY/UML/Hexagon configurations."""
import argparse,hashlib,json,re
from pathlib import Path
LINUX='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';PR='3615829ba05c6e4ee717e147766ed9ff97ec1c88'
PROFILES={'csky':('ec51fdc9668fe31305e8414420b54163a56180b4','cross6_r3_csky','csky','CONFIG_CSKY'),'um':('a9a0380f814486aaf22146170e754a634bbaa26b','cross5_r1_um','um','CONFIG_UML'),'hexagon_v60':('f9466173ff5addfb3019e114aab35dc92891ade1','cross7_r1_hexagon_v60','hexagon','CONFIG_HEXAGON')}
HEADERS={'arch/csky/include/asm/thread_info.h':'fdd4f8ad45acf662bdf168b0af4d4ec5e5dfd9bf','arch/csky/include/asm/page.h':'76774dbce869795aed84a387abf51a11b7014454','arch/um/include/asm/thread_info.h':'7a6f4dc99fa1639a259b12baccbad2218b43c3d9','arch/um/include/asm/page.h':'e348ff489b89bcda95294c7bf869e7bd73fb1b46','arch/hexagon/include/asm/thread_info.h':'e90f280b9ce3e067f6d753e7aa1f2589df60c2e7','arch/hexagon/include/asm/page.h':'6d82572a7f210cb01e597ae62bd271bb534dbb6a','include/vdso/page.h':'bc47186c07fc9c97c6a8286256dd7e4b3b923c8f'}
KEYS=['CONFIG_64BIT','CONFIG_PAGE_SHIFT','CONFIG_KERNEL_STACK_ORDER','CONFIG_CSKY','CONFIG_UML','CONFIG_HEXAGON']
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def parse(b):
    out={}
    for line in b.decode().splitlines():
        m=re.fullmatch(r'(CONFIG_[A-Z0-9_]+)=(.*)',line)
        if m and m[1] in KEYS:assert m[1] not in out;out[m[1]]=m[2];continue
        m=re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set',line)
        if m and m[1] in KEYS:assert m[1] not in out;out[m[1]]='n'
    return {k:out.get(k) for k in KEYS}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--csky-summary',required=True,type=Path);ap.add_argument('--um-summary',required=True,type=Path);ap.add_argument('--hexagon-v60-summary',required=True,type=Path);ap.add_argument('--config-root',required=True,type=Path);ap.add_argument('--headers',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();headers={};text={}
    for path,bid in HEADERS.items():
        b=(a.headers/path).read_bytes();assert git(b)==bid;headers[path]=dict(git_blob=bid,sha256=sha(b),bytes=len(b));text[path]=b.decode()
    def require(path,*needles):
        s=re.sub(r'\s+',' ',text[path]);assert all(re.sub(r'\s+',' ',n) in s for n in needles)
    require('include/vdso/page.h','#define PAGE_SHIFT CONFIG_PAGE_SHIFT','#define PAGE_SIZE (_AC(1,UL) << CONFIG_PAGE_SHIFT)')
    for arch in ('csky','um','hexagon'):
        require(f'arch/{arch}/include/asm/page.h','#include <vdso/page.h>');require(f'arch/{arch}/include/asm/thread_info.h','#include <asm/page.h>')
    require('arch/csky/include/asm/page.h','#define THREAD_SIZE (PAGE_SIZE * 2)','#define THREAD_SHIFT (PAGE_SHIFT + 1)');require('arch/csky/include/asm/thread_info.h','#define THREAD_SIZE_ORDER (THREAD_SHIFT - PAGE_SHIFT)')
    require('arch/um/include/asm/thread_info.h','#define THREAD_SIZE_ORDER CONFIG_KERNEL_STACK_ORDER','#define THREAD_SIZE ((1 << CONFIG_KERNEL_STACK_ORDER) * PAGE_SIZE)')
    require('arch/hexagon/include/asm/thread_info.h','#define THREAD_SHIFT 12','#define THREAD_SIZE (1<<THREAD_SHIFT)','#define THREAD_SIZE_ORDER (THREAD_SHIFT - PAGE_SHIFT)')
    receipts={};rows=[]
    for group,(bid,local,arch,key) in PROFILES.items():
        raw=getattr(a,group+'_summary').read_bytes();assert git(raw)==bid;j=json.loads(raw);assert j['linux_commit']==LINUX and not j['inventory_complete'] and not j['full_rewrite_complete'];receipts[group]=dict(git_blob=bid,sha256=sha(raw))
        for x in j['profiles']:
            assert x['arch']==arch and x['cold_raw_outputs_equal'];p=x['profile'];base=a.config_root/local/arch/p;reads=[]
            for stage in ('initial','cold'):
                d=base/stage;c=(d/'.config').read_bytes();ac=(d/'include/config/auto.conf').read_bytes();assert sha(c)==x['config_sha256'] and sha(ac)==x['auto_conf_sha256'];co=parse(c);au=parse(ac)
                for k in KEYS:assert au[k]==co[k] if co[k] not in ('n',None) else au[k] is None
                reads.append((co,au))
            assert reads[0]==reads[1];v=reads[0][1];assert v[key]=='y';shift=int(v['CONFIG_PAGE_SHIFT']);page=1<<shift
            if group=='csky':order=1;task=page*2;formula='PAGE_SIZE * 2'
            elif group=='um':order=int(v['CONFIG_KERNEL_STACK_ORDER']);task=page<<order;formula='PAGE_SIZE << CONFIG_KERNEL_STACK_ORDER'
            else:task=1<<12;order=12-shift;assert order>=0 and task==page<<order;formula='1 << 12'
            rows.append(dict(group=group,arch=arch,profile=p,initial_and_cold_identity_verified=True,config_sha256=x['config_sha256'],auto_conf_sha256=x['auto_conf_sha256'],selected_auto_conf_values=v,page_bytes=page,page_shift=shift,source_derived_task_bytes=task,source_derived_task_order=order,task_formula=formula,source_derived_irq_bytes=None,source_derived_exception_bytes=None,source_derived_overflow_bytes=None,ordinary_host_guard_bytes=16384,ordinary_host_reserved_bytes=4096,accepted_target_stack=False,actual_target_execution=False))
    assert len(rows)==9 and len({(x['group'],x['profile']) for x in rows})==9
    out=dict(status='ORIGINAL_SPECIAL_CONFIG_TASK_STACK_METADATA_ONLY',pinned_draft_receipt=PR,original_linux_commit=LINUX,summary_receipts=receipts,exact_original_headers=headers,configuration_pairs_verified=9,individual_config_auto_conf_reads=36,rows=rows,scope='Read-only exact config identities and original source task size formula. Other domains deliberately null. UML is an original user-mode Linux configuration profile, not evidence of an actual target kernel execution. No target compile, boot, stack test, actual system, or ordinary guard change; no candidate pass or failure inferred. Full original architecture and behavior gates remain open.',inventory_complete=False,full_rewrite_complete=False)
    a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps([{k:x[k] for k in ('group','profile','source_derived_task_bytes')} for x in rows]))
if __name__=='__main__':main()
