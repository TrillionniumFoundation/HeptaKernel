#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static counts of the exact checked, previously qualified ordinary numeric timing images."""
import argparse,hashlib,json,re,subprocess
from pathlib import Path
FAMILIES={
'sign':dict(old='5a8c0a3918acb251add8a05b080dd6edf0207f698db5a7f4ff9d74e56a966420',new='d6ff9bb42beaeef469a93d3be74a0fe16bdbcef36eaf533fe9aada4fb6f37008',C='9f5e245af17bcef13e0fce0face82eaeb939e665af043c551ecb65510c89ebf3',native=['native_linux_sign_extend32_value_v1','native_linux_sign_extend64_value_v1'],c=['original32','original64']),
'wordpart':dict(old='f2088d2e674816db61c69dfa0bb92e87794b2db11d8d88777b496da9fcf76281',new='dd2f9e10757383429eae3b25feb9e9db9c9e9ef2cd1af7eaba8172374b88fccf',C='36d0c2c46ff722f8a945ee413c523ec816c0f6b7460872f1e768fe3b4fdc3a49',native=['native_linux_upper32_value_v1','native_linux_lower32_value_v1','native_linux_upper16_value_v1','native_linux_lower16_value_v1','native_linux_repeat_byte_value_v1','native_linux_repeat_byte_u32_value_v1'],c=['wide_'+str(i) for i in range(6)]),
'swap':dict(old='2183e7d7bbdd295934a1fb03e5e4aceec290bd483b8601227e2edcac584a6405',new='57d15b34e083c614c0583febab84cefc55f89c8b62cee1c38cba6ab21bb7a781',C='25c718eb524dcb4d233becb6207162955e0ee936c784e92b64ad2d533ff3184e',native=['native_linux_swab16_value_v1','native_linux_swab32_value_v1','native_linux_swab64_value_v1','native_linux_swahw32_value_v1','native_linux_swahb32_value_v1'],c=['fallback_'+str(i) for i in range(5)])}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(*a):return subprocess.run(list(map(str,a)),check=True,capture_output=True,text=True,timeout=30).stdout
def count(ins):
    return dict(static_instructions=len(ins),mov_family=sum(m.startswith('mov') for _,m,o in ins),frame_operand_instructions=sum(bool(re.search(r'\([^)]*%(?:rbp|rsp)\b',o)) for _,m,o in ins),frame_non_lea_instructions=sum(not m.startswith('lea') and bool(re.search(r'\([^)]*%(?:rbp|rsp)\b',o)) for _,m,o in ins),calls=sum(m.startswith('call') for _,m,o in ins),returns=sum(m.startswith('ret') for _,m,o in ins),branches=sum(m.startswith('j') for _,m,o in ins))
def inspect(p,symbols,native):
    syms={}
    for line in run('nm','-S','--defined-only',p).splitlines():
        f=line.split()
        if len(f)==4 and f[3] in symbols:syms[f[3]]=(int(f[0],16),int(f[1],16))
    assert set(syms)==set(symbols) and len(set(syms.values()))==len(syms)
    dis=run('objdump','-d','-z','--no-show-raw-insn','-j','.text',p);ins=[]
    for line in dis.splitlines():
        m=re.match(r'^\s*([0-9a-f]+):\s+([\w.]+)\s*(.*)$',line)
        if m:ins.append((int(m[1],16),m[2],m[3]))
    assert ins and len({a for a,_,_ in ins})==len(ins)
    chosen=[];per={}
    for name in symbols:
        base,n=syms[name];region=[x for x in ins if base<=x[0]<base+n];assert region and region[0][0]==base
        chosen.extend(region);per[name]=dict(symbol_bytes=n,**count(region))
    seen={x[0] for x in chosen};assert len(seen)==len(chosen)
    out=dict(sha256=sha(p),export_symbols=per,selected_export_total=dict(symbol_bytes=sum(n for _,n in syms.values()),**count(chosen)))
    if native:
        section=next(x.split() for x in run('objdump','-h',p).splitlines() if len(x.split())>3 and x.split()[1]=='.text');assert int(section[3],16)==ins[0][0]
        out['whole_hia_text']=dict(section_bytes=int(section[2],16),**count(ins));out['outside_export_symbol_ranges']=count([x for x in ins if x[0] not in seen]);assert out['whole_hia_text']['static_instructions']==len(chosen)+out['outside_export_symbol_ranges']['static_instructions']
    return out
def main():
    p=argparse.ArgumentParser();p.add_argument('--report',type=Path,required=True)
    for f in FAMILIES:
        for label in ('old','new','C'):p.add_argument('--'+f+'-'+label.lower(),type=Path,required=True)
    a=p.parse_args();result={}
    for f,meta in FAMILIES.items():
        result[f]={}
        for label in ('old','new','C'):
            image=getattr(a,f+'_'+label.lower());assert sha(image)==meta[label];result[f][label]=inspect(image,meta['c' if label=='C' else 'native'],label!='C')
            if label=='C':assert result[f][label]['selected_export_total']['calls']==0
    out=dict(status='STATIC_SHAPE_ONLY',objdump_version=run('objdump','--version').splitlines()[0],results=result,scope='The exact three prior scoped numeric cost images by SHA256. Native whole .text includes numeric body and native wrappers; C counts only corresponding original selected export symbols (all no internal calls), excludes CRT. Static instruction counts are not dynamic instruction or memory-access counts, frame-operand syntax includes address calculations, and no CPU-cycle attribution, actual system or code generation is attempted.')
    a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
