#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned explicit finite supplied-value CP936/949/950 profiles; no large mapping tables."""
from linux_string_native_v1 import ROOT,sha,run
from linux_nls_cp437_native_v1 import lookupgen
import argparse,re,hashlib
from pathlib import Path
assert __debug__
BASE=ROOT/'tests/linux_reference/nls_eastasia_finite_locked';TEMPLATE=BASE/'template.hepta';REV='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
PINS={'cp936':('bae559804b68f4ba6bd92839cbdfb986d9eecba2ff6fcb004c8270e48619bbaa','91d0a15fd7f927e3e8ec6b31024d767f6dae408e'),'cp949':('4d65be6666ab015061bd1a17d5a5975e55ddb98661883e275e5a7e9ec233cfb3','3ae03c76d59c3790cd7c5527e39af054258aa479'),'cp950':('f62656fa23f1cd3dd2c6153d34bd68a11079e06323f5ec5776d5fe213bc0a2f9','e968aa80198daea74acb06aaba020421ecf85283')}
def original(linux,tag):
    s,b=PINS[tag];raw=run('git','-C',str(linux),'show',REV+':fs/nls/nls_'+tag+'.c');assert sha(raw)==s and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==b;return raw.decode()
def read(raw,tag):
    def block(pattern):return re.search(pattern,raw,re.S).group(0)
    e=block(r'static const unsigned char \*const page_uni2charset\[256\] = \{.*?\};');d=block(r'static const wchar_t \*page_charset2uni\[256\] = \{.*?\};');lo=block(r'static const unsigned char charset2lower\[256\] = \{.*?\};');up=block(r'static const unsigned char charset2upper\[256\] = \{.*?\};');a=raw.index('static int uni2char(');func=raw[a:raw.index('static struct nls_table table',a)]
    def clean(s):return re.sub(r'/\*.*?\*/','',s[s.index('{'):],flags=re.S)
    ee=[int(x!='NULL') for x in re.findall(r'u2c_[0-9A-Fa-f]+|NULL',clean(e))];dd=[int(x!='NULL') for x in re.findall(r'c2u_[0-9A-Fa-f]+|NULL',clean(d))];assert len(ee)==len(dd)==256 and ee[0]==int(tag=='cp936')
    page=''
    if tag=='cp936':
        page=block(r'static const unsigned char u2c_00\[512\] = \{.*?\};');p=[int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',clean(page))];assert len(p)<=512;p += [0]*(512-len(p));pairs=[p[i]|p[i+1]<<8 for i in range(0,512,2)]
    else:pairs=[0]*256
    for tbl,lower in ((lo,True),(up,False)):
        vals=[int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',clean(tbl))];assert len(vals)==256;assert vals==[x+32 if lower and 65<=x<=90 else x-32 if not lower and 97<=x<=122 else x for x in range(256)]
    return ee,dd,pairs,'\n'.join((e,d,page,lo,up,func))+'\n'
def generate(raw,tag):
    e,d,l,excerpt=read(raw,tag);s=TEMPLATE.read_text().replace('PROFILE',tag).replace('IS936','true' if tag=='cp936' else 'false');s+=lookupgen('encode_present',e,8)+lookupgen('decode_present',d,8)
    if any(l):s+=lookupgen('latin_pair',l,16)
    else:s+='fn lookup_latin_pair(raw:u64) -> (u64) effects(trap) entry(start)\nblock start(raw:u64)\n  zero:u64 = const() {"value":0}\n  ret(zero)\nend\n'
    return s.encode(),excerpt
def paths(tag):return ROOT/'src'/('linux_nls_'+tag+'_finite_values_v1.hepta'),BASE/(tag+'_selected_source.txt')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--profile',choices=sorted(PINS),required=True);p.add_argument('--write',action='store_true');a=p.parse_args();tag=a.profile;s,e=generate(original(a.linux,tag),tag);sp,ep=paths(tag)
    if a.write:sp.write_bytes(s);ep.write_text(e)
    assert sp.read_bytes()==s and ep.read_text()==e;print(tag,sha(s),sha(e.encode()))
