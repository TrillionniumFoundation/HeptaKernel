#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned bounded CP932 table-free branches and original Latin high page only."""
from linux_string_native_v1 import ROOT,sha,run
from linux_nls_cp437_native_v1 import lookupgen
import argparse,re,hashlib,json
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_nls_cp932_finite_values_v1.hepta';TEMPLATE=ROOT/'tests/linux_reference/nls_cp932_finite_locked/template.hepta';EXCERPT=ROOT/'tests/linux_reference/nls_cp932_finite_locked/selected_source.txt';REV='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';BLOB='e5e6270fcca6e142a3e9314843ed1bbe5e694f00';SHA='2523463493b4e4006830dfd4d0d2d4337193d01ae2e96a7ebc2fe475aaf1ce8c'
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':fs/nls/nls_cp932.c');assert sha(raw)==SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==BLOB;return raw.decode()
def read(raw):
    def block(pattern):return re.search(pattern,raw,re.S).group(0)
    encode=block(r'static const unsigned char \*const page_uni2charset\[256\] = \{.*?\};');decode=block(r'static const wchar_t \*page_charset2uni\[256\] = \{.*?\};');hi=block(r'static const unsigned char u2c_00hi\[256 - 0xA0\]\[2\] = \{.*?\};');lower=block(r'static const unsigned char charset2lower\[256\] = \{.*?\};');upper=block(r'static const unsigned char charset2upper\[256\] = \{.*?\};');a=raw.index('static int uni2char(');func=raw[a:raw.index('static struct nls_table table',a)]
    def clean(s):return re.sub(r'/\*.*?\*/','',s[s.index('{'):],flags=re.S)
    ee=[int(x!='NULL') for x in re.findall(r'u2c_[0-9A-Fa-f]+|NULL',clean(encode))];dd=[int(x!='NULL') for x in re.findall(r'c2u_[0-9A-Fa-f]+|NULL',clean(decode))];assert len(ee)==256 and len(dd)==256 and not ee[0];pairs=[int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',clean(hi))];assert len(pairs)<=192;pairs += [0]*(192-len(pairs));latin=[0]*160+[pairs[i]|pairs[i+1]<<8 for i in range(0,192,2)]
    for table,lo in ((lower,True),(upper,False)):
        vals=[int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',clean(table))];assert len(vals)==256;assert vals==[x+32 if lo and 65<=x<=90 else x-32 if not lo and 97<=x<=122 else x for x in range(256)]
    return ee,dd,latin,'\n'.join((encode,decode,hi,lower,upper,func))+'\n'
def generate(raw):
    e,d,l,excerpt=read(raw);return TEMPLATE.read_text().encode()+(lookupgen('encode_present',e,8)+lookupgen('decode_present',d,8)+lookupgen('latin_pair',l,16)).encode(),excerpt
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();s,e=generate(original(a.linux))
    if a.write:SRC.write_bytes(s);EXCERPT.write_text(e)
    assert SRC.read_bytes()==s and EXCERPT.read_text()==e;print(sha(s),sha(e.encode()))
