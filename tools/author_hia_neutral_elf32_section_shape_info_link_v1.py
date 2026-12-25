#!/usr/bin/env python3
"""Only distinct finite neutral shape profile: SHT_REL can carry exact SHF_INFO_LINK."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
base=R/'src/hia_neutral_elf32_section_shape_stack_alt_v1.hepta'
out=R/'src/hia_neutral_elf32_section_shape_info_link_v1.hepta'
old=base.read_bytes();assert hashlib.sha256(old).hexdigest()=='50784c6a9a4ac8650c9ae2ef638ccf6eb7d342aa12b92c335342e7062e67d1e6'
name=b'native_hia_neutral_elf32_section_shape_v1';new_name=b'native_hia_neutral_elf32_section_shape_info_link_v1'
assert old.count(name)==2
raw=old.replace(name,new_name)
needle=b'  v167:bool = bool.or(v155,v166)\n'
assert raw.count(needle)==1
# Old v163 means type==SHT_REL. Only additional exact flag=0x40;
# existing independent rel_pass still validates link/info/entry size and target.
raw=raw.replace(needle,b'  infoflag:u64 = const() {"value":64}\n  infoexact:bool = compare.eq(v130,infoflag)\n  rel_info:bool = bool.and(v163,infoexact)\n  old_shape:bool = bool.or(v155,v166)\n  v167:bool = bool.or(old_shape,rel_info)\n')
ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args()
if a.check:assert out.read_bytes()==raw
else:out.write_bytes(raw)
print(hashlib.sha256(raw).hexdigest())
