#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author four checked Linux string-copy/concatenation operations in HIA."""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/linux_string_copy_v1.hepta'
CONTRACT=ROOT/'compatibility/native-linux-string-copy-v1-abi.json'
MASK=(1<<64)-1
MAXIMUM=(1<<63)-1
INVALID=(-256)&MASK
NAMES=('strcpy','stpcpy','strcat','strncat')
EXPORTS={'native_linux_'+n+'_v1':dict(parameters=[6,7]+([1] if n=='strncat' else []),effects=14) for n in NAMES}

def source():
    result='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'
    for mode,name in enumerate(NAMES):
        params='source:readbuf,destination:mutbuf'+(',count:u64' if name=='strncat' else '')
        result+=f'fn native_linux_{name}_v1({params}) -> (u64) effects(read,write,trap) entry(start)\nblock start({params})\n'
        if name=='strncat':
            result+='''  count_zero:u64 = const() {"value":0}
  no_copy:bool = compare.eq(count,count_zero)
  branch no_copy unchanged() counted(source,destination,count)
block unchanged()
  unchanged_result:u64 = const() {"value":0}
  ret(unchanged_result)
block counted(source:readbuf,destination:mutbuf,count:u64)
'''
        else:result+=f'  count:u64 = const() {{"value":{MASK}}}\n'
        result+=f'''  mode:u64 = const() {{"value":{mode}}}
  result:u64 = call(source,destination,count,mode) {{"function":"copy_string"}}
  ret(result)
end
'''
    result+='''fn copy_string(source:readbuf,destination:mutbuf,count:u64,mode:u64) -> (u64) effects(read,write,trap) entry(start)
block start(source:readbuf,destination:mutbuf,count:u64,mode:u64)
  source_extent:usize = buffer.len(source)
  destination_extent:usize = buffer.len(destination)
  source_length:u64 = int.cast(source_extent) {"mode":"wrap"}
  destination_length:u64 = int.cast(destination_extent) {"mode":"wrap"}
  maximum:u64 = const() {"value":9223372036854775807}
  source_ok:bool = compare.le(source_length,maximum)
  destination_ok:bool = compare.le(destination_length,maximum)
  shape_ok:bool = bool.and(source_ok,destination_ok)
  branch shape_ok choose(source,destination,count,mode) invalid()
block choose(source:readbuf,destination:mutbuf,count:u64,mode:u64)
  append_mode:u64 = const() {"value":2}
  append:bool = compare.ge(mode,append_mode)
  initial:u64 = const() {"value":0}
  branch append destination_scan(source,destination,count,mode,initial) source_scan(source,destination,count,mode,initial,initial)
block destination_scan(source:readbuf,destination:mutbuf,count:u64,mode:u64,position:u64)
  extent:usize = buffer.len(destination)
  length:u64 = int.cast(extent) {"mode":"wrap"}
  inside:bool = compare.lt(position,length)
  branch inside destination_load(source,destination,count,mode,position) invalid()
block destination_load(source:readbuf,destination:mutbuf,count:u64,mode:u64,position:u64)
  at:usize = int.cast(position) {"mode":"wrap"}
  byte:u8 = buffer.load(destination,at)
  zero:u8 = const() {"value":0}
  ended:bool = compare.eq(byte,zero)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(position,one)
  initial:u64 = const() {"value":0}
  branch ended source_scan(source,destination,count,mode,position,initial) destination_scan(source,destination,count,mode,next)
block source_scan(source:readbuf,destination:mutbuf,count:u64,mode:u64,start:u64,index:u64)
  needed:bool = compare.lt(index,count)
  branch needed source_bounds(source,destination,count,mode,start,index) capacity(source,destination,mode,start,index)
block source_bounds(source:readbuf,destination:mutbuf,count:u64,mode:u64,start:u64,index:u64)
  extent:usize = buffer.len(source)
  length:u64 = int.cast(extent) {"mode":"wrap"}
  inside:bool = compare.lt(index,length)
  branch inside source_load(source,destination,count,mode,start,index) invalid()
block source_load(source:readbuf,destination:mutbuf,count:u64,mode:u64,start:u64,index:u64)
  at:usize = int.cast(index) {"mode":"wrap"}
  byte:u8 = buffer.load(source,at)
  zero:u8 = const() {"value":0}
  ended:bool = compare.eq(byte,zero)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(index,one)
  branch ended capacity(source,destination,mode,start,index) source_scan(source,destination,count,mode,start,next)
block capacity(source:readbuf,destination:mutbuf,mode:u64,start:u64,copied:u64)
  extent:usize = buffer.len(destination)
  length:u64 = int.cast(extent) {"mode":"wrap"}
  remaining:u64 = int.sub.wrap(length,start)
  fits:bool = compare.lt(copied,remaining)
  initial:u64 = const() {"value":0}
  branch fits copy(source,destination,mode,start,copied,initial) invalid()
block copy(source:readbuf,destination:mutbuf,mode:u64,start:u64,copied:u64,index:u64)
  more:bool = compare.lt(index,copied)
  branch more store(source,destination,mode,start,copied,index) finish(destination,mode,start,copied)
block store(source:readbuf,destination:mutbuf,mode:u64,start:u64,copied:u64,index:u64)
  source_at:usize = int.cast(index) {"mode":"wrap"}
  position:u64 = int.add.wrap(start,index)
  destination_at:usize = int.cast(position) {"mode":"wrap"}
  byte:u8 = buffer.load(source,source_at)
  _ = buffer.store(destination,destination_at,byte)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(index,one)
  jump copy(source,destination,mode,start,copied,next)
block finish(destination:mutbuf,mode:u64,start:u64,copied:u64)
  end_position:u64 = int.add.wrap(start,copied)
  at:usize = int.cast(end_position) {"mode":"wrap"}
  terminator:u8 = const() {"value":0}
  _ = buffer.store(destination,at,terminator)
  end_mode:u64 = const() {"value":1}
  return_end:bool = compare.eq(mode,end_mode)
  beginning:u64 = const() {"value":0}
  answer:u64 = select(return_end,end_position,beginning)
  ret(answer)
block invalid()
  invalid_result:u64 = const() {"value":18446744073709551360}
  ret(invalid_result)
end
'''
    chunks=[];number=0
    for match in re.finditer(r'(?m)^block (\w+)\(([^\n]*)\)\n([\s\S]*?)(?=^block |^end$)',result):
        label,parameters,body=match.groups()
        if label=='start':continue
        names=re.findall(r'\b([A-Za-z_]\w*):[A-Za-z0-9_]+',parameters+'\n'+body)
        rename={name:f'b{number}_{name}' for name in names if name!='_'};number+=1
        substitute=lambda text:re.sub(r'"(?:\\.|[^"\\])*"|\b[A-Za-z_]\w*\b',lambda m:rename.get(m[0],m[0]),text)
        chunks.append((match.start(),match.end(),f'block {label}({substitute(parameters)})\n{substitute(body)}'))
    for begin,end,changed in reversed(chunks):result=result[:begin]+changed+result[end:]
    return result

def contract():
    return dict(schema='heptakernel.native-linux-string-copy-v1-abi.v1',source='src/linux_string_copy_v1.hepta',
        profile='hepta.hia.program.disjoint.v1',word_bits=64,exports=EXPORTS,
        parameter_order=['source:readbuf','destination:mutbuf','strncat only: count:u64'],maximum_root_bytes=MAXIMUM,
        invalid_result=INVALID,invalid_result_signed=-256,
        success_result='destination-relative byte offset: stpcpy returns its new NUL offset; other entries return zero',
        count_semantics='strncat retains the complete u64 count, limits source non-NUL bytes, and always stores a final NUL when count is nonzero',
        zero_count='strncat count zero returns zero before inspecting either view and performs no payload access',
        admission='all required source bytes and the complete destination write span are admitted before the first store; concatenation requires a destination NUL',
        failure_preserves_destination=True,unused_suffixes_not_read=True,overlapping_roots_supported=False,
        source_stability_required=True,destination_exclusive=True,
        root_access='synchronous accessible disjoint borrowed views; normal memory only',
        linux_reference='tests/linux_reference/bitmap_replace_locked/lib/string.c',
        linux_reference_lock='compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json',
        linux_reference_definitions=list(NAMES),mmio_supported=False,default_runtime_integrated=False,full_linux_acceptance='HOLD')

def check():
    if SOURCE.read_text()!=source() or CONTRACT.read_text()!=json.dumps(contract(),sort_keys=True,indent=2)+'\n':
        raise ValueError('Authored HIA source or ABI contract differs')
    return dict(status='PASS',exports=len(EXPORTS),source_bytes=len(source().encode()),subject_calls=0)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true')
    if p.parse_args().check:print(json.dumps(check()))
    else:SOURCE.write_text(source());CONTRACT.write_text(json.dumps(contract(),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
