#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent original-list grammar with whole-integer bitmap state."""
from __future__ import annotations

MASK=(1<<64)-1
U32=(1<<32)-1
INVALID=(-22)&MASK
RANGE=(-34)&MASK
OVERFLOW=(-75)&MASK
EXPORT='native_linux_bitmap_parselist64_v1'
SPACES=frozenset((9,10,11,12,13,32,160))
SEPARATORS=SPACES|{44}


def case(name,text,nbits=128,*,output=None,text_offset=0,text_length=None,output_offset=0,output_length=None):
    text=bytes(text);output=b'\xA5'*24 if output is None else bytes(output)
    return dict(id=name,nbits=nbits,roots_hex=[text.hex(),output.hex()],
        views=[dict(root=0,offset=text_offset,length=len(text)-text_offset if text_length is None else text_length),
               dict(root=1,offset=output_offset,length=len(output)-output_offset if output_length is None else output_length)])


def shape(text_length,output_length,raw_nbits):
    assert all(type(v) is int and 0<=v<=MASK for v in (text_length,output_length,raw_nbits))
    bits=raw_nbits&U32;required=((bits+63)//64)*8
    return text_length<=4096 and output_length<=4096 and bits<=32768 and required<=output_length


class ParseFailure(Exception):
    def __init__(self,status):self.status=status


def get_number(text,position,last,*,accept_2pow32=False):
    if text[position]==ord('N'):return last,position+1
    begin=position;value=0;overflow=False
    while ord('0')<=text[position]<=ord('9'):
        value=value*10+text[position]-ord('0')
        if value>U32+int(accept_2pow32):overflow=True
        # C's independent uint64-overflow flag prevents modulo wrap acceptance.
        if overflow:value=U32+2
        position+=1
    if position==begin:raise ParseFailure(INVALID)
    if overflow:raise ParseFailure(OVERFLOW)
    return value&U32,position


def end_region(byte):return byte in SEPARATORS or byte==0


def region(text,position,bits,*,accept_2pow32=False,require_group_delimiter=False):
    last=(bits-1)&U32
    def number(at):return get_number(text,at,last,accept_2pow32=accept_2pow32)
    if text[position:position+3].lower()==b'all':
        first,end=0,last;position+=3
    else:
        first,position=number(position)
        if end_region(text[position]):
            end=first;off=group=(end+1)&U32
            return first,end,off,group,None if text[position] in (0,10) else position
        if text[position]!=ord('-'):raise ParseFailure(INVALID)
        end,position=number(position+1)
    if end_region(text[position]):
        off=group=(end+1)&U32
        return first,end,off,group,None if text[position] in (0,10) else position
    if text[position]!=ord(':'):raise ParseFailure(INVALID)
    off,position=number(position+1)
    if text[position]!=ord('/'):raise ParseFailure(INVALID)
    group,position=number(position+1)
    if require_group_delimiter and not end_region(text[position]):raise ParseFailure(INVALID)
    return first,end,off,group,position


VARIANTS=('skips-initial-zero','no-u32-group-wrap','leading-newline-stops',
          'requires-group-delimiter','raw-bits','format-error-as-range','accepts-2pow32')


def model(row,*,variant=None):
    assert variant is None or variant in VARIANTS
    assert type(row['nbits']) is int and 0<=row['nbits']<=MASK
    roots=[bytes.fromhex(s) for s in row['roots_hex']]
    assert len(roots)==len(row['views'])==2
    for index,view in enumerate(row['views']):
        assert set(view)=={'root','offset','length'} and view['root']==index
        assert all(type(v) is int for v in view.values())
        assert 0<=view['offset']<=len(roots[index]) and 0<=view['length']<=len(roots[index])-view['offset']
    source,destination=row['views'];bits=row['nbits'] if variant=='raw-bits' else row['nbits']&U32
    required=((bits+63)//64)*8
    text=roots[0][source['offset']:source['offset']+source['length']]
    terminator=text.find(b'\0')
    ok=(source['length']<=4096 and destination['length']<=4096 and bits<=32768 and
        required<=destination['length'] and terminator>=0)
    changed=bytearray(roots[1]);status=INVALID;groups=0;regions=0;wrapped_steps=0;set_value=0
    if ok:
        text=text[:terminator+1];position=0;status=0
        if variant=='skips-initial-zero':
            set_value=int.from_bytes(roots[1][destination['offset']:destination['offset']+required],'little')
        try:
            while position is not None:
                while text[position] in SEPARATORS and not (variant=='leading-newline-stops' and text[position]==10):position+=1
                if text[position] in (0,10):break
                first,end,off,group,position=region(text,position,bits,
                    accept_2pow32=variant=='accepts-2pow32',require_group_delimiter=variant=='requires-group-delimiter')
                if first>end or group==0 or off>group:
                    raise ParseFailure(RANGE if variant=='format-error-as-range' else INVALID)
                if end>=bits:raise ParseFailure(RANGE)
                regions+=1;current=first;iterations=0
                while current<=end:
                    used=min(end-current+1,off)
                    set_value|=((1<<used)-1)<<current
                    following=current+group if variant=='no-u32-group-wrap' else (current+group)&U32
                    wrapped_steps+=following<current
                    current=following;groups+=1;iterations+=1
                    assert iterations<=32768,'Bounded original uint32 group walk exceeded its finite interval'
        except ParseFailure as error:status=error.status
        begin=destination['offset'];changed[begin:begin+required]=set_value.to_bytes(required,'little')
    return dict(return_u64=status,roots_after_hex=[roots[0].hex(),changed.hex()],admitted=ok,
                original_c_admitted=ok,normalized_bits=bits,required_bytes=required if ok else None,
                nul_offset=terminator if ok else None,committed_regions=regions,group_steps=groups,
                wrapped_group_steps=wrapped_steps)


def cases():
    grammar=(b'',b', ,\t',b'0',b'1',b'63',b'64',b'65',b'0-7',b'7-0',b'0-7:1/2',
        b'9-38:4/10',b'all',b'ALL',b'aLl',b'N',b'0-N',b'all:1/2',b'all:0/1',
        b'0:1/2',b'0-7:2/0',b'0-7:3/2',b'0-7:1/2x',b'0-7:1/2,N',b'0-7:1/2N',
        b'0,2,4,6',b'0 2 4 6',b',0,,2,',b'1\n6',b'\n1',b'\n\n1\n6',b'0-7:1/2\n6',
        b'0-0\n1',b'0-0:1/1\n1',
        b'-1',b'+1',b'00',b'01',b'0x10',b'1-',b'allx',b'ALL:1/2',b'n',b'all:N/N',
        b'4294967295',b'4294967296',b'18446744073709551615',b'18446744073709551616',
        b'64-64:1/4294967295',b'64-64:0/4294967295',b'64-70:3/4294967294',
        b'64-70:4294967295/4294967295',b'0-7:1/4294967296',b'0-7:4294967296/1')
    for bits in (0,1,7,8,31,32,63,64,65,127,128,129,32768):
        needed=((bits+63)//64)*8
        for index,text in enumerate(grammar):
            yield case(f'grammar/{bits}/{index}',text+b'\0',bits,output=b'\xD5'*(needed+8 if needed<4096 else needed))
    for byte in range(256):
        for index,template in enumerate((b'%c',b'0%c',b'0-%c',b'0-7:%c/2',b'0-7:1/%c',b'%c0',b'0-7:1/2%c')):
            yield case(f'byte-grammar/{byte}/{index}',template%byte+b'\0',128)
    for high in (0,1<<32,1<<63,MASK&~U32):
        for low in (0,1,63,64,65,128,32767,32768,32769,U32):
            yield case(f'carrier/{high}/{low}',b'all\0',high|low,output=b'\xF3'*4096)
    for text_length in (0,1,2,3,4,7,8,16):
        for output_length in (0,1,7,8,9,15,16,17,24):
            for bits in (0,1,64,65,129):
                yield case(f'extent/{text_length}/{output_length}/{bits}',b'1,3,7\0'+b'x'*10,
                    bits,text_length=text_length,output=b'\xC9'*24,output_length=output_length)
    for source_offset in range(8):
        for output_offset in range(8):
            yield case(f'views/{source_offset}/{output_offset}',b'x'*source_offset+b'1-63:2/5\0TAIL',65,
                text_offset=source_offset,output=b'\xA7'*40,output_offset=output_offset,output_length=24)
    for length in (4095,4096,4097):
        for output_length in (4096,4097):
            yield case(f'caps/{length}/{output_length}',b' '*max(0,length-1)+b'\0',0,output=b'\xEF'*output_length)


def protected_cases():
    for bits in (0,1,7,8,63,64,65,127,128,32768):
        needed=((bits+63)//64)*8
        for index,text in enumerate((b'\0',b'all\0',b'0-N\0',b'0-7:1/2x\0',b'\n\0',b'N\0')):
            yield case(f'protected/{bits}/{index}',text,bits,output=b'\xD5'*needed)
            if needed:yield case(f'protected/short-map/{bits}/{index}',text,bits,output=b'\xD5'*(needed-1))
        for length in (0,1,2,3):
            yield case(f'protected/missing-nul/{bits}/{length}',b'all'[:length],bits,output=b'\xD5'*needed)


def raw_pointer_cases():
    for text_length in (0,1,4096,4097,MASK):
        for output_length in (0,1,8,4096,4097,MASK):
            for bits in (0,1,1<<32,(1<<32)+65,32769,MASK):
                if shape(text_length,output_length,bits) and text_length:continue
                yield dict(id=f'raw/{text_length}/{output_length}/{bits}',text_length=text_length,
                           output_length=output_length,nbits=bits,expected_return=INVALID)


def persistent_cases():
    source=(b'all\0xxxxxxxxxxxx').ljust(40,b'x');output=b'\xD5'*24;rows=[]
    plan=((b'all\0',65,24),(b'0-7:1/2x\0',65,24),(b'1,3\0',65,15),(b'N\0',65,24),
          (b'all\0',0,24),(b'64-64:1/4294967295\0',128,24),(b'\n1\0',128,24),
          (b'0\0',1<<32,24),(b'all\0',(1<<32)+65,24),(b'\0',65,24))
    for index,(text,bits,length) in enumerate(plan):
        changed=bytearray(source);updates=[]
        for at,byte in enumerate(text):
            if changed[at]!=byte:updates.append(dict(root=0,offset=at,value=byte));changed[at]=byte
        source=bytes(changed)
        row=case(f'retained/{index}',source,bits,output=output,output_length=length);row['caller_updates']=updates
        rows.append(row);output=bytes.fromhex(model(row)['roots_after_hex'][1])
    return rows


def variants(source):
    grouped=next(line for line in source.splitlines() if line.startswith('  jump check_region(group_complete_'))
    grouped_check='''  group_complete_delimiter_offset:usize = int.cast(group_complete_position) {"mode":"wrap"}
  group_complete_delimiter_u8:u8 = buffer.load(group_complete_text,group_complete_delimiter_offset)
  group_complete_delimiter:u64 = int.cast(group_complete_delimiter_u8) {"mode":"wrap"}
  group_complete_separator:u64 = call(group_complete_delimiter) {"function":"bitmap_list_separator_v1"}
  group_complete_zero:u64 = const() {"value":0}
  group_complete_is_separator:bool = compare.ne(group_complete_separator,group_complete_zero)
  group_complete_is_nul:bool = compare.eq(group_complete_delimiter,group_complete_zero)
  group_complete_delimited:bool = bool.or(group_complete_is_separator,group_complete_is_nul)
  branch group_complete_delimited '''+grouped.removeprefix('  jump ')+' invalid()'
    format_line=next(line for line in source.splitlines() if line.startswith('  branch check_region_format_ok '))
    items=(
      ('skips-initial-zero',
       '  begin_clear_status:u64 = call(begin_bitmap,begin_bits) {"function":"native_linux_bitmap_zero64_v1"}',
       '  begin_clear_status:u64 = call(begin_bitmap,begin_zero) {"function":"native_linux_bitmap_zero64_v1"}',
       case('incorrect/initial-zero',b'0\0',65)),
      ('no-u32-group-wrap','  advance_next:u64 = bit.and(advance_sum,advance_mask)',
       '  advance_next:u64 = int.cast(advance_sum) {"mode":"wrap"}',
       case('incorrect/group-wrap',b'64-64:1/4294967295\0',128)),
      ('leading-newline-stops','  find_is_separator:bool = compare.ne(find_separator,find_zero)',
       '  find_separator_nonzero:bool = compare.ne(find_separator,find_zero)\n'
       '  find_not_newline:bool = compare.ne(find_byte,find_newline)\n'
       '  find_is_separator:bool = bool.and(find_separator_nonzero,find_not_newline)',
       case('incorrect/leading-newline',b'\n1\0',65)),
      ('requires-group-delimiter',grouped,grouped_check,
       case('incorrect/group-delimiter',b'0-7:1/2x\0',65)),
      ('raw-bits','  normalize_bits:u64 = bit.and(normalize_raw_bits,normalize_mask)',
       '  normalize_bits:u64 = int.cast(normalize_raw_bits) {"mode":"wrap"}',
       case('incorrect/bits-carrier',b'0\0',(1<<32)+1)),
      ('format-error-as-range',format_line,format_line.removesuffix('invalid()')+'range()',
       case('incorrect/error-precedence',b'all\0',0)),
      ('accepts-2pow32','  accumulate_maximum:u64 = const() {"value":4294967295}',
       '  accumulate_maximum:u64 = const() {"value":4294967296}',
       case('incorrect/decimal-u32',b'4294967296\0',65)),
    )
    assert tuple(item[0] for item in items)==VARIANTS
    for name,before,after,witness in items:
        assert source.count(before)==1,name
        yield name,source.replace(before,after,1),witness


def incorrect_outcome(name,witness):return model(witness,variant=name)
