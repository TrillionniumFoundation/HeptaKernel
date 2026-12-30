#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the actual CRC8 HIA text against independent bit-serial byte models."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import linux_crc8_v1_text as vm
MASK = (1 << 64) - 1
BAD = (-22) & MASK


def bit_byte(value, polynomial, direction):
    for _ in range(8):
        if direction == 'msb':
            top = (value // 128) % 2
            value = (value * 2) % 256
        else:
            top = value % 2
            value //= 2
        if top:
            value ^= polynomial
    return value


def table(poly, direction):
    return bytes(bit_byte(i, poly, direction) for i in range(256))


def stream(data, poly, direction, initial):
    value = initial % 256
    for byte in data:
        value = bit_byte(value ^ byte, poly, direction)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    start = time.monotonic()
    report = dict(status='RUNNING', functional_groups_completed=[],
        population_calls=0, checksum_calls=0, table_bytes_compared=0,
        refusal_calls=0, readonly_alias_calls=0, native_HIA_calls=0,
        original_C_calls=0, compiler_calls=0, library_loads=0,
        source_model_only=True, full_linux_acceptance='HOLD')
    names = ['tools/author_linux_crc8_v1.py', 'tools/author_linux_bitmap_complement_dynamic_v2.py',
        'src/linux_crc8_v1.hepta', 'src/linux_crc8_v1.LICENSE',
        'compatibility/native-linux-crc8-v1-abi.json', 'tests/linux_crc8_v1_text.py',
        'tests/test_linux_crc8_v1_source.py', 'tests/linux_reference/crc8_v1_locked/lib/crc/crc8.c',
        'tests/linux_reference/crc8_v1_locked/include/linux/crc8.h']
    def inputs():
        return {n:dict(bytes=len((ROOT/n).read_bytes()), sha256=hashlib.sha256((ROOT/n).read_bytes()).hexdigest()) for n in names}
    report['source_inputs'] = inputs()
    def checkpoint():
        (args.output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    checkpoint()
    def guard(event, arguments):
        if event.startswith(('subprocess.', 'ctypes.', 'socket.')) or event in ('os.system','os.exec','os.fork','os.posix_spawn'):
            raise RuntimeError('Source model forbids native execution: '+event)
    sys.addaudithook(guard)
    try:
        program = vm.parse((ROOT/'src/linux_crc8_v1.hepta').read_text())
        report['function_blocks'] = {name:len(fn['blocks']) for name,fn in program.items()}
        def populate(direction, raw, length=272, offset=3):
            root = bytearray((i*73+11)%256 for i in range(offset+length+7)); before=bytes(root)
            got = vm.run(program,'native_linux_crc8_populate_'+direction+'_v1',memoryview(root)[offset:offset+length],raw)
            report['population_calls'] += 1
            if length < 256:
                assert got['return']==BAD and bytes(root)==before and got['loads']==got['stores']==[]
                report['refusal_calls'] += 1
            else:
                assert got['return']==0 and root[:offset]==before[:offset] and root[offset+256:]==before[offset+256:]
                assert bytes(root[offset:offset+256])==table(raw%256,direction)
                assert len(got['loads'])==255 and len(got['stores'])==256
                assert {at for at,value in got['stores']}==set(range(256))
                report['table_bytes_compared'] += 256
        def checksum(pool, table_at, data_at, count, initial, wanted, alias=False):
            before=bytes(pool);got=vm.run(program,vm.EXPORTS[2],pool,table_at,data_at,count,initial)
            report['checksum_calls'] += 1; report['readonly_alias_calls'] += int(alias)
            assert got['return']==wanted and bytes(pool)==before and got['stores']==[]
            assert len(got['loads'])==(0 if count==0 or wanted==BAD else 2*count)
            report['refusal_calls'] += int(wanted==BAD)
            return got['return']
        for direction in ['msb','lsb']:
            for poly in range(256):populate(direction,poly)
        report['functional_groups_completed'].append('all_256_polynomials_and_all_256_table_entries')
        for direction in ['msb','lsb']:
            for low in [0,1,7,0xD5,255]:
                for high in [1<<32,1<<63,MASK&~255]:populate(direction,high|low,256,5)
            for length in [0,1,127,254,255]:populate(direction,0x107,length)
        report['functional_groups_completed'].append('raw_u64_polynomials_and_preaccess_short_table_refusals')
        for direction,poly in [('msb',7),('lsb',0xAB)]:
            for initial in range(256):
                for data in [b'',b'\xFF',b'\x01\x80',b'123456789']:
                    pool=b'\xA5'*5+table(poly,direction)+b'\x33'*3+data+b'\xBD'*7
                    checksum(pool,5,264,len(data),(1<<63)|initial,stream(data,poly,direction,initial))
        assert stream(b'123456789',7,'msb',0)==0xF4
        report['functional_groups_completed'].append('all_initial_bytes_and_bit_serial_checksums')
        for raw in [bytes(range(256)),bytes(reversed(range(256))),table(0x31,'msb')]:
            for offset in [0,1,127,128,254,255,256]:
                for count in sorted({0,min(1,256-offset),min(19,256-offset)}):
                    crc=0xA7
                    for byte in raw[offset:offset+count]:crc=raw[crc^byte]
                    checksum(raw,0,offset,count,0x1A7,crc,True)
        report['functional_groups_completed'].append('arbitrary_table_with_exact_and_partial_readonly_aliases')
        for pool in [b'',b'\x03',bytes(range(255))]:
            for offset in [0,1<<32,1<<63,MASK]:checksum(pool,offset,MASK-offset,0,MASK,255)
        report['functional_groups_completed'].append('empty_input_ignores_unused_offsets_without_access')
        pool=bytes(range(256))+b'\x17\x29'
        for table_at,data_at,count in [(3,256,1),(MASK,256,1),(1<<32,256,1),(0,259,1),(0,MASK,1),
                (0,1<<32,1),(0,256,3),(0,256,(1<<32)+1),(0,0,MASK),(0,0,1<<63)]:
            checksum(pool,table_at,data_at,count,7,BAD)
        for length in [0,1,255]:checksum(pool[:length],0,0,1,0,BAD)
        report['functional_groups_completed'].append('full_u64_offsets_and_lengths_never_wrap_or_narrow')
        for direction,poly in [('msb',0xD5),('lsb',0xAB)]:
            data=bytes((i*31+7)%256 for i in range(8193));expected=stream(data,poly,direction,255)
            checksum(table(poly,direction)+data,0,256,len(data),255,expected)
            crc=255
            for start_at,end_at in [(0,1),(1,255),(255,4097),(4097,8193)]:
                part=data[start_at:end_at];crc=checksum(table(poly,direction)+part,0,256,len(part),crc,stream(part,poly,direction,crc))
            assert crc==expected
        report['functional_groups_completed'].append('8193_byte_inputs_and_four_part_streaming_continuation')
        for value in [True,False,-1,MASK+1,1.0,'1']:
            try:vm.run(program,vm.EXPORTS[2],b'',0,0,value,0)
            except ValueError:pass
            else:raise AssertionError('Non-exact u64 metadata accepted')
        assert inputs()==report['source_inputs']
        report['functional_groups_completed'].append('exact_unsigned_metadata_types_and_unchanged_sources')
        report['status']='PASS'
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));traceback.print_exc()
    finally:
        report['elapsed_seconds']=time.monotonic()-start;report['interpreter_counters']=dict(vm.COUNTERS);checkpoint()
    print(json.dumps({k:v for k,v in report.items() if k!='source_inputs'},sort_keys=True))
    raise SystemExit(0 if report['status']=='PASS' else 1)


if __name__=='__main__':main()
