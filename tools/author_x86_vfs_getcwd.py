"""Author the standalone fixed-resident-root getcwd owner and exact ABI."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_getcwd.hepta'
ABI = ROOT / 'compatibility/native-vfs-getcwd-abi.json'
EXPORT = 'native_vfs_getcwd'
PROFILE = 'hepta.hia.program.link-views.v1'

BODY = '''fn native_vfs_getcwd(saved:readbuf,user:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(saved:readbuf,user:mutbuf)
  saved_length:usize = buffer.len(saved)
  user_length:usize = buffer.len(user)
  saved_extent:usize = const() {"value":128}
  user_extent:usize = const() {"value":4096}
  saved_exact:bool = compare.eq(saved_length,saved_extent)
  user_exact:bool = compare.eq(user_length,user_extent)
  roots_exact:bool = bool.and(saved_exact,user_exact)
  branch roots_exact number(saved,user) invalid()
block number(number_saved:readbuf,number_user:mutbuf)
  number_offset:usize = const() {"value":0}
  number_raw:u64 = call(number_saved,number_offset) {"function":"getcwd_read_word"}
  number_mask:u64 = const() {"value":4294967295}
  number_low:u64 = bit.and(number_raw,number_mask)
  number_getcwd:u64 = const() {"value":79}
  number_supported:bool = compare.eq(number_low,number_getcwd)
  branch number_supported capacity(number_saved,number_user) unknown()
block capacity(capacity_saved:readbuf,capacity_user:mutbuf)
  size_offset:usize = const() {"value":32}
  size_raw:u64 = call(capacity_saved,size_offset) {"function":"getcwd_read_word"}
  size_minimum:u64 = const() {"value":2}
  size_sufficient:bool = compare.ge(size_raw,size_minimum)
  branch size_sufficient address(capacity_saved,capacity_user) range()
block address(address_saved:readbuf,address_user:mutbuf)
  output_offset:usize = const() {"value":24}
  output_raw:u64 = call(address_saved,output_offset) {"function":"getcwd_read_word"}
  window_base:u64 = const() {"value":6291456}
  output_last:u64 = const() {"value":6295550}
  output_above:bool = compare.ge(output_raw,window_base)
  output_below:bool = compare.le(output_raw,output_last)
  output_valid:bool = bool.and(output_above,output_below)
  branch output_valid publish(address_user,output_raw,window_base) fault()
block publish(publish_user:mutbuf,publish_output:u64,publish_base:u64)
  publish_delta:u64 = int.sub.wrap(publish_output,publish_base)
  slash_index:usize = int.cast(publish_delta) {"mode":"wrap"}
  next_byte:usize = const() {"value":1}
  nul_index:usize = int.add.wrap(slash_index,next_byte)
  slash:u8 = const() {"value":47}
  nul:u8 = const() {"value":0}
  _ = buffer.store(publish_user,slash_index,slash)
  _ = buffer.store(publish_user,nul_index,nul)
  result:u64 = const() {"value":2}
  ret(result)
block invalid()
  invalid_result:u64 = const() {"value":18446744073709551594}
  ret(invalid_result)
block unknown()
  unknown_result:u64 = const() {"value":18446744073709551578}
  ret(unknown_result)
block range()
  range_result:u64 = const() {"value":18446744073709551582}
  ret(range_result)
block fault()
  fault_result:u64 = const() {"value":18446744073709551602}
  ret(fault_result)
end
fn getcwd_read_word(word_saved:readbuf,word_offset:usize) -> (u64) effects(read,trap) entry(start)
block start(word_saved:readbuf,word_offset:usize)
  first_byte:u64 = const() {"value":0}
  initial_word:u64 = const() {"value":0}
  jump loop(word_saved,word_offset,first_byte,initial_word)
block loop(loop_saved:readbuf,loop_offset:usize,loop_index:u64,loop_value:u64)
  word_width:u64 = const() {"value":8}
  bytes_remain:bool = compare.lt(loop_index,word_width)
  branch bytes_remain read_byte(loop_saved,loop_offset,loop_index,loop_value) done(loop_value)
block read_byte(byte_saved:readbuf,byte_offset:usize,byte_index:u64,byte_value:u64)
  byte_position:usize = int.cast(byte_index) {"mode":"wrap"}
  byte_address:usize = int.add.wrap(byte_offset,byte_position)
  byte_octet:u8 = buffer.load(byte_saved,byte_address)
  byte_widened:u64 = int.cast(byte_octet) {"mode":"wrap"}
  bits_per_byte:u64 = const() {"value":8}
  byte_shift:u64 = int.mul.wrap(byte_index,bits_per_byte)
  byte_shifted:u64 = int.shl.checked(byte_widened,byte_shift)
  byte_combined:u64 = bit.or(byte_value,byte_shifted)
  byte_one:u64 = const() {"value":1}
  byte_next:u64 = int.add.wrap(byte_index,byte_one)
  jump loop(byte_saved,byte_offset,byte_next,byte_combined)
block done(done_value:u64)
  ret(done_value)
end
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def compose():
    source = (f'hia-asm.v1 {PROFILE} selfhost_elf\nexports({EXPORT})\n' + BODY).encode()
    contract = dict(
        schema='heptakernel.native-vfs-getcwd-abi.v1',
        source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source),
        profile=PROFILE, export=EXPORT,
        arguments=['saved:readbuf', 'user:mutbuf'], root_bytes=[128, 4096],
        result='u64', effects=['read', 'write', 'trap'], effect_mask=14,
        scalar_register_words=4,
        machine_arguments=['rdi=saved.address', 'rsi=saved.length',
                           'rdx=user.address', 'rcx=user.length'],
        machine_result='rax=raw u64 syscall result',
        roots=dict(
            saved=dict(bytes=128, readonly=True, encoding='little-endian u64 words'),
            user=dict(bytes=4096, readonly=False, virtual_window=[0x600000, 0x601000])),
        saved_register_bytes=128, register_offsets=dict(number=0, output=24, size=32),
        syscalls=[79], syscall_number_low32=True, unrelated_registers_ignored=True,
        size=dict(bits=64, interpretation='unsigned long', minimum=2,
                  truncated_to_low32=False, maximum=(1 << 64) - 1,
                  requested_capacity_is_not_a_copy_range=True),
        output=dict(bytes=2, payload_hex='2f00', virtual_base=0x600000,
                    last_valid_address=0x600ffe, pointer_bits=64,
                    bounds_method='base <= output <= window_end - 2; no pointer+size addition',
                    success_changes_only_interval=True, user_reads=0,
                    refusal_preserves_entire_user_view=True),
        statuses=dict(success=2, wrong_root_extent=-22, unsupported_syscall=-38,
                      insufficient_size=-34, output_range_fault=-14),
        precedence=['exact root extents', 'low32 syscall number',
                    'full-width unsigned size >= 2', 'complete two-byte output interval',
                    'publish slash and NUL; return 2'],
        refusal_preserves_all_roots=True, success_preserves_saved_root=True,
        caller_preconditions=dict(accessible_roots=True, nonaliasing_roots=True,
                                  exclusive_stable_snapshot=True,
                                  cwd_is_existing_immutable_resident_root=True),
        overlap=dict(output_may_replace_any_bytes_inside_user=True,
                     no_pathname_input=True, saved_user_aliasing='outside ABI preconditions'),
        closed_graph=dict(objects=1, abi_records=1, imports=0, rel32_calls=0,
                          native_gate_capacity=24, ordinary_contract=1),
        expected_native_record=dict(kind=2, parameters=[6, 7], result=1,
                                    effects=14, register_words=4, calls=0, contract=1),
        shape=dict(functions=len(re.findall(rb'^fn ', source, re.M)),
                   blocks=len(re.findall(rb'^block ', source, re.M)),
                   operation_and_terminator_lines=len(re.findall(rb'^  ', source, re.M)),
                   source_bytes=len(source)),
        scope=dict(fixed_cwd='/', existing_resident_root=True, process_specific_cwd=False,
                   chdir=False, mounts=False, directory_traversal=False,
                   namespace_table=False, inode_slot_storage=False,
                   canonical_vfs_state_argument=False, host_pointers_in_hia=False,
                   actual_user_memory_transport=False, runtime_integrated=False,
                   kernel_entry=False, privileged_instructions=False),
        outstanding_integration=['source-bound native compile and admission',
                                 'ordinary native fixture execution and replay',
                                 'syscall dispatch and saved-result publication',
                                 'guest usercopy and fixed-root cwd admission',
                                 'guest and runtime qualification'],
        runtime_qualified=False, full_linux_acceptance='HOLD')
    return source, contract


def check():
    source, contract = compose()
    for path, expected in ((SOURCE, source), (ABI, encoded(contract))):
        if not path.is_file() or path.read_bytes() != expected:
            raise ValueError(f'{path.relative_to(ROOT)} differs from deterministic author output')
    return contract


def write_with_patch(source, contract):
    patch = ['*** Begin Patch']
    changed = False
    for path, content in ((SOURCE, source), (ABI, encoded(contract))):
        previous = path.read_bytes() if path.exists() else None
        if previous == content:
            continue
        changed = True
        relative = path.relative_to(ROOT).as_posix()
        if previous is None:
            patch.append(f'*** Add File: {relative}')
        else:
            patch.extend((f'*** Update File: {relative}', '@@'))
            patch.extend('-' + line for line in previous.decode().splitlines())
        patch.extend('+' + line for line in content.decode().splitlines())
    if changed:
        patch.append('*** End Patch')
        subprocess.run(['/usr/local/bin/apply_patch'], input='\n'.join(patch) + '\n',
                       text=True, cwd=ROOT, check=True, capture_output=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='compare both artifacts without writes')
    args = parser.parse_args(argv)
    source, contract = compose()
    if not args.check:
        write_with_patch(source, contract)
    check()
    print(json.dumps(dict(status='PASS', source_sha256=sha(source),
                          abi_sha256=sha(encoded(contract)), **contract['shape']), sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
