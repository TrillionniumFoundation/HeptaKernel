#!/usr/bin/env python3
"""Read-only discovery of an exact original object; no subject execution."""
from pathlib import Path
import hashlib
import json
import re
import struct
import subprocess

OBJ = Path('/tmp/heptakernel-8180/results/shared-vm-seed-compile-v1/original.o')
SOURCE = Path('/tmp/heptakernel-8180/results/shared-vm-seed-compile-v1/inputs/source/src/disk_init_shared_vm_seed.hepta')
TOOL = Path('/usr/bin/x86_64-linux-gnu-objdump')
OUT = Path('/tmp/heptakernel-8180/results/shared-vm-seed-stack-inspection-v1')

def ident(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def save(name, raw):
    path = OUT / name
    with path.open('xb') as f:
        f.write(raw)
    assert path.read_bytes() == raw
    return {'path': str(path), **ident(raw)}

raw = OBJ.read_bytes()
source = SOURCE.read_bytes()
tool = TOOL.read_bytes()
assert ident(raw)['sha256'] == '6f628d64649250aa43feb1786d860dceaeb33649d8edfe471a9eddf85e94a2d5'
assert ident(source)['git_blob'] == '55575752a972bad512dfb0aec52dc80260ca6d60'
assert ident(tool)['sha256'] == '96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f'
h = struct.unpack_from('<HHIQQQIHHHHHH', raw, 16)
assert raw[:16] == b'\x7fELF\x02\x01\x01' + b'\0' * 9
assert h[:5] == (1, 62, 1, 0, 0) and h[5] + h[11] * 64 == len(raw)
row = struct.unpack_from('<IIQQQQIIQQ', raw, h[5] + 64)
text = raw[row[4]:row[4] + row[5]]
assert len(text) == 38431 and ident(text)['sha256'] == '4905f4d2cf11afeef0eac519510665c3a8aa10c016190ba783ee40ea71401348'
assert not OUT.exists()
OUT.mkdir(parents=True)
commands = []
for name, argv in [('objdump-version', [str(TOOL), '--version']),
                   ('objdump-text', [str(TOOL), '-d', '-z', '-w', '-M', 'intel', '--insn-width=16', str(OBJ)])]:
    p = subprocess.run(argv, capture_output=True, timeout=30, check=False, env={'PATH': '', 'LC_ALL': 'C'})
    rec = {'argv': argv, 'environment': {'PATH': '', 'LC_ALL': 'C'}, 'exit_code': p.returncode,
           'stdout': save(name + '.stdout', p.stdout), 'stderr': save(name + '.stderr', p.stderr)}
    commands.append(rec)
    assert p.returncode == 0 and p.stderr == b''
    if name == 'objdump-text':
        output = p.stdout.decode('ascii')
decoded = {}
cursor = 0
for line in output.splitlines():
    m = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$', line)
    if m is None:
        continue
    at, encoded = int(m[1], 16), bytes.fromhex(m[2])
    parts = m[3].split('#', 1)[0].strip().split(None, 1)
    assert at == cursor and 0 < len(encoded) <= 15 and text[at:at + len(encoded)] == encoded and parts
    decoded[at] = (encoded, parts[0], parts[1] if len(parts) == 2 else '')
    cursor += len(encoded)
assert cursor == len(text)
calls = []
for at, (encoded, op, operands) in decoded.items():
    if op == 'call':
        assert len(encoded) == 5 and encoded[0] == 0xe8
        target = at + 5 + int.from_bytes(encoded[1:], 'little', signed=True)
        assert target in decoded and target == int(operands.split()[0], 16)
        calls.append({'address': at, 'target': target, 'raw_hex': encoded.hex()})
source_names = [n.decode() for n in re.findall(rb'^fn ([A-Za-z_0-9]+)\(', source, re.M)]
starts = sorted({row['target'] for row in calls}) + [38340]
assert len(source_names) == 15 and len(starts) == 16 and starts == sorted(set(starts)) and starts[0] == 0
assert len(calls) == 115 and source.count(b' = call(') == 114
assert all(decoded[at][0] == b'\x55' and decoded[at][1:] == ('push', 'rbp') for at in starts)
traps = [at for at, (encoded, op, operands) in decoded.items() if op == 'ud2']
assert all(decoded[at][0] == b'\x0f\x0b' for at in traps)
record = {'schema': 'heptakernel.shared-vm-seed-static-object-discovery.v1', 'status': 'PASS',
          'scope': 'Complete original text and direct-call target discovery only; no stack bound claimed yet.',
          'source': ident(source), 'original_object': ident(raw), 'text': ident(text), 'objdump': ident(tool),
          'commands': commands, 'instructions': len(decoded), 'function_starts': starts,
          'source_function_names': source_names, 'local_source_call_sites': 114,
          'native_direct_calls': calls, 'trap_sites': traps,
          'branches': sum(op.startswith('j') for _, op, _ in decoded.values()),
          'unknown_instruction_semantics_not_yet_analyzed': True,
          'compiler_invocations': 0, 'linker_invocations': 0, 'subject_entries': 0,
          'native_library_loads': 0, 'prelink_entries': 0, 'guest_runs': 0, 'read_only_objdump_invocations': 2}
assert OBJ.read_bytes() == raw and SOURCE.read_bytes() == source and TOOL.read_bytes() == tool
receipt = save('report.json', (json.dumps(record, indent=2, sort_keys=True) + '\n').encode())
print(json.dumps({'status': 'PASS', 'receipt': receipt, 'instructions': len(decoded), 'functions': len(starts),
                  'function_starts': starts, 'calls': len(calls), 'traps': len(traps), 'subject_entries': 0}))
