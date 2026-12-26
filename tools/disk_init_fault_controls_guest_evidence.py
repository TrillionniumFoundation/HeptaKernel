#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved execution-trace checks for the explicit fault candidate."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re

TRACE = re.compile(r'^Trace ([0-9]+): 0x[0-9a-f]+ \[([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)/([0-9a-f]+)\](?: ([A-Za-z_][A-Za-z0-9_]*))? ?$', re.M | re.I)
CHAIN = ('controls-enter', 'controls-return', 'publish-enter', 'publish-return', 'stop-enter', 'stop-return')
REGISTERS = ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp',
             'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
             'rip', 'rfl', 'cr0', 'cr2', 'cr3', 'cr4')

def require(value, message):
    if not value:
        raise ValueError(message)

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def filter_spec(points):
    require(set(points) == set(CHAIN) | {'controls-refused'}, 'Trace point inventory differs')
    require(len(set(points.values())) == len(points) and
            all(type(value) is int and 0 < value < (1 << 64) for value in points.values()),
            'Trace points overlap or have invalid addresses')
    return ','.join('0x%x+1' % points[name] for name in (*CHAIN, 'controls-refused'))

def trace(raw, points, expected, expected_registers):
    """All filtered TB entries must be accounted for, with actual CPU state."""
    filter_spec(points)
    require(tuple(expected) in ((), CHAIN), 'Unknown trace scenario')
    require(set(expected_registers) == set(expected), 'Trace CPU expectation inventory differs')
    text = raw.decode('utf-8') if isinstance(raw, bytes) else raw
    require(type(text) is str, 'Trace must be text')
    matches = list(TRACE.finditer(text))
    require(len(matches) == len(re.findall(r'^[ \t]*Trace\b', text, re.M | re.I)),
            'Malformed execution trace record')
    by_address = {address: name for name, address in points.items()}
    observed = []
    for index, match in enumerate(matches):
        require(int(match[1]) == 0, 'Trace came from another CPU')
        address = int(match[3], 16)
        require(address in by_address, 'Execution trace contains an undeclared address')
        name = by_address[address]
        labels = {'controls-enter': 'native_disk_init_fault_controls',
                  'publish-enter': 'native_disk_init_fault_publish', 'stop-enter': 'native_disk_init_stop_start'}
        require((match[6] or '') == labels.get(name, ''), 'Trace ELF symbol annotation differs')
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        block = text[match.end():end]
        state = {}
        for register in REGISTERS:
            values = re.findall(r'\b' + register + r'\s*=([0-9a-f]+)', block, re.I)
            require(len(values) == 1, 'Trace CPU field missing or repeated: ' + register)
            state[register] = int(values[0], 16)
        cpl = re.findall(r'\bCPL=([0-3])\b', block)
        require(cpl == ['0'] and state['rip'] == address,
                'Trace CPU origin or instruction pointer differs')
        require(name in expected_registers, 'Unexpected native trace boundary: ' + name)
        for register, value in expected_registers[name].items():
            require(register in state and state[register] == value,
                    'Trace native argument/result differs: ' + name + '/' + register)
        observed.append(dict(boundary=name, address=address, cpu=state))
    require(tuple(row['boundary'] for row in observed) == tuple(expected),
            'Native capture/publication/stop trace is incomplete, repeated or out of order')
    return dict(status='PASS', boundaries=observed, actual_native_calls=len(observed) // 2,
                direct_native_entry_and_return_trace=True, guest_text_patched=False)

def tool_inventory(tools):
    require(type(tools) is dict and set(tools) ==
            {'as', 'ld', 'objdump', 'mke2fs', 'debugfs', 'e2fsck', 'python', 'qemu', 'qemu_binary'},
            'Guest tool inventory is incomplete or changed')

def launch_binding(launch, machine):
    require(type(launch) is dict and set(launch) ==
            {'command', 'readonly_media', 'image', 'started_monotonic_ns',
             'timeout_seconds', 'termination_method', 'dumps'},
            'Original launch field inventory differs')
    require(launch == {key: machine[key] for key in launch if key != 'dumps'} | {'dumps': {}},
            'Original launch values differ')

def wrapper_source(config):
    """A frozen launcher adds only bounded external QEMU trace observation."""
    require(config['filter'] == filter_spec(config['points']), 'Trace filter differs')
    return '''#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
import hashlib, json, os, sys, time
from pathlib import Path
CONFIG = json.loads(''' + repr(json.dumps(config, sort_keys=True)) + ''')
def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
for key in ('qemu', 'qemu_binary', 'image'):
    if identity(CONFIG[key]['path']) != CONFIG[key]:
        raise SystemExit('Frozen trace launcher input changed: ' + key)
args = sys.argv[1:]
for flag in ('-d', '-D', '-kernel'):
    if args.count(flag) != 1:
        raise SystemExit('Trace launcher argument inventory differs')
if args[args.index('-d') + 1] != 'int' or '-dfilter' in args:
    raise SystemExit('Original observation flags changed')
if args[args.index('-kernel') + 1] != CONFIG['image']['path']:
    raise SystemExit('Trace launcher kernel differs')
executed = [CONFIG['qemu']['path'], *args]
executed[executed.index('-d') + 1] = 'int,exec,cpu,nochain'
executed += ['-dfilter', CONFIG['filter']]
receipt = dict(input_command=[str(Path(__file__).resolve()), *args],
               executed_command=executed, config=CONFIG,
               wrapper=identity(__file__), monotonic_ns=time.monotonic_ns(),
               changes=['-d int,exec,cpu,nochain', '-dfilter ' + CONFIG['filter']])
destination = Path(args[args.index('-D') + 1]).parent / 'trace-exec.json'
with destination.open('x') as stream:
    json.dump(receipt, stream, sort_keys=True, indent=2, allow_nan=False)
    stream.write('\\n')
os.execv(executed[0], executed)
'''

def execution_binding(machine, receipt, wrapper, config):
    require(receipt['input_command'] == machine['command'] and receipt['wrapper'] == wrapper and
            receipt['config'] == config and machine['command'][0] == wrapper['path'],
            'Actual trace launcher receipt differs')
    expected = [config['qemu']['path'], *machine['command'][1:]]
    require(expected.count('-d') == 1 and expected[expected.index('-d') + 1] == 'int' and
            '-dfilter' not in expected, 'Original machine trace options differ')
    expected[expected.index('-d') + 1] = 'int,exec,cpu,nochain'
    expected += ['-dfilter', filter_spec(config['points'])]
    require(receipt['executed_command'] == expected and
            receipt['changes'] == ['-d int,exec,cpu,nochain', '-dfilter ' + config['filter']],
            'Trace wrapper changed unaccounted QEMU arguments')
    require(type(receipt['monotonic_ns']) is int and
            machine['started_monotonic_ns'] < receipt['monotonic_ns'] < machine['finished_monotonic_ns'],
            'Trace launch timestamp differs')
    return dict(actual_qemu_arguments_bound=True, trace_filter=config['filter'],
                observer_only_changes=True, production_image_unchanged=True)
