# SPDX-License-Identifier: GPL-2.0-only
"""Check every AP timer sample, including intervals that retain the same owner."""
from fractions import Fraction
import re
import struct

import test_x86_smp_user_handoff as handoff
from test_x86_smp_user_lapic import (
    AP_WORDS, HEADER_WORDS, GPRS, STOP, ap_model, compare, lapic,
)
from test_x86_smp_stack_pool import require

CALLBACK = {1: 0x1878ad, 2: 0x18d8ad}
KERNEL_SIZE = handoff.KERNEL_SIZE
kernel = handoff.kernel


def schedule(cpu):
    weights = (1024, 110) if cpu == 1 else (110, 1024)
    service = [0, 0]
    waits = [0, 0]
    switches = forced = current = 0
    slots, records = [], []
    while switches < 64:
        slots.append(current)
        service[current] += 1
        waits[current] = 0
        waits[1-current] += 1
        scores = [Fraction(1024*t, w) for t, w in zip(service, weights)]
        average = sum(s*w for s, w in zip(scores, weights))/sum(weights)
        deadlines = [(scores[i]+Fraction(1024, w), i)
                     for i, w in enumerate(weights) if scores[i] <= average]
        chosen = min(deadlines)[1]
        contender = 1-current
        change = waits[contender] >= 3 and chosen != contender
        if change:
            chosen = contender
            forced += 1
        switches += int(chosen != current)
        current = chosen
        record = struct.pack('<BBBBI', *service, waits[1-current], switches, change)
        records.append(record)
        require(len(slots) <= 128, 'bounded service')
    require(current == 0 and service == ([94, 32] if cpu == 1 else [32, 96]), 'service ratio')
    return slots, (records[-1]+b''.join(records)).ljust(2048, b'\0'), forced


PATHS = {cpu: schedule(cpu) for cpu in (1, 2)}
INTERRUPTS = sum(len(t[0]) for t in PATHS.values())
EVENTS = INTERRUPTS+2


class APTrace:
    """One immutable dispatch schedule and its linked callback addresses."""

    def __init__(self, paths, callbacks):
        self.paths = paths
        self.callbacks = callbacks
        self.interrupts = sum(len(t[0]) for t in paths.values())
        self.events = self.interrupts+2

    def terminal_order(self, log):
        """Bind two AP trap markers to the two serialized #UD register dumps.

        MTTCG may print the other AP's check_exception marker while formatting
        a dump. Move only this complete marker, at a record or known print
        boundary, past at most one event from the other CPU. All other bytes
        retain their exact order and the original capture stays untouched.
        """
        require(log.count(STOP) == 2 and log.count(b'check_exception') == 2, 'terminal marker count')
        first = log.index(STOP)
        second = log.index(STOP, first+len(STOP))-len(STOP)
        raw = log.replace(STOP, b'')
        records = list(re.finditer(rb'^ *(\d+): v=(31|32|06) ', raw, re.M))
        exits = [i for i, item in enumerate(records) if item[2] == b'06']
        require(len(records) == self.events and len(exits) == 2, 'terminal dump count')

        def owner(index):
            end = records[index+1].start() if index+1 < len(records) else len(raw)
            tags = re.findall(rb'\bR15=0000000000000([12])0[12]\b', raw[records[index].start():end])
            require(len(tags) == 1, 'terminal CPU tag')
            return tags[0]

        destinations = []
        for source, index in zip((first, second), exits, strict=True):
            target = records[index].start()
            if source != target:
                require(index > 0 and records[index-1].start() <= source < target,
                        'terminal marker crossed multiple events or followed its header')
                require(owner(index-1) != owner(index), 'terminal crossed own AP')
                require(raw[source-1:source] == b'\n' or
                        raw[max(0, source-32):source].endswith(b' SP=003b:0000000040003000') or
                        (raw[max(0, source-40):source].endswith(b' env->regs[R_EAX]=0000000000000000')
                         and raw[source:source+1] == b'\n'),
                        'terminal marker inside a field')
            destinations.append(target)
        a, b = destinations
        return raw[:a]+STOP+raw[a:b]+STOP+raw[b:]


    def parse(self, log, positive):
        require(b'Triple fault' not in log, 'triple fault')
        if not positive:
            require(b'v=' not in log and b'check_exception' not in log and
                    not re.search(rb'Servicing hardware INT=0x3[12]', log), 'event on refusal')
            return {}, {}
        log = self.terminal_order(log)
        interrupt = rb'Servicing hardware INT=0x(31|32)\n'
        stop = rb'check_exception old: 0xffffffff new 0x6\n'
        markers = list(re.finditer(interrupt+rb'|'+stop, log))
        require(log.count(b'v=') == len(markers) == self.events and log.count(b'check_exception') == 2,
                'IRQ and terminal event counts')
        samples = {cpu: [] for cpu in (1, 2)}
        records = {(cpu, task): [] for cpu in (1, 2) for task in (0, 1)}
        terminal = {}
        starts = {}
        finishes = {}
        sequence = []
        for number, marker in enumerate(markers):
            event = log[marker.end():markers[number+1].start() if number+1 < len(markers) else None]
            header = re.match(rb' *([0-9]+): v=(31|32|06) e=0000 i=0 cpl=3 IP=0043:([0-9a-f]{16}) '
                              rb'pc=([0-9a-f]{16}) SP=003b:0000000040003000 env->regs\[R_EAX\]=0{16}\n', event)
            vector = marker[1] or b'06'
            require(header and int(header[1]) == number and header[2] == vector and
                    header[3] == header[4], 'CPL3 event header')
            state = {}
            for key in GPRS+['RSP', 'RIP', 'RFL', 'CR3', 'CR4', 'EFER']:
                values = re.findall(rb'\b'+key.encode()+rb'\s*=([0-9a-f]+)\b', event)
                require(len(values) == 1, 'CPU field '+key)
                state[key] = int(values[0], 16)
            cpu = state['R15'] >> 8
            require(cpu in (1, 2) and cpu not in terminal, 'AP ownership or return after exit')
            tick = len(samples[cpu])
            order = self.paths[cpu][0]
            require(tick <= len(order), 'AP service overflow')
            task = order[tick] if tick < len(order) else 0
            tag = (cpu << 8) | (task+1)
            base = lapic.BASE+(cpu-1)*lapic.STRIDE
            root = base+(task+1)*4096
            expected = b'06' if tick == len(order) else f'{48+cpu:02x}'.encode()
            require(vector == expected and state['R15'] == tag and not any(state[k] for k in GPRS[2:]),
                    'vector or task registers')
            require(state['CR3'] == root and state['CR4'] == 0x20 and state['EFER'] == 0xd00 and
                    event.endswith(b'EFER=0000000000000d00\n'), 'active page tables')
            for pattern in (b'GS =0000 0000000000000000 ', b'CS =0043 0000000000000000 ',
                            b'SS =003b 0000000000000000 ',
                            f'TR =0020 {base+0x14100:016x} 00000067 '.encode(),
                            f'GDT=     {base+0x14200:016x} 00000057\n'.encode(),
                            f'IDT=     {base+0x1f000:016x} 00000fff\n'.encode()):
                require(event.count(pattern) == 1, 'AP descriptor mismatch')
            offsets = (40,) if tick == len(order) else (0, 8, 11, 19, 24, 29, 38)
            ip, flags = state['RIP'], state['RFL']
            require(ip == int(header[3], 16) and ip-0x40000000 in offsets and
                    state['RSP'] == 0x40003000 and flags & 0x202 == 0x202 and not flags & ~0x10ad7,
                    'saved user instruction or flags')
            frame = [state[name] for name in GPRS]+[ip, 67, flags | 0x10000, 0x40003000, 59]
            if tick < len(order):
                series = records[cpu, task]
                if series:
                    previous = series[-1]
                    require(frame[1] > previous[1] or frame == previous, 'nonmonotonic resume')
                starts.setdefault(cpu, number)
                series.append(frame)
                samples[cpu].append(frame)
                sequence.append(cpu)
            else:
                terminal[cpu] = frame
                finishes[cpu] = number
        require(set(terminal) == {1, 2} and max(starts.values()) < min(finishes.values()),
                'AP schedules did not overlap')
        counters, progress = [], []
        for cpu in (1, 2):
            for slot in range(2):
                values = [frame[1] for frame in records[cpu, slot]]
                advances = sum(y > x for x, y in zip(values, values[1:]))
                require(len(values) == self.paths[cpu][0].count(slot) and
                        advances >= len(values)//2 and values[-1] > 0, 'insufficient CPL3 progress')
                counters.append(values[-1])
                progress.append(advances)
        return {cpu: [records[cpu, 0][-1], records[cpu, 1][-1], terminal[cpu]] for cpu in (1, 2)}, dict(
            timer_counts=[len(samples[cpu]) for cpu in (1, 2)],
            service=[[len(records[cpu, slot]) for slot in (0, 1)] for cpu in (1, 2)],
            last_counters=counters, observed_advances=progress,
            ap_transitions=sum(x != y for x, y in zip(sequence, sequence[1:])))


    def model(self, log, positive):
        frames, stats = self.parse(log, positive)
        words = [0]*HEADER_WORDS
        for cpu in range(4):
            words[136+cpu] = words[144+8*cpu] = 1
            words[4608+cpu] = cpu+1
        for cpu in (1, 2):
            words[4612+cpu] = 1 if positive else (1 << 64)-19
            words.extend(ap_model(cpu, frames[cpu]) if positive else [0]*512)
        return struct.pack(f'<{len(words)}Q', *words), stats


    def controls(self, raw, log, expected, positive):
        changed = bytearray(raw)
        count = 0
        for at in range(0, len(changed), 8):
            changed[at] ^= 1
            try:
                compare(changed, expected)
            except ValueError:
                count += 1
            else:
                raise ValueError('unchecked report word')
            changed[at] ^= 1
        corrupt = [log+b'check_exception old: 0xffffffff new 0x6\n']
        if positive:
            for source, replacement in (
                    (b'INT=0x31', b'INT=0x32'), (b'INT=0x32', b'INT=0x31'),
                    (b'v=31', b'v=32'), (b'v=06', b'v=31'), (b'cpl=3', b'cpl=0'),
                    (b'IP=0043:', b'IP=0018:'), (b'SP=003b:', b'SP=0010:'),
                    (b'R15=0000000000000101', b'R15=0000000000000201'),
                    (b'R15=0000000000000202', b'R15=0000000000000201'),
                    (b'R13=0000000000000000', b'R13=0000000000000001'),
                    (b'CR3=0000000000501000', b'CR3=0000000000502000'),
                    (b'CR3=0000000000522000', b'CR3=0000000000502000'),
                    (b'CR4=00000020', b'CR4=00000000'),
                    (b'GS =0000 0000000000000000', b'GS =0000 0000000000500800'),
                    (b'IDT=     000000000051f000', b'IDT=     000000000053f000'),
                    (b'GDT=     0000000000534200', b'GDT=     0000000000514200'),
                    (b'TR =0020 0000000000514100', b'TR =0020 0000000000534100')):
                require(source in log, 'missing negative target')
                corrupt.append(log.replace(source, replacement, 1))
            corrupt.extend((log[:-1], log+b'!'))
        for value in corrupt:
            try:
                self.model(value, positive)
            except ValueError:
                continue
            raise ValueError('modified CPU trace accepted')
        return count, len(corrupt)


    def separate(self, log):
        marker = re.search(rb'Servicing hardware INT=0x3[12]\n *(\d+): v=3[12] e=0000 i=0 cpl=3 ', log)
        require(marker, 'missing AP user delivery')
        prefix, userlog = log[:marker.start()], log[marker.start():]
        count = prefix.count(b'v=')
        require(count == 115 and int(marker[1]) == count, 'kernel/user trace boundary')
        current = count

        def rebase(event):
            nonlocal current
            require(int(event[1]) == current, 'global event numbering')
            current += 1
            return str(current-count-1).encode().rjust(6)+b': v='

        userlog = re.sub(rb'^ *(\d+): v=', rebase, userlog, flags=re.M)
        require(current == count+self.events, 'combined event count')
        return prefix, userlog


    def expected_user(self, trace):
        expected, stats = self.model(trace, True)
        raw = bytearray(expected)
        for cpu in (1, 2):
            base = HEADER_WORDS+(cpu-1)*AP_WORDS
            struct.pack_into('<Q', raw, 8*(base+258), self.callbacks[cpu])
            for start in (547, 557):
                for offset, value in ((1, 0x444023), (4, 0x445023), (6, 0x190025)):
                    struct.pack_into('<Q', raw, 8*(base+start+offset), value)
        return bytes(raw), stats


    def validate(self, raw, log, layout, symbols, sites, negative):
        prefix, trace = self.separate(log)
        tasks, altered = kernel.validate(raw[:KERNEL_SIZE], prefix, layout, symbols, sites, negative)
        expected, stats = self.expected_user(trace)
        compare(raw[KERNEL_SIZE:], expected)
        words = traces = 0
        if negative:
            words, traces = self.controls(raw[KERNEL_SIZE:], trace, expected, True)
            # The AP checker rebases the counters. Prove that the original
            # combined sequence remains mandatory across that boundary.
            corrupt = [
                log.replace(b'115: v=', b'114: v=', 1),
                log.replace(b'116: v=', b'117: v=', 1),
                log.replace(b'368: v=', b'369: v=', 1),
                log.replace(b'114: v=', b'114: ?=', 1),
                log[:len(prefix)]+b'v='+log[len(prefix):],
            ]
            for changed in corrupt:
                require(changed != log, 'trace mutation absent')
                try:
                    self.separate(changed)
                except ValueError:
                    traces += 1
                else:
                    raise ValueError('modified kernel/user boundary accepted')
        return tasks, stats, altered, words, traces


REFERENCE = APTrace(PATHS, CALLBACK)
