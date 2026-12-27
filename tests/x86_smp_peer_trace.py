# SPDX-License-Identifier: GPL-2.0-only
"""Distinguish AP-local timer and descriptor state from migrating user frames."""
import re

from test_x86_smp_user_lapic import GPRS, lapic
from test_x86_smp_stack_pool import require
from x86_smp_weighted_trace import APTrace


def dispatches(slots):
    """Return an expected transfer stage per physical AP timer sample."""
    previous = 0
    switches = 0
    stages = []
    for job in slots:
        switches += int(job != previous)
        previous = job
        stage = int(switches >= 8)+int(switches >= 24)
        stages.append(stage)
    return stages


class PeerTrace(APTrace):
    def __init__(self, paths, callbacks):
        super().__init__(paths, callbacks)
        self.stages = {cpu: dispatches(paths[cpu][0]) for cpu in (1, 2)}
        self.service = {}
        for cpu in (1, 2):
            slots = self.paths[cpu][0]
            n = sum(task == 1 and stage == 1 for task, stage in zip(slots, self.stages[cpu], strict=True))
            require(n > 1, 'no foreign B intervals')
            self.service[cpu] = n

    def parse(self, log, positive):
        require(positive and b'Triple fault' not in log, 'CPL3 observation')
        log = self.terminal_order(log)
        interrupt = rb'Servicing hardware INT=0x(31|32)\n'
        stop = rb'check_exception old: 0xffffffff new 0x6\n'
        markers = list(re.finditer(interrupt+rb'|'+stop, log))
        require(log.count(b'v=') == len(markers) == self.events and log.count(b'check_exception') == 2,
                'IRQ and terminal event counts')
        samples = {cpu: [] for cpu in (1, 2)}
        records = {(cpu, task): [] for cpu in (1, 2) for task in (0, 1)}
        journeys = {home: [[], [], []] for home in (1, 2)}
        terminal = {}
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
            # Physical AP follows the LAPIC vector and all three descriptor tables.
            cpu = int(vector, 16)-48 if vector != b'06' else state['R15'] >> 8
            require(cpu in (1, 2) and cpu not in terminal, 'AP ownership or return after exit')
            tick = len(samples[cpu])
            order = self.paths[cpu][0]
            require(tick <= len(order), 'AP service overflow')
            task = order[tick] if tick < len(order) else 0
            stage = self.stages[cpu][tick] if tick < len(order) else 2
            # R15 and CR3 must both follow the task across physical CPUs.
            home = 3-cpu if task == 1 and stage == 1 else cpu
            tag = (home << 8) | (task+1)
            base = lapic.BASE+(cpu-1)*lapic.STRIDE
            root = lapic.BASE+(home-1)*lapic.STRIDE+(task+1)*4096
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
                series = records[home, task]
                if series:
                    previous = series[-1]
                    require(frame[1] > previous[1] or frame == previous, 'nonmonotonic resume')
                if task == 1:
                    journeys[home][stage].append((number, frame[1]))
                series.append(frame)
                samples[cpu].append(frame)
                sequence.append(cpu)
            else:
                terminal[cpu] = frame
        require(set(terminal) == {1, 2}, 'both APs must return home')
        for stage in (1, 2):
            require(all(journeys[h][stage] and journeys[h][stage-1] for h in (1, 2)), 'empty B leg')
            last = max(journeys[h][stage-1][-1][0] for h in (1, 2))
            first = min(journeys[h][stage][0][0] for h in (1, 2))
            require(first > last, 'overlapping B handoffs')
        counters, progress = [], []
        for cpu in (1, 2):
            for slot in range(2):
                values = [frame[1] for frame in records[cpu, slot]]
                advances = sum(y > x for x, y in zip(values, values[1:]))
                expected = self.paths[cpu][0].count(slot)
                if slot == 1:
                    expected += self.service[3-cpu]-self.service[cpu]
                    legs = journeys[cpu]
                    require(len(legs[1]) == self.service[3-cpu] and
                            legs[0][-1][1] < legs[1][-1][1] < legs[2][-1][1], 'B progress after migration')
                require(len(values) == expected and advances >= len(values)//2 and values[-1] > 0,
                        'insufficient CPL3 progress')
                counters.append(values[-1])
                progress.append(advances)
        return {cpu: [records[cpu, 0][-1], records[cpu, 1][-1], terminal[cpu]] for cpu in (1, 2)}, dict(
            timer_counts=[len(samples[cpu]) for cpu in (1, 2)],
            per_task_service=[[len(records[cpu, slot]) for slot in (0, 1)] for cpu in (1, 2)],
            b_legs=[[len(series) for series in journeys[cpu]] for cpu in (1, 2)],
            last_counters=counters, observed_advances=progress,
            ap_transitions=sum(x != y for x, y in zip(sequence, sequence[1:])))

    def controls(self, raw, log, expected, positive):
        words, traces = super().controls(raw, log, expected, positive)
        # Select the first foreign B interruption on each receiving AP.
        records = list(re.finditer(rb'^ *\d+: v=(31|32|06) ', log, re.M))
        for cpu in (1, 2):
            which = next(i for i, (job, stage) in enumerate(zip(
                self.paths[cpu][0], self.stages[cpu], strict=True)) if stage == 1 and job == 1)
            at = [i for i, item in enumerate(records) if item[1] == f'{48+cpu:02x}'.encode()][which]
            first, limit = records[at].start(), records[at+1].start()
            event = log[first:limit]
            def fields(n):
                root = lapic.BASE+(n-1)*lapic.STRIDE
                return (f'CR3={root+8192:016x}', f'R15={n*256+2:016x}',
                        f'IDT=     {root+0x1f000:016x}')
            for a, b in zip(fields(3-cpu), fields(cpu), strict=True):
                if a.startswith('IDT'):
                    a, b = b, a
                require(event.count(a.encode()) == 1, 'foreign interrupt evidence missing')
                changed = event.replace(a.encode(), b.encode())
                try:
                    self.model(log[:first]+changed+log[limit:], positive)
                except ValueError:
                    traces += 1
                else:
                    raise ValueError('accepted corrupt peer task evidence')
        return words, traces
