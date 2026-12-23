# SPDX-License-Identifier: GPL-2.0-only
"""Finite HIA source execution with explicitly modelled three external imports.

This checks the actual caller source and complete roots. It adds no native or
privileged execution and is not a replacement for compiler or guest gates.
"""
from __future__ import annotations
import json
from pathlib import Path
import re
import ext2_dir_whole_call_reference as model

WIDTHS = dict(u8=8, u32=32, u64=64, usize=64, bool=1)

class View:
    def __init__(self, root, start=0, length=None, readonly=False):
        self.root, self.start = root, start
        self.length = len(root) if length is None else length
        self.readonly, self.active = readonly, True
        assert 0 <= start <= len(root) and 0 <= self.length <= len(root) - start
    def payload(self):
        assert self.active
        return bytes(self.root[self.start:self.start + self.length])
    def replace(self, payload):
        assert self.active and not self.readonly and len(payload) == self.length
        self.root[self.start:self.start + self.length] = payload
    def load(self, at):
        assert self.active and 0 <= at < self.length
        return self.root[self.start + at]
    def store(self, at, value):
        assert self.active and not self.readonly and 0 <= at < self.length and 0 <= value <= 255
        self.root[self.start + at] = value
    def borrow(self, at, length, mutable):
        assert self.active and 0 <= at <= self.length and 0 <= length <= self.length - at
        assert not mutable or not self.readonly
        return View(self.root, self.start + at, length, not mutable)


def operands(raw): return tuple(raw.split(',')) if raw else ()

def parse(line):
    line = line.strip()
    m = re.fullmatch(r'ret\((\w+)\)', line)
    if m: return ('return', m[1])
    m = re.fullmatch(r'jump (\w+)\(([^)]*)\)', line)
    if m: return ('jump', m[1], operands(m[2]))
    m = re.fullmatch(r'branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)', line)
    if m: return ('branch', m[1], m[2], operands(m[3]), m[4], operands(m[5]))
    m = re.fullmatch(r'(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
    if not m: raise ValueError('unsupported HIA line: ' + line)
    return ('op', m[1] or m[3], m[2], m[4], operands(m[5]), json.loads(m[6]) if m[6] else {})


class SourceWalk:
    def __init__(self, source=None):
        if source is None:
            source = (Path(__file__).resolve().parents[1] / 'src/ext2_dir_whole_call.hepta').read_bytes()
        text = source.decode() if isinstance(source, bytes) else source
        bodies = re.findall(r'^(fn (\w+)\([^\n]*\n.*?^end\n)', text, re.M | re.S)
        self.functions = {}
        for body, name in bodies:
            blocks = {}
            for match in re.finditer(r'^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end$)', body, re.M | re.S):
                label, fields, lines = match.groups()
                instructions = tuple(parse(line) for line in lines.splitlines())
                assert instructions[-1][0] in ('return','jump','branch')
                assert all(row[0]=='op' for row in instructions[:-1])
                assert label not in blocks
                blocks[label] = (tuple(item.split(':')[0] for item in fields.split(',') if item), instructions)
            assert name not in self.functions and 'start' in blocks
            self.functions[name] = blocks
        assert len(self.functions) == len(bodies)

    def run(self, entry, before, pages, *, overrides=(), step_budget=50000000):
        roots = tuple(bytearray(raw) for raw in before)
        views = tuple(View(raw) for raw in roots)
        memory = dict(pages); events = []; stack = []; steps = 0
        def location():
            system = roots[1]
            final = 'whole_patch' in stack
            if final: return model.outer(system,40)-1, 'final_d_off'
            record = model.outer(system,40)+model.base.control_get(system,'record_index')
            index = model.base.control_get(system,'field_index')
            return record, model.base.FIELD_NAMES[index] if index < 6 else 'unknown'
        def external(name, supplied):
            nonlocal memory
            first, second, output = supplied
            record, field = location()
            if name == 'native_ext2_dir_owned_field_plan_v2':
                status, result = model.fields.oracle(first.payload(),second.payload(),output.payload())
                injected = model.base._override(overrides,record,'field_plan','field_plan')
                if injected: status,result=injected['status']&model.MASK,output.payload()
                output.replace(result); return status
            if name == 'native_disk_init_usercopy_plan':
                prior=output.payload(); result=model.base.usercopy.model(first.payload(),second.payload(),prior)
                injected=model.base._override(overrides,record,field,'planner')
                if injected:
                    if 'status' in injected: result=dict(status=injected['status']&model.MASK,output=prior)
                    else: result=dict(result,output=model.base._short_plan(result['output'],injected['prefix']))
                output.replace(result['output']); return result['status']
            if name != 'native_disk_init_usercopy': raise ValueError('unknown import: '+name)
            plan=first.payload(); prefix=model.get(plan,40)
            injected=model.base._override(overrides,record,field,'terminal')
            if injected and 'refusal' in injected: return injected['refusal']&model.MASK
            memory, stores=model.base.apply_plan(plan,output.payload(),memory)
            events.append(dict(operation='terminal',record=record,field=field,stores=stores))
            return prefix if injected is None else injected['return_after_copy']&model.MASK
        def invoke(name, incoming):
            nonlocal steps
            if name not in self.functions: return external(name,incoming)
            assert len(stack)<32; stack.append(name)
            try:
                blocks=self.functions[name]; label='start'
                while True:
                    parameters,instructions=blocks[label]
                    assert len(parameters)==len(incoming)
                    values=dict(zip(parameters,incoming))
                    for instruction in instructions:
                        steps+=1
                        if steps>step_budget: raise ValueError('finite source budget exhausted')
                        tag=instruction[0]
                        if tag=='return': return values[instruction[1]]
                        if tag=='jump':
                            label,names=instruction[1:]; incoming=tuple(values[n] for n in names);break
                        if tag=='branch':
                            _,condition,yes,ya,no,na=instruction
                            label,names=(yes,ya) if values[condition] else (no,na)
                            incoming=tuple(values[n] for n in names);break
                        _,target,kind,operation,names,attributes=instruction
                        args=tuple(values[n] for n in names)
                        if operation=='const': result=attributes['value']
                        elif operation=='call': result=invoke(attributes['function'],args)
                        elif operation=='buffer.len': result=args[0].length
                        elif operation=='buffer.load': result=args[0].load(args[1])
                        elif operation=='buffer.store': args[0].store(args[1],args[2]);continue
                        elif operation in ('borrow.read_range','borrow.mut_range'):
                            result=args[0].borrow(args[1],args[2],operation=='borrow.mut_range')
                        elif operation=='loan.end':
                            assert args[0].active;args[0].active=False;continue
                        elif operation=='int.cast':
                            assert attributes=={'mode':'wrap'};result=args[0]&((1<<WIDTHS[kind])-1)
                        elif operation in ('int.add.wrap','int.sub.wrap','int.mul.wrap'):
                            a,b=args
                            result=(a+b if operation=='int.add.wrap' else a-b if operation=='int.sub.wrap' else a*b)&((1<<WIDTHS[kind])-1)
                        elif operation in ('int.shl.checked','int.shr.checked'):
                            assert 0<=args[1]<WIDTHS[kind]
                            result=(args[0]<<args[1] if operation=='int.shl.checked' else args[0]>>args[1])&((1<<WIDTHS[kind])-1)
                        elif operation=='bit.and':result=args[0]&args[1]
                        elif operation=='bit.or':result=args[0]|args[1]
                        elif operation=='bool.and':result=args[0] and args[1]
                        elif operation=='bool.or':result=args[0] or args[1]
                        elif operation=='bool.not':result=not args[0]
                        elif operation=='compare.eq':result=args[0]==args[1]
                        elif operation=='compare.ne':result=args[0]!=args[1]
                        elif operation=='compare.lt':result=args[0]<args[1]
                        elif operation=='compare.le':result=args[0]<=args[1]
                        elif operation=='compare.gt':result=args[0]>args[1]
                        elif operation=='compare.ge':result=args[0]>=args[1]
                        elif operation=='select':result=args[1] if args[0] else args[2]
                        else:raise ValueError('unsupported operation: '+operation)
                        if kind in WIDTHS: assert 0<=result<1<<WIDTHS[kind]
                        else: assert kind in ('readbuf','mutbuf') and isinstance(result,View)
                        values[target]=result
                    else: raise ValueError('missing terminator')
            finally: stack.pop()
        status=invoke(entry,views)
        return dict(status=status,after=tuple(bytes(root) for root in roots),pages=memory,
                    events=events,steps=steps,native_calls=0,guest_boots=0)
