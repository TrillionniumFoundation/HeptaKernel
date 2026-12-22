"""Finite byte-array walk of the root path-stat HIA source, with no native calls."""
from __future__ import annotations
import re
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_x86_vfs_path_stat_root as author
from vfs_getcwd_support import ByteRoot, GetcwdSourceWalk, require
WIDTHS={'u8':8,'u32':32,'u64':64,'usize':64,'bool':1}


class SourceWalk:
    def __init__(self,source=None):
        text=(author.SOURCE.read_bytes() if source is None else bytes(source)).decode()
        bodies=re.findall(r'^(fn (\w+)\([^\n]*\n.*?^end\n)',text,re.M|re.S)
        header=f'hia-asm.v1 {author.PROFILE} selfhost_elf\nexports({author.EXPORT})\n'
        require(header+''.join(body for body,name in bodies)==text,'Unparsed source content')
        require(len(bodies)==28 and len({name for body,name in bodies})==28,'Expected 28 unique functions')
        self.functions={}
        for body,name in bodies:
            blocks={}
            for match in re.finditer(r'^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end$)',body,re.M|re.S):
                label,parameters,lines=match.groups()
                require(label not in blocks,'Duplicate block')
                instructions=tuple(GetcwdSourceWalk.parse(line) for line in lines.splitlines())
                require(instructions and instructions[-1][0] in ('return','branch','jump')
                        and all(row[0]=='operation' for row in instructions[:-1]),'Invalid block terminator')
                blocks[label]=(tuple(field.split(':')[0] for field in parameters.split(',') if field),instructions)
            require('start' in blocks,'Missing start block')
            self.functions[name]=blocks

    def run(self,before,*,step_budget=200000):
        require(len(before)==3,'Expected three roots')
        require(type(step_budget) is int and step_budget>=0,'Invalid step budget')
        roots=tuple(ByteRoot(name,raw,readonly=index!=1) for index,(name,raw) in
                    enumerate(zip(('request','user','state'),before)))
        steps=reads=writes=0
        def invoke(function,incoming,depth=0):
            nonlocal steps,reads,writes
            require(depth<=16 and function in self.functions,'Unexpected call graph')
            blocks=self.functions[function];label='start'
            while True:
                require(label in blocks,'Unknown block')
                parameters,instructions=blocks[label]
                require(len(parameters)==len(incoming),'Block argument count differs')
                values=dict(zip(parameters,incoming))
                for instruction in instructions:
                    steps+=1;require(steps<=step_budget,'Finite source-walk budget exhausted')
                    tag=instruction[0]
                    if tag=='return':return values[instruction[1]]
                    if tag=='jump':
                        label,operands=instruction[1:];incoming=tuple(values[n] for n in operands);break
                    if tag=='branch':
                        condition,yes,yes_ops,no,no_ops=instruction[1:]
                        label,operands=(yes,yes_ops) if values[condition] else (no,no_ops)
                        incoming=tuple(values[n] for n in operands);break
                    target,kind,operation,operands,attributes=instruction[1:]
                    supplied=tuple(values[n] for n in operands)
                    if operation=='const':result=attributes['value']
                    elif operation=='call':result=invoke(attributes['function'],supplied,depth+1)
                    elif operation=='buffer.len':result=supplied[0].length
                    elif operation=='buffer.load':
                        result=supplied[0].load(supplied[1]);reads+=1
                    elif operation=='buffer.store':
                        require(target=='_' and kind is None,'Unexpected byte store result')
                        supplied[0].store(supplied[1],supplied[2]);writes+=1;continue
                    elif operation=='int.cast':
                        require(attributes=={'mode':'wrap'},'Unexpected cast mode')
                        result=supplied[0]&((1<<WIDTHS[kind])-1)
                    elif operation in ('int.add.wrap','int.sub.wrap','int.mul.wrap'):
                        left,right=supplied
                        result=(left+right if operation=='int.add.wrap' else
                                left-right if operation=='int.sub.wrap' else left*right)&((1<<WIDTHS[kind])-1)
                    elif operation in ('int.shl.checked','int.shr.checked'):
                        require(0<=supplied[1]<WIDTHS[kind],'Invalid shift count')
                        result=(supplied[0]<<supplied[1] if operation=='int.shl.checked' else supplied[0]>>supplied[1])
                    elif operation=='bit.and':result=supplied[0]&supplied[1]
                    elif operation=='bit.or':result=supplied[0]|supplied[1]
                    elif operation=='bool.and':result=supplied[0] and supplied[1]
                    elif operation=='bool.or':result=supplied[0] or supplied[1]
                    elif operation=='bool.not':result=not supplied[0]
                    elif operation=='compare.eq':result=supplied[0]==supplied[1]
                    elif operation=='compare.ne':result=supplied[0]!=supplied[1]
                    elif operation=='compare.lt':result=supplied[0]<supplied[1]
                    elif operation=='compare.le':result=supplied[0]<=supplied[1]
                    elif operation=='compare.gt':result=supplied[0]>supplied[1]
                    elif operation=='compare.ge':result=supplied[0]>=supplied[1]
                    elif operation=='select':result=supplied[1] if supplied[0] else supplied[2]
                    else:raise ValueError('Unsupported source operation: '+operation)
                    require(kind in WIDTHS and 0<=result<1<<WIDTHS[kind],'Scalar outside source type')
                    values[target]=result
                else:raise ValueError('Block has no terminator')
        status=invoke(author.EXPORT,roots)
        after=tuple(root.payload() for root in roots)
        require(after[0]==bytes(before[0]) and after[2]==bytes(before[2]),'Read-only root changed')
        return dict(status=status,after=after,steps=steps,reads=reads,writes=writes,
                    canaries_unchanged=True,native_calls=0)
