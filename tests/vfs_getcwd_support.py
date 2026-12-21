"""Offline getcwd source binding and a bounded walker; compilation is explicit."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import author_x86_vfs_getcwd as author

SOURCE, ABI, EXPORT = author.SOURCE, author.ABI, author.EXPORT
WIDTHS = {'u8': 8, 'u64': 64, 'usize': 64, 'bool': 1}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def binding():
    contract = author.check()
    source = SOURCE.read_bytes()
    require(contract['arguments'] == ['saved:readbuf', 'user:mutbuf'], 'unexpected arguments')
    require(contract['root_bytes'] == [128, 4096], 'unexpected root extents')
    require(contract['scalar_register_words'] == 4 and contract['effect_mask'] == 14,
            'unexpected native ABI shape')
    require(contract['register_offsets'] == dict(number=0, output=24, size=32),
            'unexpected saved-register offsets')
    require(source.count(b'buffer.store(') == 2, 'expected exactly two byte stores')
    require(set(re.findall(rb'"function":"([^"]+)"', source)) == {b'getcwd_read_word'},
            'unexpected call target')
    require(not any(token in source for token in
                    (b'import ', b'x86.', b'privilege', b'atomic', b'borrow.',
                     b'buffer.copy(', b'buffer.fill(', b'address.of(')),
            'source exceeds ordinary bounded-view scope')
    return dict(source_sha256=author.sha(source), abi_sha256=author.sha(ABI.read_bytes()),
                author_sha256=author.sha(Path(author.__file__).read_bytes()), contract=contract,
                complete_recomposition_byte_identical=True, runtime_qualified=False)


class ByteRoot:
    """Logical Python bytes with independent prefix and suffix canaries."""

    def __init__(self, name, payload, readonly):
        self.name = name
        self.length = len(payload)
        self.readonly = readonly
        self.prefix = bytes(range(32))
        self.suffix = bytes(range(224, 256))
        self.image = bytearray(self.prefix + bytes(payload) + self.suffix)

    def load(self, offset):
        require(0 <= offset < self.length, 'read outside logical root')
        return self.image[32 + offset]

    def store(self, offset, value):
        require(not self.readonly, 'store to read-only root')
        require(0 <= offset < self.length, 'write outside logical root')
        require(0 <= value <= 255, 'store is not a byte')
        self.image[32 + offset] = value

    def payload(self):
        require(self.image[:32] == self.prefix and self.image[32 + self.length:] == self.suffix,
                'root canary changed')
        return bytes(self.image[32:32 + self.length])


class GetcwdSourceWalk:
    """Walk only this two-function ordinary HIA subset, without native code."""

    def __init__(self, source=None):
        text = (SOURCE.read_bytes() if source is None else source).decode()
        functions = re.findall(r'^(fn (\w+)\([^\n]*\n.*?^end\n)', text, re.M | re.S)
        header = f'hia-asm.v1 {author.PROFILE} selfhost_elf\nexports({EXPORT})\n'
        require(header + ''.join(body for body, name in functions) == text,
                'unexpected source outside functions')
        require([name for body, name in functions] == [EXPORT, 'getcwd_read_word'],
                'walker accepts only the getcwd owner and its word reader')
        self.functions = {}
        for body, name in functions:
            blocks = {}
            for match in re.finditer(r'^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end$)',
                                     body, re.M | re.S):
                label, parameters, instructions = match.groups()
                require(label not in blocks, 'duplicate block')
                blocks[label] = (tuple(field.split(':')[0] for field in parameters.split(',') if field),
                                 tuple(self.parse(line) for line in instructions.splitlines()))
            require('start' in blocks, 'missing entry block')
            self.functions[name] = blocks

    @staticmethod
    def names(operands):
        return tuple(name for name in operands.split(',') if name)

    @classmethod
    def parse(cls, line):
        assignment = re.fullmatch(r'  (\w+)(?::(\w+))? = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
        if assignment:
            target, kind, operation, operands, attributes = assignment.groups()
            return ('operation', target, kind, operation, cls.names(operands),
                    json.loads(attributes) if attributes else {})
        branch = re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)', line)
        if branch:
            condition, yes, yes_operands, no, no_operands = branch.groups()
            return ('branch', condition, yes, cls.names(yes_operands), no, cls.names(no_operands))
        jumped = re.fullmatch(r'  jump (\w+)\(([^)]*)\)', line)
        if jumped:
            return ('jump', jumped[1], cls.names(jumped[2]))
        returned = re.fullmatch(r'  ret\((\w+)\)', line)
        if returned:
            return ('return', returned[1])
        raise ValueError(f'unsupported getcwd source line: {line}')

    def run(self, before):
        require(len(before) == 2, 'expected exactly two logical roots')
        saved = ByteRoot('saved', before[0], readonly=True)
        user = ByteRoot('user', before[1], readonly=False)
        events = []
        steps = 0

        def invoke(function, incoming, depth=0):
            nonlocal steps
            require(depth <= 1 and function in self.functions, 'unexpected call graph')
            blocks = self.functions[function]
            label = 'start'
            while True:
                parameters, instructions = blocks[label]
                require(len(parameters) == len(incoming), 'block argument count mismatch')
                values = dict(zip(parameters, incoming))
                for instruction in instructions:
                    steps += 1
                    require(steps <= 2048, 'getcwd source exceeded finite step budget')
                    tag = instruction[0]
                    if tag == 'return':
                        return values[instruction[1]]
                    if tag == 'jump':
                        label, operands = instruction[1:]
                        incoming = tuple(values[name] for name in operands)
                        break
                    if tag == 'branch':
                        condition, yes, yes_operands, no, no_operands = instruction[1:]
                        label, operands = (yes, yes_operands) if values[condition] else (no, no_operands)
                        incoming = tuple(values[name] for name in operands)
                        break
                    target, kind, operation, operands, attributes = instruction[1:]
                    supplied = tuple(values[name] for name in operands)
                    if operation == 'const':
                        result = attributes['value']
                    elif operation == 'call':
                        result = invoke(attributes['function'], supplied, depth + 1)
                    elif operation == 'buffer.len':
                        result = supplied[0].length
                    elif operation == 'buffer.load':
                        root, offset = supplied
                        result = root.load(offset)
                        events.append(('read', root.name, offset, result))
                    elif operation == 'buffer.store':
                        root, offset, value = supplied
                        root.store(offset, value)
                        events.append(('write', root.name, offset, value))
                        require(target == '_' and kind is None, 'unexpected store binding')
                        continue
                    elif operation == 'int.cast':
                        require(attributes == {'mode': 'wrap'}, 'unexpected cast mode')
                        result = supplied[0] & ((1 << WIDTHS[kind]) - 1)
                    elif operation in ('int.add.wrap', 'int.sub.wrap', 'int.mul.wrap'):
                        left, right = supplied
                        result = (left + right if operation == 'int.add.wrap' else
                                  left - right if operation == 'int.sub.wrap' else left * right)
                        result &= (1 << WIDTHS[kind]) - 1
                    elif operation == 'int.shl.checked':
                        require(0 <= supplied[1] < WIDTHS[kind], 'shift outside word')
                        result = supplied[0] << supplied[1]
                    elif operation == 'bit.and':
                        result = supplied[0] & supplied[1]
                    elif operation == 'bit.or':
                        result = supplied[0] | supplied[1]
                    elif operation == 'bool.and':
                        result = supplied[0] and supplied[1]
                    elif operation == 'compare.eq':
                        result = supplied[0] == supplied[1]
                    elif operation == 'compare.ge':
                        result = supplied[0] >= supplied[1]
                    elif operation == 'compare.le':
                        result = supplied[0] <= supplied[1]
                    elif operation == 'compare.lt':
                        result = supplied[0] < supplied[1]
                    else:
                        raise ValueError(f'unsupported getcwd operation: {operation}')
                    require(kind in WIDTHS and 0 <= result < 1 << WIDTHS[kind],
                            'scalar outside declared unsigned type')
                    values[target] = result
                else:
                    raise ValueError('block has no terminator')

        status = invoke(EXPORT, (saved, user))
        after = (saved.payload(), user.payload())
        require(after[0] == bytes(before[0]), 'saved root changed')
        return dict(status=status, after=after, events=tuple(events), steps=steps,
                    canaries_unchanged=True, native_owner_calls=0)


def compile_source(compiler_directory, output):
    """Use the locked views compiler twice; leave native admission and calls to the parent."""
    require(not sys.flags.optimize, 'existing compiler helpers require Python assertions')
    import bootstrap_hia_link_views as views
    import build_hia_vfs_linked_io as native
    from hia_link_scalar_support import elf
    from hia_link_views_support import abi_records

    checked = binding()
    compiler_directory = Path(compiler_directory).resolve()
    compiler_identity = views.validate_compiler(compiler_directory)
    compiler = compiler_directory / 'compiler-rebuilt-2'
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    record = native.compile_twice(compiler, output, 'getcwd', SOURCE.read_bytes())
    require(record['compiler_sha256'] == compiler_identity['compiler_sha256'], 'compiler changed')
    require(record['source_sha256'] == checked['source_sha256'], 'compiled source differs')
    records = abi_records(Path(record['path']))
    require(len(records) == 1, 'expected one public native ABI record')
    expected = dict(name=EXPORT, **checked['contract']['expected_native_record'])
    require({field: records[0][field] for field in expected} == expected, 'native ABI differs')
    parsed = elf(Path(record['path']).read_bytes())
    require(parsed['sections']['.rela.text']['size'] == 0, 'unexpected external relocation')
    require(binding() == checked, 'source inputs changed during compilation')
    require(views.validate_compiler(compiler_directory) == compiler_identity, 'toolchain changed')
    report = dict(schema='heptakernel.native-vfs-getcwd-compile.v1', status='COMPILED',
                  binding=checked, compiler=compiler_identity, object=record,
                  admission_executed=False, native_owner_calls=0, runtime_qualified=False,
                  full_linux_acceptance='HOLD')
    (output / 'report.json').write_bytes(author.encoded(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compile', action='store_true', help='explicitly execute the pinned HIA compiler')
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    if args.compile:
        if args.views_compiler_dir is None or args.output is None:
            parser.error('--compile requires --views-compiler-dir and a fresh --output directory')
        report = compile_source(args.views_compiler_dir, args.output)
        print(json.dumps(dict(status=report['status'], report=str(args.output.resolve() / 'report.json'),
                              admission_executed=False, native_owner_calls=0, runtime_qualified=False)))
    else:
        if args.views_compiler_dir is not None or args.output is not None:
            parser.error('compiler and output arguments require explicit --compile')
        checked = binding()
        print(json.dumps(dict(status='PASS', mode='offline-source-binding',
                              source_sha256=checked['source_sha256'], native_owner_calls=0,
                              runtime_qualified=False), sort_keys=True))


if __name__ == '__main__':
    main()
