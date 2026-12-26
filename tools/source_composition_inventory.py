#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the src/arch working tree and report literal source composition references."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
ROOTS = ('src', 'arch')
SKIP = {'tools/source_composition_inventory.py', 'tests/test_source_composition_inventory.py'}
EVIDENCE = ('include', 'make_prerequisite', 'make_recipe', 'make_literal',
            'tools_path', 'tests_path', 'tools_basename', 'tests_basename')
HIA = ('hia_source', 'hia_fragment', 'hia_template')
ASSEMBLY = ('assembly', 'assembly_fragment', 'assembly_include')
KINDS = (*HIA, *ASSEMBLY, 'linker', 'linker_template', 'other')
SUFFIXES = (
    ('.inc.hepta', 'hia_fragment'), ('.hepta.in', 'hia_template'), ('.hepta', 'hia_source'),
    ('.inc.S', 'assembly_fragment'), ('.inc.s', 'assembly_fragment'),
    ('.S', 'assembly'), ('.s', 'assembly'), ('.asm', 'assembly'),
    ('.ld.in', 'linker_template'), ('.ld', 'linker'),
)
INCLUDE = re.compile(r'^\s*(?:#\s*include|\.include)\s*(?:"([^"]+)"|<([^>]+)>)')
PATH = re.compile(r'(?<![\w./$-])(?:\./)?(?:src|arch)/[\w./+-]+')
QUOTED = re.compile(r"""['"]([\w.+-]+)['"]""")
HEADER = re.compile(rb'^hia-asm\.v1 hepta\.hia\.program\.([-\w.]+)(?:\s|$)')
X86 = {
    'boot.S': 'Multiboot entry and guest observer',
    'linker.ld': 'Multiboot image layout',
    'workspace_activation_test.S': 'Workspace activation guest observer',
    'net_ipv6_views.S': 'IPv6 buffer view adapter',
    'net_tcp6_views.S': 'TCPv6 buffer lifetime adapter and observer',
    'guest_pit_cpl3.inc': 'PIT privilege transition fixture',
    'guest_pit_dispatch.inc': 'PIT IRQ to task dispatch fixture',
    'guest_pit_fd.inc': 'PIT descriptor syscall fixture',
    'guest_pit_irq.inc': 'PIT and PIC interrupt fixture',
    'native_cr3_switch.inc': 'Page table switch adapter and observer',
    'native_idt_load.inc': 'IDT load adapter and readback',
    'native_pic_eoi.inc': 'PIC end-of-interrupt ABI adapter',
    'native_pic_pit.inc': 'PIC and PIT adapters and observers',
    'native_syscall_setup.inc': 'Syscall setup adapter and MSR readback',
    'native_tss_load.inc': 'Task register adapter and readback',
}
VFS = {
    'alias': 'descriptor alias', 'close': 'descriptor close', 'fcntl': 'fcntl',
    'exec_return': 'exec return', 'fd_exec': 'descriptor exec', 'file_exec': 'file exec',
    'file_reexec_observer': 'repeated exec', 'io': 'read/write', 'native_capture': 'syscall capture',
    'native_return': 'syscall return', 'open': 'open', 'open_iov': 'vectored I/O',
    'open_otrunc': 'O_TRUNC', 'open_pio': 'open and positional I/O',
    'open_replace': 'replacement', 'open_seek': 'seek', 'open_truncate': 'truncate',
    'pio': 'positional I/O',
}


def classify(path):
    for suffix, kind in SUFFIXES:
        if path.endswith(suffix):
            return kind, suffix
    suffix = PurePosixPath(path).suffix
    if path.startswith('arch/') and suffix == '.inc':
        return 'assembly_include', suffix
    return 'other', suffix


def purpose(path):
    if not path.startswith('arch/x86_64/'):
        return 'Unclassified'
    name = path[len('arch/x86_64/'):]
    if name in X86:
        return X86[name]
    disk = re.fullmatch(r'disk_init(?:_(\w+))?_boot\.(S|ld|ld\.in)', name)
    if disk:
        role = {'S': 'bootstrap', 'ld': 'linker script', 'ld.in': 'linker template'}[disk[2]]
        variant = (disk[1] or 'base').replace('_', ' ')
        return f'Disk init {role} ({variant})'
    vfs = re.fullmatch(r'vfs_guest_(\w+)\.inc\.S', name)
    if vfs:
        key = vfs[1].removesuffix('_user')
        if key in VFS:
            role = 'CPL3 observer' if vfs[1].endswith('_user') else 'adapter and observer'
            if key in ('exec_return', 'file_reexec_observer'):
                role = 'observer'
            return f'VFS {VFS[key]} {role}'
    return 'Unclassified'


def files(root, directory, required):
    base = root / directory
    if base.is_symlink() or not base.is_dir():
        if required:
            raise ValueError(f'expected regular directory {directory}')
        return

    def fail(error):
        raise error

    for parent, dirs, names in os.walk(base, onerror=fail):
        for name in sorted(dirs + names):
            path = Path(parent) / name
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                if required:
                    raise ValueError(f'non-regular source entry {path.relative_to(root)}')
                continue
            if path.is_file():
                yield path.relative_to(root).as_posix()


def reference_inputs(root):
    make = root / 'Makefile'
    if make.is_file() and not make.is_symlink():
        yield 'Makefile'
    for directory in ('tools', 'tests'):
        for path in files(root, directory, False):
            if path not in SKIP and path.endswith(('.py', '.js', '.mk', '.sh', '.S', '.s', '.inc')):
                yield path


def includes(path, text, sources, references, external):
    for n, line in enumerate(text.splitlines(), 1):
        hit = INCLUDE.match(line)
        if not hit:
            continue
        name = hit[1] or hit[2]
        local = posixpath.normpath(posixpath.join(posixpath.dirname(path), name))
        target = local if local in sources else posixpath.normpath(name)
        if target in sources:
            references[target].add(('include', path, n))
        else:
            external.append({'path': path, 'line': n, 'literal': name})


def mentions(path, text, sources, basenames, references):
    make = path == 'Makefile' or path.endswith('.mk')
    scope = path.split('/')[0]
    for n, line in enumerate(text.splitlines(), 1):
        if not line or line.lstrip().startswith(('#', '//')):
            continue
        if make:
            line = line.partition('#')[0]
        if 'src/' in line or 'arch/' in line:
            for hit in PATH.finditer(line):
                target = hit[0].removeprefix('./')
                if target not in sources:
                    continue
                if make:
                    head = line[:hit.start()]
                    kind = ('make_recipe' if line.startswith('\t') else
                            'make_prerequisite' if ':' in head and '=' not in head else 'make_literal')
                else:
                    kind = scope + '_path'
                references[target].add((kind, path, n))
        if not make and '.' in line and ('"' in line or "'" in line):
            for hit in QUOTED.finditer(line):
                targets = basenames.get(hit[1], ())
                if len(targets) == 1:
                    references[targets[0]].add((scope + '_basename', path, n))


def inventory(root):
    root = Path(root)
    paths = sorted(path for directory in ROOTS for path in files(root, directory, True))
    if not paths:
        raise ValueError('no source files')
    sources = set(paths)
    basenames, references = defaultdict(list), defaultdict(set)
    external, rows = [], []
    digest = hashlib.sha256()
    for path in paths:
        kind, suffix = classify(path)
        data = (root / path).read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        digest.update(path.encode() + b'\0' + checksum.encode() + b'\n')
        row = dict(path=path, kind=kind, suffix=suffix, bytes=len(data), sha256=checksum,
                   lines=data.count(b'\n') + int(bool(data) and not data.endswith(b'\n')))
        if kind in HIA:
            header = HEADER.match(data)
            row['header_profile'] = header[1].decode() if header else None
        else:
            row['purpose'] = purpose(path)
        basenames[PurePosixPath(path).name].append(path)
        if kind in ASSEMBLY:
            includes(path, data.decode('utf-8', errors='replace'), sources, references, external)
        rows.append(row)
    for path in sorted(reference_inputs(root)):
        text = (root / path).read_text(encoding='utf-8', errors='replace')
        if path.endswith(('.S', '.s', '.inc')):
            includes(path, text, sources, references, external)
        else:
            mentions(path, text, sources, basenames, references)
    totals = {}
    for kind in KINDS:
        members = [row for row in rows if row['kind'] == kind]
        counts = Counter()
        targets = Counter()
        for row in members:
            refs = sorted(references[row['path']], key=lambda ref: (EVIDENCE.index(ref[0]), ref[1], ref[2]))
            row['references'] = [dict(kind=k, path=p, line=n) for k, p, n in refs]
            counts.update(k for k, _, _ in refs)
            targets.update(sorted({k for k, _, _ in refs}))
        totals[kind] = dict(files=len(members), bytes=sum(r['bytes'] for r in members),
                            lines=sum(r['lines'] for r in members),
                            referenced=sum(bool(r['references']) for r in members),
                            locations=dict(counts), targets=dict(targets))
    return dict(schema='heptakernel.source-composition.v1', source_qualification_credit=False,
                runtime_qualification_credit=False, source_sha256=digest.hexdigest(),
                files=len(rows), hia_files=sum(totals[k]['files'] for k in HIA),
                assembler_files=sum(totals[k]['files'] for k in ASSEMBLY),
                by_directory={d: dict(Counter(r['kind'] for r in rows if r['path'].startswith(d+'/')))
                              for d in ROOTS},
                suffixes=dict(Counter(r['suffix'] for r in rows)), kinds=totals,
                source_files=rows, outside_includes=external)

def markdown(report):
    rows = report['source_files']
    kinds = report['kinds']
    lines = [
        '# HeptaKernel source composition',
        '',
        'This read-only inventory counts physical files in `src/` and `arch/`. It assigns **zero source',
        'qualification credit and zero runtime qualification credit**. No build or guest is executed.',
        'The working tree may include files outside the checked-out Git revision.',
        '',
        'Regenerate with `python3 -B tools/source_composition_inventory.py --format markdown`.',
        'The default JSON output includes every file hash, line count and reference location.',
        'The source digest covers sorted relative paths, a NUL separator, lowercase file SHA-256 and LF.',
        'Reference files are scanned separately and excluded from this digest.',
        '',
        f"Source snapshot SHA-256 `{report['source_sha256']}`",
        '',
        f"The snapshot has {report['files']} files, including {report['hia_files']} HIA inputs and "
        f"{report['assembler_files']} assembly inputs.",
        'Each file occupies one row category. The longest recognized suffix wins.',
        'HIA source, fragment and template suffixes are `.hepta`, `.inc.hepta` and `.hepta.in`.',
        'Assembly fragments use `.inc.S` or `.inc.s`. Plain `.inc` under `arch/` counts as an assembly include.',
        'Other assembly inputs use `.S`, `.s` or `.asm`. Linker files use `.ld` or `.ld.in`.',
        'Physical lines include comments and blanks. File and line counts do not measure Linux coverage.',
        '',
        '| Category | src | arch | Files | Lines | Bytes | With references |',
        '| --- | ---: | ---: | ---: | ---: | ---: | ---: |',
    ]
    for key in KINDS:
        counts = kinds[key]
        src, arch = (report['by_directory'][d].get(key, 0) for d in ROOTS)
        lines.append(f"| {key} | {src} | {arch} | {counts['files']} | {counts['lines']} | "
                     f"{counts['bytes']} | {counts['referenced']} |")
    lines.extend([
        '',
        '## Composition references',
        '',
        'The columns count distinct target files per category. A file may have several kinds of reference.',
        'The scanner reads `Makefile`, make fragments and Python, JavaScript and shell files in `tools/`',
        'and `tests/`. It skips the inventory generator and its own tests. A basename must be quoted and unique.',
        'Assembly includes come from `#include` and `.include` in the source or reference trees.',
        'The scanner excludes `.incbin` payloads. It never expands a macro or follows a chain of includes.',
        'Test and tool matches can denote outputs, examples or checks. Includes are lexical and may be conditional.',
        'Macros, generated paths and transitive calls can leave real inputs without a literal match.',
        'A missing match leaves usage unknown. The JSON lists every location and unresolved include separately.',
        '',
        '| Category | Includes | Make | Tools path | Tools name | Tests path | Tests name | No match |',
        '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
    ])
    for key in KINDS:
        counts = kinds[key]
        targets = counts['targets']
        make = sum(any(ref['kind'].startswith('make_') for ref in r['references'])
                   for r in rows if r['kind'] == key)
        lines.append(f"| {key} | {targets.get('include', 0)} | {make} | {targets.get('tools_path', 0)} | "
                     f"{targets.get('tools_basename', 0)} | {targets.get('tests_path', 0)} | "
                     f"{targets.get('tests_basename', 0)} | {counts['files']-counts['referenced']} |")
    for title, selected in (('Non-HIA files', lambda kind: kind not in HIA),
                            ('HIA fragments and templates', lambda kind: kind in HIA[1:])):
        lines.extend(['', '## ' + title, '',
                      'Purpose labels follow the path and file family. One location per row is shown.',
                      '', '| File | Purpose or kind | References | Example location |',
                      '| --- | --- | ---: | --- |'])
        for row in rows:
            if not selected(row['kind']):
                continue
            refs = row['references']
            example = 'No literal match'
            if refs:
                first = refs[0]
                example = f"`{first['path']}:{first['line']}` ({first['kind']})"
            label = row.get('purpose', row['kind'])
            lines.append(f"| `{row['path']}` | {label} | {len(refs)} | {example} |")
    unmatched = [row['path'] for row in rows if not row['references']]
    if unmatched:
        lines.extend(['', '## Files with no literal reference in the scanned inputs', ''])
        lines.extend('- `' + path + '`' for path in unmatched)
    return '\n'.join(lines) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT, help='working tree with src and arch')
    parser.add_argument('--format', choices=('json', 'markdown'), default='json')
    args = parser.parse_args(argv)
    try:
        report = inventory(args.root)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    text = (markdown(report) if args.format == 'markdown'
            else json.dumps(report, sort_keys=True, indent=2) + '\n')
    sys.stdout.buffer.write(text.encode('utf-8'))


if __name__ == '__main__':
    main()
