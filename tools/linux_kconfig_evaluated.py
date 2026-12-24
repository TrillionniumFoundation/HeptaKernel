#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the pinned Linux Kbuild/Kconfig oracle for bounded x86 profiles.

This host-only qualification does not implement a kernel, and it does not
replace the lexical inventory or claim all architectures/configurations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys

COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
TREE = 'd07c331ebf5acbde9ebf9caea9eac6e33b07ad77'
ARCHES = ('x86_64', 'i386')
PROFILES = ('defconfig', 'allnoconfig', 'allmodconfig')
TOOLS = ('make', 'gcc', 'ld', 'as', 'ar', 'nm', 'objcopy', 'objdump',
         'readelf', 'strip', 'bison', 'flex', 'm4', 'python3', 'sh', 'bash')
ASSIGN = re.compile(r'(CONFIG_[A-Za-z0-9_]+)=(.*)\Z')
UNSET = re.compile(r'# (CONFIG_[A-Za-z0-9_]+) is not set\Z')
DEP = re.compile(r'\t([^\t\r\n]+) \\\Z')


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def blob(data: bytes) -> str:
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def json_bytes(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode()


def git(source: Path, *args: str) -> bytes:
    env = {'PATH': os.defpath, 'LC_ALL': 'C', 'GIT_NO_REPLACE_OBJECTS': '1',
           'GIT_NO_LAZY_FETCH': '1', 'GIT_OPTIONAL_LOCKS': '0'}
    return subprocess.check_output(['git', '-C', str(source), *args], env=env,
                                   timeout=60, stderr=subprocess.PIPE)


def tracked_tree(source: Path) -> dict[str, tuple[str, str, str]]:
    if git(source, 'rev-parse', 'HEAD').decode().strip() != COMMIT:
        raise ValueError('wrong Linux commit pin')
    if git(source, 'rev-parse', 'HEAD^{tree}').decode().strip() != TREE:
        raise ValueError('wrong Linux root tree pin')
    result = {}
    for row in git(source, 'ls-tree', '-r', '-z', 'HEAD').split(b'\0'):
        if not row:
            continue
        meta, rawpath = row.split(b'\t', 1)
        mode, kind, oid = meta.decode('ascii').split()
        path = os.fsdecode(rawpath)
        if path in result:
            raise ValueError('duplicate tracked path')
        result[path] = (mode, kind, oid)
    if len(result) != 96081:
        raise ValueError('pinned recursive tree inventory count differs')
    return result


def verify_file(source: Path, path: str, entry: tuple[str, str, str]) -> None:
    posix = PurePosixPath(path)
    if posix.is_absolute() or '..' in posix.parts or '.' in posix.parts or not posix.parts:
        raise ValueError('noncanonical source path')
    p = source / path
    # Never follow a source-tree symlink used as a parent.
    if any((source / Path(*posix.parts[:i])).is_symlink() for i in range(1, len(posix.parts))):
        raise ValueError('symlink parent in source tree')
    mode, kind, oid = entry
    st = p.lstat()
    if mode == '120000' and kind == 'blob' and stat.S_ISLNK(st.st_mode):
        raw = os.fsencode(os.readlink(p))
    elif mode in ('100644', '100755') and kind == 'blob' and stat.S_ISREG(st.st_mode):
        if bool(st.st_mode & 0o111) != (mode == '100755'):
            raise ValueError(f'source executable bit differs: {path}')
        raw = p.read_bytes()
    else:
        raise ValueError(f'source leaf type differs: {path}')
    if blob(raw) != oid:
        raise ValueError(f'source blob identity differs: {path}')


def verify_source(source: Path) -> tuple[dict, dict]:
    tracked = tracked_tree(source)
    selected = set()
    for root, dirs, files in os.walk(source, followlinks=False):
        rp = Path(root)
        if rp == source:
            dirs[:] = [d for d in dirs if d != '.git']
            files = [f for f in files if f != '.git']
        for name in list(dirs):
            if (rp / name).is_symlink():
                dirs.remove(name)
                files.append(name)
        for name in files:
            rel = (rp / name).relative_to(source).as_posix()
            if rel not in tracked:
                raise ValueError(f'untracked source leaf: {rel}')
            verify_file(source, rel, tracked[rel])
            selected.add(rel)
    kconfigs = {p for p in tracked if PurePosixPath(p).name == 'Kconfig'
                or PurePosixPath(p).name.startswith('Kconfig.')}
    if len(kconfigs) != 1942 or not kconfigs <= selected:
        raise ValueError('not every pinned Kconfig candidate is materialized')
    foundational = {'Makefile', 'Kconfig', 'arch/x86/Makefile',
                    'arch/x86/configs/x86_64_defconfig', 'arch/x86/configs/i386_defconfig',
                    'scripts/kconfig/conf.c', 'scripts/kconfig/confdata.c',
                    'scripts/kconfig/parser.y', 'scripts/kconfig/lexer.l',
                    'scripts/kconfig/Makefile', 'scripts/kconfig/tests/conftest.py'}
    foundational |= {p for p in tracked if p.startswith('scripts/')}
    if not foundational <= selected:
        raise ValueError('pinned Kbuild/conf source input incomplete')
    rows = [{'path': p, 'mode': tracked[p][0], 'oid': tracked[p][2]} for p in sorted(selected)]
    return tracked, {'materialized_leaves': len(rows), 'kconfig_candidates': len(kconfigs),
                     'materialized_sha256': digest(json_bytes(rows)), 'rows': rows}


def parse_dotconfig(data: bytes) -> dict[str, str | None]:
    """Retain explicit unset and decode exactly confdata.c's string escaping."""
    out: dict[str, str | None] = {}
    for line in data.decode('utf-8', 'strict').split('\n'):
        if not line:
            continue
        a, n = ASSIGN.fullmatch(line), UNSET.fullmatch(line)
        if a:
            key, value = a.groups()
            if value.startswith('"'):
                if not value.endswith('"') or len(value) < 2:
                    raise ValueError('malformed Kconfig string')
                interior = value[1:-1]
                parts = []
                i = 0
                while i < len(interior):
                    c = interior[i]
                    if c == '\\':
                        i += 1
                        if i >= len(interior) or interior[i] not in ('"', '\\'):
                            raise ValueError('invalid Kconfig escape')
                        c = interior[i]
                    elif c == '"':
                        raise ValueError('unescaped Kconfig quote')
                    parts.append(c)
                    i += 1
                value = ''.join(parts)
            elif not re.fullmatch(r'[ym]|-?[0-9]+|(?:0x)?[0-9a-fA-F]+', value):
                raise ValueError('unknown Kconfig value syntax')
        elif n:
            key, value = n.group(1), None
        elif line.startswith('#'):
            if line.startswith('# CONFIG_'):
                raise ValueError('malformed explicit unset')
            continue
        else:
            raise ValueError('unparsed .config line')
        if key in out:
            raise ValueError('duplicate .config symbol')
        out[key] = value
    if not out:
        raise ValueError('empty .config')
    return out


def parse_autoconf(data: bytes) -> dict[str, str]:
    out = {}
    for line in data.decode('utf-8', 'strict').split('\n'):
        if not line or line.startswith('#'):
            continue
        a = ASSIGN.fullmatch(line)
        if not a or a.group(1) in out:
            raise ValueError('invalid or duplicate auto.conf symbol')
        out[a.group(1)] = a.group(2)
    if not out:
        raise ValueError('empty auto.conf')
    return out


def parsed_dependencies(data: bytes) -> list[str]:
    lines = data.decode('utf-8', 'strict').split('\n')
    if lines.count('deps_config := \\') != 1:
        raise ValueError('missing/duplicate generated dependency assignment')
    start = lines.index('deps_config := \\') + 1
    end = lines.index('$(autoconfig): $(deps_config)', start)
    body = lines[start:end]
    if not body or body[-1] != '':
        raise ValueError('unterminated dependency assignment')
    deps = []
    for line in body[:-1]:
        match = DEP.fullmatch(line)
        if not match:
            raise ValueError('unparsed generated Kconfig dependency')
        path = match.group(1)
        p = PurePosixPath(path)
        if p.is_absolute() or '..' in p.parts or str(p) != path or path in deps:
            raise ValueError('unsafe or duplicate generated dependency path')
        deps.append(path)
    if not deps or deps[0] != 'Kconfig' or 'arch/x86/Kconfig' not in deps:
        raise ValueError('missing evaluated Kconfig roots')
    return deps


def resolved_profile(dotconfig: bytes, autoconf: bytes, cmd: bytes, arch: str,
                     source: Path, tracked: dict) -> dict:
    dot = parse_dotconfig(dotconfig)
    auto = parse_autoconf(autoconf)
    if {k: v for k, v in dot.items() if v is not None} != auto:
        raise ValueError('Kbuild auto.conf disagrees with resolved .config')
    wanted = {'x86_64': ('CONFIG_X86_64', 'CONFIG_X86_32'),
              'i386': ('CONFIG_X86_32', 'CONFIG_X86_64')}[arch]
    if dot.get(wanted[0]) != 'y' or dot.get(wanted[1]) not in (None, 'n'):
        raise ValueError('resolved architecture contradicts request')
    if (dot.get('CONFIG_64BIT') == 'y') != (arch == 'x86_64'):
        raise ValueError('resolved 64BIT contradicts request')
    if f'ifneq "$(ARCH)" "{arch}"' not in cmd.decode('utf-8').splitlines():
        raise ValueError('generated dependency file did not bind ARCH')
    deps = parsed_dependencies(cmd)
    rows = []
    for path in deps:
        entry = tracked.get(path)
        if not entry or entry[0] not in ('100644', '100755') or entry[1] != 'blob':
            raise ValueError('evaluated include is not a pinned regular blob')
        verify_file(source, path, entry)
        rows.append({'path': path, 'oid': entry[2]})
    counts = {'serialized_symbols': len(dot), 'active_assignments': len(auto),
              'explicit_unset': sum(v is None for v in dot.values()),
              'y': sum(v == 'y' for v in auto.values()),
              'm': sum(v == 'm' for v in auto.values()), 'parsed_include_files': len(deps)}
    return {'counts': counts, 'config_sha256': digest(dotconfig),
            'resolved_map_sha256': digest(json_bytes(dot)), 'auto_conf_sha256': digest(autoconf),
            'dependency_cmd_sha256': digest(cmd), 'dependencies_sha256': digest(json_bytes(rows)),
            'dependencies': rows, 'resolved_map': dot}


def build_env(tool_path: str, home: Path, bison_data: str | None,
              python_path: str | None) -> tuple[dict[str, str], dict]:
    env = {'PATH': tool_path, 'HOME': str(home), 'LC_ALL': 'C', 'LANG': 'C',
           'TZ': 'UTC', 'PYTHONDONTWRITEBYTECODE': '1', 'PYTEST_DISABLE_PLUGIN_AUTOLOAD': '1'}
    identities = {}
    for name in TOOLS:
        path = shutil.which(name, path=tool_path)
        if not path:
            raise ValueError(f'missing required tool: {name}')
        real = Path(path).resolve()
        identities[name] = {'sha256': digest(real.read_bytes())}
        if name not in ('sh',):
            proc = subprocess.run([path, '--version'], env=env, capture_output=True, timeout=20)
            if proc.returncode != 0 or not proc.stdout:
                raise ValueError(f'cannot identify tool version: {name}')
            identities[name]['version'] = proc.stdout.decode('utf-8', 'replace').splitlines()[0]
    if bison_data:
        data = Path(bison_data).resolve(strict=True)
        if not data.is_dir():
            raise ValueError('Bison data directory missing')
        env['BISON_PKGDATADIR'] = str(data)
        rows = [(p.relative_to(data).as_posix(), digest(p.read_bytes()))
                for p in sorted(data.rglob('*')) if p.is_file()]
        identities['bison_data_sha256'] = digest(json_bytes(rows))
    env['M4'] = shutil.which('m4', path=tool_path)
    if python_path:
        data = Path(python_path).resolve(strict=True)
        if not data.is_dir():
            raise ValueError('pytest module path missing')
        env['PYTHONPATH'] = str(data)
    pytest = subprocess.run(['python3', '-m', 'pytest', '--version'], env=env,
                            capture_output=True, timeout=20)
    if pytest.returncode != 0 or not pytest.stdout.startswith(b'pytest '):
        raise ValueError('missing original Kconfig pytest runner')
    identities['pytest'] = pytest.stdout.decode().strip()
    if python_path:
        rows = [(p.relative_to(data).as_posix(), digest(p.read_bytes()))
                for p in sorted(data.rglob('*'))
                if p.is_file() and (p.suffix == '.py' or p.name == 'RECORD')]
        identities['pytest_input_sha256'] = digest(json_bytes(rows))
    return env, identities


def run_make(source: Path, output: Path, arch: str, target: str, env: dict,
             logs: Path, timeout: int) -> dict:
    argv = ['make', '-C', str(source), f'O={output}', f'ARCH={arch}',
            'CC=gcc', 'HOSTCC=gcc', 'LD=ld', 'AR=ar', 'NM=nm', 'OBJCOPY=objcopy',
            'OBJDUMP=objdump', 'READELF=readelf', 'STRIP=strip', 'V=1', target]
    run = subprocess.run(argv, env=env, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
    filename = logs / f'{target}.log'
    filename.write_bytes(run.stdout + b'\n--- STDERR ---\n' + run.stderr)
    if run.returncode != 0:
        raise ValueError(f'original Kbuild target failed: {arch}/{target}, see local log')
    return {'argv': [a.replace(str(source), '<LINUX>').replace(str(output), '<OUT>') for a in argv],
            'exit_code': run.returncode, 'stdout_sha256': digest(run.stdout),
            'stderr_sha256': digest(run.stderr), 'stdout_bytes': len(run.stdout),
            'stderr_bytes': len(run.stderr)}


def qualify(source: Path, out: Path, arches: list[str], profiles: list[str],
            tool_path: str, bison_data: str | None, python_path: str | None,
            timeout: int) -> dict:
    if not arches or len(arches) != len(set(arches)) or not set(arches) <= set(ARCHES):
        raise ValueError('unsupported or duplicate architecture')
    if not profiles or len(profiles) != len(set(profiles)) or not set(profiles) <= set(PROFILES):
        raise ValueError('unsupported or duplicate profile')
    if not 1 <= timeout <= 300:
        raise ValueError('per-target timeout is outside bounded range')
    source = source.resolve(strict=True)
    out = out.resolve()
    if out == source or source in out.parents or out in source.parents or out.exists():
        raise ValueError('output must be a fresh separate directory')
    tracked, source_report = verify_source(source)
    out.mkdir(parents=True)
    (out / 'home').mkdir()
    env, identities = build_env(tool_path, out / 'home', bison_data, python_path)
    (out / 'materialized-source.json').write_bytes(json_bytes(source_report))
    results = []
    oracle = None
    for arch in arches:
        for profile in profiles:
            root = out / arch / profile
            initial = root / 'initial'
            cold = root / 'cold'
            for d in (initial, cold, root / 'logs', root / 'cold-logs'):
                d.mkdir(parents=True)
            (root / 'initial-home').mkdir()
            (root / 'cold-home').mkdir()
            initial_env = {**env, 'HOME': str(root / 'initial-home')}
            cold_env = {**env, 'HOME': str(root / 'cold-home')}
            commands = [run_make(source, initial, arch, profile, initial_env, root / 'logs', timeout)]
            conf = initial / 'scripts/kconfig/conf'
            if not conf.is_file():
                raise ValueError('pinned Kbuild did not build conf')
            original = (initial / '.config').read_bytes()
            commands.append(run_make(source, initial, arch, 'syncconfig', initial_env, root / 'logs', timeout))
            auto = (initial / 'include/config/auto.conf').read_bytes()
            cmd = (initial / 'include/config/auto.conf.cmd').read_bytes()
            if (initial / '.config').read_bytes() != original:
                raise ValueError('syncconfig changed original .config')
            summary = resolved_profile(original, auto, cmd, arch, source, tracked)
            # Re-run from original bytes in an independent new build directory.
            (cold / '.config').write_bytes(original)
            cold_commands = [run_make(source, cold, arch, 'olddefconfig', cold_env, root / 'cold-logs', timeout),
                             run_make(source, cold, arch, 'syncconfig', cold_env, root / 'cold-logs', timeout)]
            cold_config = (cold / '.config').read_bytes()
            cold_auto = (cold / 'include/config/auto.conf').read_bytes()
            cold_cmd = (cold / 'include/config/auto.conf.cmd').read_bytes()
            rebound = resolved_profile(cold_config, cold_auto, cold_cmd, arch, source, tracked)
            for key in ('resolved_map_sha256', 'dependencies_sha256', 'config_sha256',
                        'auto_conf_sha256', 'dependency_cmd_sha256'):
                if summary[key] != rebound[key]:
                    raise ValueError(f'cold Kconfig replay differs: {arch}/{profile}/{key}')
            if summary['resolved_map'] != rebound['resolved_map']:
                raise ValueError('cold Kconfig map differs')
            (root / 'evaluated-dependencies.json').write_bytes(json_bytes(summary.pop('dependencies')))
            (root / 'resolved-map.json').write_bytes(json_bytes(summary.pop('resolved_map')))
            if oracle is None:
                oracle_run = run_make(source, initial, arch, 'testconfig', initial_env, root / 'logs', timeout)
                log = (root / 'logs/testconfig.log').read_text(errors='strict')
                matched = re.findall(r'=+\s+(\d+) passed(?:,?[^=\n]*)?\s+in [0-9.]+s\s+=+', log)
                if (not matched or int(matched[-1]) != 21 or
                        not re.search(r'collected 21 items\b', log) or
                        re.search(r'\b\d+ (?:failed|skipped|xfailed|xpassed|errors?)\b', log)):
                    raise ValueError('original Linux Kconfig oracle did not pass cleanly')
                oracle = {'collected': 21, 'passed': int(matched[-1]), 'command': oracle_run,
                          'conf_sha256': digest(conf.read_bytes())}
            results.append({'arch': arch, 'srcarch': 'x86', 'profile': profile,
                            **summary, 'conf_sha256': digest(conf.read_bytes()),
                            'cold_conf_sha256': digest((cold / 'scripts/kconfig/conf').read_bytes()),
                            'cold_auto_conf_sha256': rebound['auto_conf_sha256'],
                            'cold_dependency_cmd_sha256': rebound['dependency_cmd_sha256'],
                            'cold_config_sha256': rebound['config_sha256'],
                            'cold_map_equal': True, 'cold_dependencies_equal': True,
                            'cold_raw_outputs_equal': True,
                            'commands': commands, 'cold_commands': cold_commands})
    _, after = verify_source(source)
    if after['materialized_sha256'] != source_report['materialized_sha256']:
        raise ValueError('pinned source mutated during Kconfig evaluation')
    report = {'schema': 'heptakernel.linux-kconfig-evaluated-x86.v1',
              'linux_commit': COMMIT, 'linux_root_tree': TREE,
              'status': 'PARTIAL_EVALUATED_BOUND_X86_KBUILD_PROFILES',
              'inventory_complete': False, 'full_rewrite_complete': False,
              'architecture_directories_covered': ['x86'], 'requested_arch_profiles': arches,
              'profiles': profiles, 'source_materialized_sha256': source_report['materialized_sha256'],
              'materialized_leaves': source_report['materialized_leaves'],
              'kconfig_candidate_paths_materialized': source_report['kconfig_candidates'],
              'tools': identities, 'upstream_testconfig': oracle, 'results': results,
              'limitations': ['Pinned upstream Kconfig executes, not HIA kernel behavior',
                              'Only explicit x86_64/i386 Kbuild configurations; no all-architecture claim',
                              'deps_config lists parsed files, not active kernel object files or every option',
                              'Compiler and build-tool version-specific configuration results']}
    (out / 'report.json').write_bytes(json_bytes(report))
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--arch', action='append', choices=ARCHES)
    parser.add_argument('--profile', action='append', choices=PROFILES)
    parser.add_argument('--tool-path', default=os.environ.get('PATH', os.defpath))
    parser.add_argument('--bison-data')
    parser.add_argument('--pytest-path')
    parser.add_argument('--timeout', type=int, default=120)
    a = parser.parse_args()
    try:
        result = qualify(a.source, a.out, a.arch or list(ARCHES), a.profile or list(PROFILES),
                         a.tool_path, a.bison_data, a.pytest_path, a.timeout)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'REJECT: {error}', file=sys.stderr)
        return 1
    print(json.dumps({'status': result['status'], 'profiles': len(result['results']),
                      'original_tests_passed': result['upstream_testconfig']['passed']}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
