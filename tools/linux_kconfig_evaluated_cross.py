#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Genuine target-compiler upstream Linux Kconfig evaluations (bounded).

Keeps the existing x86 evaluation and lexical matrix immutable. The actual
cross Kbuild environment, not a host compiler with a different ARCH label,
qualifies each explicit configuration profile.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import struct
import subprocess
import sys

import linux_kconfig_evaluated as fixed

ARCH = {
    'arm64': ('aarch64-linux-gnu-', 'aarch64-linux-gnu', 183, 2, 'CONFIG_ARM64', 'defconfig'),
    'riscv': ('riscv64-linux-gnu-', 'riscv64-linux-gnu', 243, 2, 'CONFIG_RISCV', 'defconfig'),
    'arm': ('arm-linux-gnueabihf-', 'arm-linux-gnueabihf', 40, 1, 'CONFIG_ARM', 'multi_v7_defconfig'),
}
CROSS_TOOLS = ('gcc', 'ld', 'as', 'ar', 'nm', 'objcopy', 'objdump', 'readelf', 'strip')
PROBE_SOURCE = b'int hepta_kconfig_target_identity(void) { return 0; }\n'


def elf_identity(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) < 52 or raw[:4] != b'\x7fELF' or raw[4] not in (1, 2) or raw[5] not in (1, 2):
        raise ValueError('target probe did not emit an ELF object')
    if raw[4] == 2 and len(raw) < 64:
        raise ValueError('truncated ELF64 header')
    fmt = '<HH' if raw[5] == 1 else '>HH'
    typ, machine = struct.unpack_from(fmt, raw, 16)
    if raw[6] != 1 or typ != 1:
        raise ValueError('target probe is not a current relocatable ELF object')
    return machine, raw[4], raw[5], typ


def probe_run(argv: list[str], env: dict, cwd: Path, source: bytes | None = None) -> bytes:
    p = subprocess.run(argv, input=source, cwd=cwd, env=env, capture_output=True, timeout=30)
    if p.returncode:
        raise ValueError(f'actual target probe failed: {argv[0]}')
    return p.stdout


def target_probe(arch: str, env: dict, root: Path, bits: int, big_endian: bool) -> dict:
    prefix, machine_name, expected_machine, _, _, _ = ARCH[arch]
    probe_dir = root / f'elf-{bits}-{"be" if big_endian else "le"}'
    probe_dir.mkdir()
    options = []
    ldoptions = []
    if arch == 'riscv':
        if bits == 32:
            options = ['-march=rv32imac', '-mabi=ilp32']
            ldoptions = ['-m', 'elf32lriscv']
        elif bits == 64:
            options = ['-march=rv64imac', '-mabi=lp64']
            ldoptions = ['-m', 'elf64lriscv']
        else:
            raise ValueError('unsupported RISC-V width')
        if big_endian:
            raise ValueError('this RISC-V target profile does not bind big-endian')
    elif arch == 'arm64':
        if bits != 64:
            raise ValueError('ARM64 must resolve to 64-bit')
        if big_endian:
            options = ['-mbig-endian']
            ldoptions = ['-EB']
    elif arch == 'arm':
        if bits != 32:
            raise ValueError('ARM must resolve to 32-bit')
        if big_endian:
            options = ['-mbig-endian']
            ldoptions = ['-EB']
    argv = [prefix + 'gcc', *options, '-ffreestanding', '-fno-pic', '-x', 'c', '-c', '-', '-o', 'probe.o']
    probe_run(argv, env, probe_dir, PROBE_SOURCE)
    compiled = (probe_dir / 'probe.o').read_bytes()
    link = [prefix + 'ld', *ldoptions, '-r', '-o', 'linked.o', 'probe.o']
    probe_run(link, env, probe_dir)
    linked = (probe_dir / 'linked.o').read_bytes()
    expected = (expected_machine, 2 if bits == 64 else 1, 2 if big_endian else 1, 1)
    if elf_identity(compiled) != expected or elf_identity(linked) != expected:
        raise ValueError('host or wrong-target ELF cannot qualify cross Kconfig')
    return {'architecture': arch, 'dumpmachine': machine_name, 'bits': bits,
            'endian': 'big' if big_endian else 'little', 'elf_machine': expected_machine,
            'compile_argv': argv, 'link_argv': link, 'probe_source_sha256': fixed.digest(PROBE_SOURCE),
            'compiled_sha256': fixed.digest(compiled), 'linked_sha256': fixed.digest(linked)}


def cross_tools(arch: str, tool_path: str, env: dict, root: Path) -> dict:
    prefix, machine_name, _, cls, _, _ = ARCH[arch]
    identities = {}
    for tool in CROSS_TOOLS:
        name = prefix + tool
        path = shutil.which(name, path=tool_path)
        if not path:
            raise ValueError(f'missing genuine cross tool: {name}')
        raw = Path(path).resolve(strict=True).read_bytes()
        version = probe_run([name, '--version'], env, root).decode('utf-8', 'strict').splitlines()[0]
        identities[tool] = {'name': name, 'sha256': fixed.digest(raw), 'version': version}
    got = probe_run([prefix + 'gcc', '-dumpmachine'], env, root).decode().strip()
    if got != machine_name:
        raise ValueError('cross GCC target triple differs')
    internals = {}
    for tool in ('cc1', 'as', 'ld', 'collect2'):
        actual = probe_run([prefix + 'gcc', '-print-prog-name=' + tool], env, root).decode().strip()
        p = Path(actual)
        if not p.is_absolute():
            resolved = shutil.which(actual, path=tool_path)
            if not resolved:
                raise ValueError(f'cross GCC internal tool unavailable: {tool}')
            p = Path(resolved)
        if p.is_file():
            internals[tool] = fixed.digest(p.resolve().read_bytes())
        else:
            raise ValueError(f'cross GCC internal tool unavailable: {tool}')
    default_probe = target_probe(arch, env, root, 64 if cls == 2 else 32, False)
    return {'target_triple': got, 'prefix': prefix, 'tools': identities,
            'compiler_internal_sha256': internals, 'default_elf_probe': default_probe}


def dependencies(data: bytes, arch: str) -> list[str]:
    lines = data.decode('utf-8', 'strict').split('\n')
    if lines.count('deps_config := \\') != 1:
        raise ValueError('missing/duplicate generated dependency assignment')
    start = lines.index('deps_config := \\') + 1
    end = lines.index('$(autoconfig): $(deps_config)', start)
    body = lines[start:end]
    if not body or body[-1] != '':
        raise ValueError('unterminated dependency assignment')
    out = []
    seen = set()
    for line in body[:-1]:
        match = fixed.DEP.fullmatch(line)
        if not match:
            raise ValueError('unparsed generated Kconfig dependency')
        path = match.group(1)
        p = PurePosixPath(path)
        if p.is_absolute() or '..' in p.parts or str(p) != path or path in seen:
            raise ValueError('unsafe or duplicate generated dependency path')
        out.append(path)
        seen.add(path)
    if not out or out[0] != 'Kconfig' or f'arch/{arch}/Kconfig' not in seen:
        raise ValueError('missing requested evaluated architecture root')
    return out


def check_profile(dotconfig: bytes, autoconf: bytes, cmd: bytes, arch: str,
                  source: Path, tracked: dict) -> dict:
    prefix, _, _, _, symbol, _ = ARCH[arch]
    dot = fixed.parse_dotconfig(dotconfig)
    auto = fixed.parse_autoconf(autoconf)
    if {k: v for k, v in dot.items() if v is not None} != auto:
        raise ValueError('Kbuild auto.conf disagrees with resolved .config')
    if dot.get(symbol) != 'y':
        raise ValueError('resolved architecture contradicts target compiler request')
    for other, (_, _, _, _, other_symbol, _) in ARCH.items():
        if other != arch and dot.get(other_symbol) == 'y':
            raise ValueError('conflicting resolved architecture identity')
    bits = 64 if dot.get('CONFIG_64BIT') == 'y' else 32
    if arch == 'arm64' and bits != 64 or arch == 'arm' and bits != 32:
        raise ValueError('resolved architecture width differs')
    if arch == 'riscv':
        rv32, rv64 = dot.get('CONFIG_ARCH_RV32I') == 'y', dot.get('CONFIG_ARCH_RV64I') == 'y'
        if rv32 == rv64 or rv64 != (bits == 64) or (dot.get('CONFIG_32BIT') == 'y') != rv32:
            raise ValueError('RISC-V resolved ISA/width differs')
    big = dot.get('CONFIG_CPU_BIG_ENDIAN') == 'y'
    lines = cmd.decode('utf-8', 'strict').splitlines()
    for key, value in [('ARCH', arch), ('CC', prefix+'gcc'), ('LD', prefix+'ld')]:
        if f'ifneq "$({key})" "{value}"' not in lines:
            raise ValueError(f'generated dependency file did not bind {key}')
    deps = dependencies(cmd, arch)
    rows = []
    for path in deps:
        entry = tracked.get(path)
        if not entry or entry[0] not in ('100644', '100755') or entry[1] != 'blob':
            raise ValueError('evaluated include is not a pinned regular blob')
        fixed.verify_file(source, path, entry)
        rows.append({'path': path, 'oid': entry[2]})
    return {'counts': {'serialized_symbols': len(dot), 'active_assignments': len(auto),
                       'explicit_unset': sum(v is None for v in dot.values()),
                       'y': sum(v == 'y' for v in auto.values()), 'm': sum(v == 'm' for v in auto.values()),
                       'parsed_include_files': len(rows)},
            'resolved_bits': bits, 'resolved_endian': 'big' if big else 'little',
            'config_sha256': fixed.digest(dotconfig), 'auto_conf_sha256': fixed.digest(autoconf),
            'dependency_cmd_sha256': fixed.digest(cmd), 'dependencies_sha256': fixed.digest(fixed.json_bytes(rows)),
            'resolved_map_sha256': fixed.digest(fixed.json_bytes(dot)), 'dependencies': rows, 'resolved_map': dot}


def run_make(source: Path, output: Path, arch: str, target: str, env: dict,
             logs: Path, timeout: int) -> dict:
    prefix = ARCH[arch][0]
    argv = ['make', '-C', str(source), f'O={output}', f'ARCH={arch}', f'CROSS_COMPILE={prefix}',
            f'CC={prefix}gcc', 'HOSTCC=gcc', *[f'{n.upper()}={prefix}{n}' for n in CROSS_TOOLS[1:] if n != 'as'],
            'V=1', target]
    with subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            stdout, stderr = proc.communicate()
            (logs / f'{target}.log').write_bytes(stdout + b'\n--- STDERR ---\n' + stderr)
            raise ValueError(f'original cross Kbuild target timed out: {arch}/{target}') from None
        (logs / f'{target}.log').write_bytes(stdout + b'\n--- STDERR ---\n' + stderr)
        if proc.returncode:
            raise ValueError(f'original cross Kbuild target failed: {arch}/{target}, see local log')
    if target == 'defconfig':
        expected = f'--defconfig=arch/{arch}/configs/{ARCH[arch][5]} Kconfig'.encode()
        if expected not in stdout:
            raise ValueError('Kbuild defconfig did not invoke the original architecture definition')
    return {'argv': [a.replace(str(source), '<LINUX>').replace(str(output), '<OUT>') for a in argv],
            'exit_code': proc.returncode, 'stdout_sha256': fixed.digest(stdout), 'stderr_sha256': fixed.digest(stderr),
            'stdout_bytes': len(stdout), 'stderr_bytes': len(stderr)}


def qualify(source: Path, out: Path, arch: str, profiles: list[str], tool_path: str,
            bison_data: str | None, python_path: str | None, lib_path: str | None,
            timeout: int) -> dict:
    if arch not in ARCH:
        raise ValueError('target architecture not yet qualified by this gate')
    if not profiles or len(profiles) != len(set(profiles)) or not set(profiles) <= set(fixed.PROFILES):
        raise ValueError('unsupported or duplicate profile')
    if not 1 <= timeout <= 300:
        raise ValueError('per-target timeout is outside bounded range')
    source = source.resolve(strict=True)
    out = out.resolve()
    if out == source or source in out.parents or out in source.parents or out.exists():
        raise ValueError('output must be a fresh separate directory')
    tracked, source_report = fixed.verify_source(source)
    rows = {r['path']: r['oid'] for r in source_report['rows']}
    necessary = {f'arch/{arch}/Makefile', f'arch/{arch}/configs/{ARCH[arch][5]}'}
    if not necessary <= set(rows):
        raise ValueError('selected target Kbuild source inputs not materialized')
    out.mkdir(parents=True)
    (out / 'home').mkdir()
    env, host_tools = fixed.build_env(tool_path, out / 'home', bison_data, python_path)
    if lib_path:
        dirs = [Path(p).resolve(strict=True) for p in lib_path.split(os.pathsep)]
        if not dirs or not all(p.is_dir() for p in dirs):
            raise ValueError('invalid cross host library input directory')
        env['LD_LIBRARY_PATH'] = os.pathsep.join(map(str, dirs))
        host_tools['cross_library_dirs_sha256'] = fixed.digest(fixed.json_bytes([
            [i, p.relative_to(d).as_posix(), fixed.digest(p.read_bytes())]
            for i, d in enumerate(dirs) for p in sorted(d.rglob('*')) if p.is_file()]))
    (out / 'probe').mkdir()
    toolchain = cross_tools(arch, tool_path, env, out / 'probe')
    (out / 'materialized-source.json').write_bytes(fixed.json_bytes(source_report))
    results = []
    oracle = None
    for profile in profiles:
        root = out / arch / profile
        initial, cold = root / 'initial', root / 'cold'
        for d in (initial, cold, root / 'logs', root / 'cold-logs', root / 'initial-home', root / 'cold-home'):
            d.mkdir(parents=True)
        initial_env, cold_env = {**env, 'HOME': str(root / 'initial-home')}, {**env, 'HOME': str(root / 'cold-home')}
        commands = [run_make(source, initial, arch, profile, initial_env, root / 'logs', timeout)]
        conf = initial / 'scripts/kconfig/conf'
        original = (initial / '.config').read_bytes()
        commands.append(run_make(source, initial, arch, 'syncconfig', initial_env, root / 'logs', timeout))
        auto = (initial / 'include/config/auto.conf').read_bytes()
        cmd = (initial / 'include/config/auto.conf.cmd').read_bytes()
        if (initial / '.config').read_bytes() != original:
            raise ValueError('syncconfig changed original .config')
        summary = check_profile(original, auto, cmd, arch, source, tracked)
        actual_probe = target_probe(arch, env, root, summary['resolved_bits'], summary['resolved_endian'] == 'big')
        (cold / '.config').write_bytes(original)
        cold_commands = [run_make(source, cold, arch, 'olddefconfig', cold_env, root / 'cold-logs', timeout),
                         run_make(source, cold, arch, 'syncconfig', cold_env, root / 'cold-logs', timeout)]
        cold_config = (cold / '.config').read_bytes()
        cold_auto = (cold / 'include/config/auto.conf').read_bytes()
        cold_cmd = (cold / 'include/config/auto.conf.cmd').read_bytes()
        if (cold_config, cold_auto, cold_cmd) != (original, auto, cmd):
            raise ValueError('cold original Kbuild raw outputs differ')
        rebound = check_profile(cold_config, cold_auto, cold_cmd, arch, source, tracked)
        if rebound != summary:
            raise ValueError('cold target evaluation differs')
        (root / 'resolved-map.json').write_bytes(fixed.json_bytes(summary.pop('resolved_map')))
        (root / 'evaluated-dependencies.json').write_bytes(fixed.json_bytes(summary.pop('dependencies')))
        if oracle is None:
            oracle_run = run_make(source, initial, arch, 'testconfig', initial_env, root / 'logs', timeout)
            log = (root / 'logs/testconfig.log').read_text(errors='strict')
            if not re.search(r'collected 21 items\b', log) or not re.search(r'=+\s+21 passed\s+in [0-9.]+s\s+=+', log) or re.search(r'\b\d+ (?:failed|skipped|xfailed|xpassed|errors?)\b', log):
                raise ValueError('original Kconfig testconfig did not pass exact 21-case roster')
            oracle = {'collected': 21, 'passed': 21, 'command': oracle_run, 'conf_sha256': fixed.digest(conf.read_bytes())}
        results.append({'arch': arch, 'srcarch': arch, 'profile': profile, **summary,
                        'actual_target_elf_probe': actual_probe,
                        'conf_sha256': fixed.digest(conf.read_bytes()),
                        'cold_conf_sha256': fixed.digest((cold / 'scripts/kconfig/conf').read_bytes()),
                        'cold_config_sha256': rebound['config_sha256'], 'cold_auto_conf_sha256': rebound['auto_conf_sha256'],
                        'cold_dependency_cmd_sha256': rebound['dependency_cmd_sha256'],
                        'cold_raw_outputs_equal': True, 'cold_map_equal': True, 'cold_dependencies_equal': True,
                        'commands': commands, 'cold_commands': cold_commands})
    _, after = fixed.verify_source(source)
    if after['materialized_sha256'] != source_report['materialized_sha256']:
        raise ValueError('pinned source mutated during cross evaluation')
    report = {'schema': 'heptakernel.linux-kconfig-evaluated-cross.v1', 'linux_commit': fixed.COMMIT,
              'linux_root_tree': fixed.TREE, 'status': 'PARTIAL_EVALUATED_BOUND_CROSS_KBUILD_PROFILES',
              'inventory_complete': False, 'full_rewrite_complete': False,
              'architecture_directory_covered': arch, 'requested_arch': arch, 'profiles': profiles,
              'source_materialized_sha256': source_report['materialized_sha256'],
              'materialized_leaves': source_report['materialized_leaves'],
              'kconfig_candidate_paths_materialized': source_report['kconfig_candidates'],
              'host_tools': host_tools, 'target_toolchain': toolchain, 'upstream_testconfig': oracle, 'results': results,
              'limitations': ['Target ELF compilation/link only validates architecture/width/endian, not a Linux kernel build',
                              'Actual pinned Kconfig profiles, not all user options or HIA implementation',
                              'This architecture requires the explicitly identified real cross target toolchain']}
    (out / 'report.json').write_bytes(fixed.json_bytes(report))
    return report


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--arch', choices=ARCH, required=True)
    p.add_argument('--profile', action='append', choices=fixed.PROFILES)
    p.add_argument('--tool-path', default=os.environ.get('PATH', os.defpath))
    p.add_argument('--bison-data')
    p.add_argument('--pytest-path')
    p.add_argument('--cross-library-path')
    p.add_argument('--timeout', type=int, default=120)
    a = p.parse_args()
    try:
        report = qualify(a.source, a.out, a.arch, a.profile or list(fixed.PROFILES), a.tool_path,
                         a.bison_data, a.pytest_path, a.cross_library_path, a.timeout)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f'REJECT: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({'status': report['status'], 'arch': a.arch, 'profiles': len(report['results']),
                      'original_tests_passed': report['upstream_testconfig']['passed']}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
