#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual bounded Linux tmpfs exec observations in an explicit local VM.

Prefix result expectations remain with the caller. The supplied ELF never
executes on the host, and no host address discovery occurs. Callers explicitly
declare when an existing supplied ELF contains its own assertions.
"""
from __future__ import annotations
from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_linux_shmem_reference as kernel_builder
C_SOURCE = ROOT / 'tests/linux_reference/shmem_exec_init.c'
U64, LIMIT, MAX_CALLS = (1 << 64) - 1, 4096, 64
OP_BYTES, RECORD_BYTES, IDENTITY_BYTES = 4152, 264, 3464
TMPFS_MAGIC = 0x01021994
KINDS = dict(open=(1, 257), pwrite=(2, 18), exec=(3, 59), dup=(4, 32),
             close=(5, 3), truncate=(6, 77), seek=(7, 8), setfd=(8, 72), fcntl=(9, 72))
NAMES = {0x600F00: 'alpha', 0x600F10: 'beta', 0x600F20: 'alphb'}
BACKING_NAMES = ('root_statfs', 'work_statfs', 'memfd_statfs', 'alpha_initial_stat',
                 'alpha_final_stat', 'alpha_final_statfs', 'beta_initial_stat',
                 'beta_final_stat', 'beta_final_statfs')
WORD_NAMES = ('parent_pid', 'child_pid', 'wait_result', 'raw_wait_status',
              'report_fd', 'report_fd_flags', 'cpuid7_ecx', 'cpuid80000008_eax',
              'root_statfs_result', 'work_statfs_result', 'memfd_fd', 'memfd_statfs_result',
              'memfd_close_result', 'alpha_seed_write', 'alpha_seed_close', 'alpha_closed_getfd',
              'beta_seed_write', 'beta_seed_close', 'beta_closed_getfd',
              'alpha_final_stat_result', 'alpha_final_statfs_result',
              'beta_final_stat_result', 'beta_final_statfs_result',
              'alpha_bytes', 'beta_bytes', 'prefix_stream_bytes', 'prefix_input_count',
              'prefix_record_bytes', 'uname_result', 'cmdline_bytes', 'mount_tmpfs_result', 'mount_proc_result')


@dataclass(frozen=True)
class Configuration:
    kernel_build: Path
    kernel: Path
    qemu: Path
    qemu_binary: Path
    board: str


def sha(data):
    return hashlib.sha256(data).hexdigest()


def signed(value):
    return value if value < 1 << 63 else value - (1 << 64)


def tool_identity(path):
    path = Path(path).resolve()
    return dict(path=str(path), sha256=sha(path.read_bytes()), bytes=path.stat().st_size)


def command(argv, **kwargs):
    return subprocess.run([str(arg) for arg in argv], check=True, capture_output=True, timeout=40, **kwargs)


def pack_prefix(rows, preexec_fds=(None, None)):
    """Serialize existing eight-field tuples, omitting expected results.

    Raw u64 numbers are preserved, while the low32 syscall is a closed enum.
    Known pathname tokens and supplied payloads are translated by the guest.
    """
    assert len(rows) <= MAX_CALLS and len(preexec_fds) == 2
    assert all(fd is None or isinstance(fd, int) and 0 <= fd < 8 for fd in preexec_fds)
    selectors = tuple(U64 if fd is None else fd for fd in preexec_fds)
    packed = bytearray(struct.pack('<8s5Q', b'SHMX734I', 1, len(rows), OP_BYTES, *selectors))
    manifest = []
    for phase, row in enumerate(rows):
        assert len(row) == 8
        kind, nr, a, b, c, d, _expected_not_serialized, payload = row
        tag, required = KINDS[kind]
        raw_nr = nr & U64
        assert raw_nr & 0xFFFFFFFF == required and isinstance(payload, bytes) and len(payload) <= LIMIT
        args = tuple(value & U64 for value in (a, b, c, d))
        if kind == 'open':
            assert args[1] in NAMES
        elif kind == 'exec':
            assert args[0] in NAMES and args[1] in (0x600F40, U64) and args[2] in (0, U64)
        else:
            assert args[0] & 0xFFFFFFFF < 8
        assert (kind == 'pwrite' and args[2] == len(payload)) or (kind != 'pwrite' and not payload)
        if kind in ('setfd', 'fcntl'):
            assert args[1] & 0xFFFFFFFF == (2 if kind == 'setfd' else 1)
        packed += struct.pack('<7Q', tag, raw_nr, *args, len(payload)) + payload + bytes(LIMIT - len(payload))
        manifest.append(dict(phase=phase, kind=kind, tag=tag, syscall=raw_nr, arguments=list(args),
                             payload_bytes=len(payload), payload_sha256=sha(payload)))
    assert len(packed) == 48 + len(rows) * OP_BYTES
    return bytes(packed), manifest


def elf_identity(image):
    assert 64 <= len(image) <= LIMIT and image[:7] == b'\x7fELF\x02\x01\x01'
    header = struct.unpack_from('<HHIQQQIHHHHHH', image, 16)
    kind, machine, version, entry, offset = header[:5]
    assert (kind, machine, version) == (2, 62, 1) and header[7:9] == (64, 56)
    count = header[9]
    assert 0 < count <= 8 and offset + count * 56 <= len(image)
    segments = []
    for index in range(count):
        ptype, flags, file_offset, virtual, physical, filesz, memsz, alignment = struct.unpack_from('<II6Q', image, offset + index * 56)
        assert ptype != 3, 'The reference subject must be freestanding'
        if ptype != 1:
            continue
        assert file_offset + filesz <= len(image) and filesz <= memsz
        assert 0 < virtual <= virtual + memsz < (1 << 47) and not flags & ~7
        segments.append(dict(index=index, flags=flags, offset=file_offset, address=virtual,
                             file_bytes=filesz, memory_bytes=memsz, alignment=alignment,
                             file_sha256=sha(image[file_offset:file_offset + filesz])))
    assert any(row['flags'] & 1 and row['address'] <= entry < row['address'] + row['memory_bytes'] for row in segments)
    return dict(bytes=len(image), sha256=sha(image), entry=entry, load_segments=segments,
                supplied_static_elf_only=True, host_execution=False)


def newc(entries):
    archive = bytearray()
    for inode, (name, mode, data, major, minor) in enumerate(entries + [('TRAILER!!!', 0, b'', 0, 0)], 1):
        encoded = name.encode() + b'\0'
        fields = (inode, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1, 0, len(data),
                  0, 0, major, minor, len(encoded), 0)
        archive += b'070701' + b''.join(f'{value:08x}'.encode() for value in fields) + encoded
        archive += bytes(-len(archive) % 4) + data
        archive += bytes(-len(archive) % 4)
    return bytes(archive + bytes(-len(archive) % 512))


def build_init(output, image, beta, prefix, *, subject_contains_assertions=False):
    compiler = Path(shutil.which('gcc')).resolve()
    init = output / 'init'
    argv = [compiler, '-std=c11', '-Os', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
            '-fno-tree-loop-distribute-patterns', '-fno-strict-aliasing', '-fno-pie', '-no-pie',
            '-nostdlib', '-static', '-Wl,--build-id=none', '-Wl,-e,_start', C_SOURCE, '-o', init]
    process = command(argv)
    (output / 'compile.stdout').write_bytes(process.stdout)
    (output / 'compile.stderr').write_bytes(process.stderr)
    assert not command(['nm', '-u', init]).stdout.strip()
    assert b'INTERP' not in command(['readelf', '-l', init]).stdout
    guard = subprocess.run([str(init)], capture_output=True, timeout=5)
    assert guard.returncode == 78 and not guard.stdout and not guard.stderr
    (output / 'host-guard.json').write_text(json.dumps(dict(exit=78, stdout_bytes=0, stderr_bytes=0)) + '\n')
    entries = [(name, stat.S_IFDIR | 0o755, b'', 0, 0) for name in ('dev', 'work', 'proc')]
    entries.extend((('dev/console', stat.S_IFCHR | 0o600, b'', 5, 1),
                    ('init', stat.S_IFREG | 0o755, init.read_bytes(), 0, 0),
                    ('subject.elf', stat.S_IFREG | 0o400, image, 0, 0),
                    ('beta.bin', stat.S_IFREG | 0o400, beta, 0, 0),
                    ('prefix.bin', stat.S_IFREG | 0o400, prefix, 0, 0)))
    initrd = output / 'initramfs.cpio.gz'
    initrd.write_bytes(gzip.compress(newc(entries), mtime=0))
    return initrd, dict(compile_command=list(map(str, argv)), compiler=tool_identity(compiler),
                        init_sha256=sha(init.read_bytes()), initramfs_sha256=sha(initrd.read_bytes()),
                        host_guard_exit=78, no_guest_expected_results=not subject_contains_assertions,
                        prefix_contains_no_expected_results=True,
                        subject_contains_assertions=subject_contains_assertions,
                        entries=[dict(name=name, mode=mode, bytes=len(data), sha256=sha(data),
                                      device_major=major, device_minor=minor)
                                 for name, mode, data, major, minor in entries])


def decode_prefix(raw, inputs, preexec_fds):
    assert raw[:8] == b'SXPREF01' and len(raw) >= 48 + 8232 + 16
    version, count, record_bytes, child_pid, parent_pid = struct.unpack_from('<5Q', raw, 8)
    assert (version, count, record_bytes) == (1, len(inputs), RECORD_BYTES)
    complete_bytes = 48 + count * RECORD_BYTES + 8232 + 16
    assert len(raw) in (complete_bytes, complete_bytes + 16), 'prefix is incomplete'
    assert raw[complete_bytes - 16:complete_bytes - 8] == b'SXREADY!'
    assert struct.unpack_from('<Q', raw, complete_bytes - 8)[0] == count
    exec_result = None
    if len(raw) > complete_bytes:
        assert raw[complete_bytes:complete_bytes + 8] == b'SXERROR!'
        exec_result = signed(struct.unpack_from('<Q', raw, complete_bytes + 8)[0])
    observations = []
    for phase, original in enumerate(inputs):
        values = struct.unpack_from('<33Q', raw, 48 + phase * RECORD_BYTES)
        assert values[:8] == (phase, original['tag'], original['syscall'], *original['arguments'], original['payload_bytes'])
        descriptors = [dict(fd=fd, cloexec=signed(values[9 + fd * 3]),
                            cursor=signed(values[10 + fd * 3]), status_flags=signed(values[11 + fd * 3]))
                       for fd in range(8)]
        observations.append(dict(phase=phase, kind=original['kind'], syscall=values[2],
                                 arguments=list(values[3:7]), result=signed(values[8]),
                                 descriptors={str(row['fd']): dict(cloexec=row['cloexec'], cursor=row['cursor'])
                                              for row in descriptors if row['cloexec'] >= 0},
                                 all_descriptor_observations=descriptors))
    at = 48 + count * RECORD_BYTES
    assert raw[at:at + 8] == b'SXBEFORE'
    a, b, ar, br = struct.unpack_from('<4Q', raw, at + 8)
    assert (a, b) == tuple(U64 if fd is None else fd for fd in preexec_fds)
    snapshots = {}
    for index, (name, fd, result) in enumerate(zip(('alpha', 'beta'), (a, b), (ar, br))):
        payload = raw[at + 40 + index * LIMIT:at + 40 + (index + 1) * LIMIT]
        assert len(payload) == LIMIT
        value = signed(result)
        assert value <= LIMIT
        if fd == U64:
            assert result == 0 and not any(payload)
        elif value >= 0:
            assert not any(payload[value:])
        else:
            assert not any(payload)
        snapshots[name] = dict(requested=fd != U64, fd=None if fd == U64 else fd,
                               result=None if fd == U64 else value, full_buffer_hex=payload.hex(),
                               returned_hex=payload[:max(value, 0)].hex(), buffer_sha256=sha(payload))
    return dict(prefix=observations, preexec_files=snapshots, prefix_ready=True,
                child_pid=child_pid, parent_pid=parent_pid, prefix_raw_sha256=sha(raw),
                exec_returned_to_collector=exec_result is not None, exec_return_result=exec_result)


def decode(raw, inputs, preexec_fds):
    assert raw[:8] == b'LSHMX734' and len(raw) >= 48 + IDENTITY_BYTES + 8
    version, identity_bytes, prefix_bytes, alpha_bytes, beta_bytes = struct.unpack_from('<5Q', raw, 8)
    assert version == 1 and identity_bytes == IDENTITY_BYTES and alpha_bytes <= LIMIT and beta_bytes <= LIMIT
    assert len(raw) == 48 + IDENTITY_BYTES + prefix_bytes + alpha_bytes + beta_bytes + 8
    assert raw[-8:] == b'SXEND001'
    identity_raw = raw[48:48 + IDENTITY_BYTES]
    values = struct.unpack_from('<32Q', identity_raw)
    identity = dict(zip(WORD_NAMES, values))
    assert values[23:28] == (alpha_bytes, beta_bytes, prefix_bytes, len(inputs), RECORD_BYTES)
    uts = identity_raw[256:648]
    uname = {key: uts[index * 65:(index + 1) * 65].split(b'\0', 1)[0].decode()
             for index, key in enumerate(('sysname', 'nodename', 'release', 'version', 'machine', 'domainname'))}
    cmdline = identity_raw[648:1160]
    assert identity['cmdline_bytes'] < len(cmdline) and not any(cmdline[identity['cmdline_bytes']:])
    identity.update(uname=uname, cmdline=cmdline[:identity['cmdline_bytes']].decode().strip(),
                    identity_raw_sha256=sha(identity_raw),
                    backing={name: identity_raw[1160 + index * 256:1160 + (index + 1) * 256].hex()
                             for index, name in enumerate(BACKING_NAMES)})
    at = 48 + IDENTITY_BYTES
    prefix_raw = raw[at:at + prefix_bytes]
    decoded = decode_prefix(prefix_raw, inputs, preexec_fds)
    at += prefix_bytes
    alpha = raw[at:at + alpha_bytes]
    beta = raw[at + alpha_bytes:at + alpha_bytes + beta_bytes]
    return dict(identity=identity, **decoded, final_alpha_hex=alpha.hex(), final_beta_hex=beta.hex(),
                final_alpha_sha256=sha(alpha), final_beta_sha256=sha(beta),
                observation_bytes=len(raw), observation_sha256=sha(raw))


def stat_identity(raw):
    data = bytes.fromhex(raw)
    device, inode, links = struct.unpack_from('<3Q', data)
    mode, uid, gid = struct.unpack_from('<3I', data, 24)
    return dict(device=device, inode=inode, links=links, mode=mode, uid=uid, gid=gid,
                bytes=signed(struct.unpack_from('<Q', data, 48)[0]), raw_sha256=sha(data))


def environment_checks(observed, qualification, image, beta):
    identity = observed['identity']
    assert identity['parent_pid'] == observed['parent_pid'] == 1
    assert identity['child_pid'] == identity['wait_result'] == observed['child_pid'] > 1
    assert identity['report_fd'] >= 64 and identity['report_fd_flags'] == 1
    assert not identity['cpuid7_ecx'] & (1 << 16)
    assert (identity['cpuid80000008_eax'] >> 8) & 255 == 48
    assert 'no5lvl' in identity['cmdline'].split()
    assert identity['uname']['sysname'] == 'Linux' and identity['uname']['machine'] == 'x86_64'
    assert identity['uname']['release'] == qualification['kernel_release']
    for name in ('root_statfs_result', 'work_statfs_result', 'memfd_statfs_result',
                 'memfd_close_result', 'alpha_seed_close', 'beta_seed_close',
                 'alpha_final_stat_result', 'alpha_final_statfs_result',
                 'beta_final_stat_result', 'beta_final_statfs_result',
                 'uname_result', 'mount_tmpfs_result', 'mount_proc_result'):
        assert identity[name] == 0, (name, signed(identity[name]))
    assert signed(identity['memfd_fd']) >= 0
    assert signed(identity['alpha_closed_getfd']) == signed(identity['beta_closed_getfd']) == -9
    assert (identity['alpha_seed_write'], identity['beta_seed_write']) == (len(image), len(beta))
    filesystems = {name: struct.unpack_from('<Q', bytes.fromhex(identity['backing'][name]))[0]
                   for name in ('root_statfs', 'work_statfs', 'memfd_statfs', 'alpha_final_statfs', 'beta_final_statfs')}
    assert all(filesystems[name] == TMPFS_MAGIC for name in filesystems if name != 'root_statfs')
    files = {}
    for name, initial_bytes, permissions in (('alpha', len(image), 0o700), ('beta', len(beta), 0o600)):
        first = stat_identity(identity['backing'][name + '_initial_stat'])
        final = stat_identity(identity['backing'][name + '_final_stat'])
        assert (first['device'], first['inode']) == (final['device'], final['inode'])
        assert first['bytes'] == initial_bytes and final['bytes'] == identity[name + '_bytes']
        assert first['mode'] == final['mode'] == stat.S_IFREG | permissions
        files[name] = dict(initial=first, final=final, inode_identity_preserved=True)
    status = identity['raw_wait_status']
    normal_exit = status & 127 == 0
    return dict(kernel=identity['uname'], filesystems=filesystems, files=files,
                actual_la57_capability=False, actual_virtual_address_bits=48, no5lvl_observed=True,
                seed_writers_closed_before_fork=True, normal_exit=normal_exit,
                exit_status=(status >> 8) & 255 if normal_exit else None,
                signal=None if normal_exit else status & 127,
                report_pipe_cloexec=True, report_fd=identity['report_fd'])


def source_paths():
    return {Path(__file__).resolve(), C_SOURCE, Path(kernel_builder.__file__).resolve(),
            kernel_builder.FRAGMENT, kernel_builder.LOCK}


def linux_reference(image, path, *, prefix_rows, configuration, beta=b'UVWXYZ', preexec_fds=(None, None),
                    syscall_high32=0, subject_contains_assertions=False):
    """Collect one explicit VM reference for an existing linux_reference wrapper.

    The caller supplies its exact prefix and compares its original expected
    values. Raw syscall high32 bits are preserved. Exact selected pre-exec FD
    reads are supported, including FD6/FD2 when a later caller requests them.
    """
    assert isinstance(configuration, Configuration) and configuration.board in ('pc', 'q35')
    assert isinstance(image, bytes) and isinstance(beta, bytes) and len(beta) <= LIMIT
    assert isinstance(syscall_high32, int) and 0 <= syscall_high32 <= U64 and not syscall_high32 & 0xFFFFFFFF
    assert isinstance(subject_contains_assertions, bool)
    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    output = path.with_name(path.stem + '-vm')
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.linux-shmem-exec-reference.v1', status='FAIL', reference_only=True,
                  full_linux_acceptance='HOLD', supplied_elf_host_executions=0,
                  guest_expectations_embedded=subject_contains_assertions,
                  prefix_contains_no_expected_results=True, subject_contains_assertions=subject_contains_assertions,
                  legacy_suite_automatically_invoked=False,
                  exec_vector_shape="argv=['alpha']; envp=NULL")
    artifacts = {}
    def save():
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        build = Path(configuration.kernel_build).resolve()
        kernel = Path(configuration.kernel).resolve()
        qemu, qemu_binary = Path(configuration.qemu).resolve(), Path(configuration.qemu_binary).resolve()
        assert kernel == build / 'arch/x86/boot/bzImage'
        qualification = kernel_builder.validate_reference(build)
        frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(source_paths())}
        tools = {name: tool_identity(p) for name, p in (
            ('python', Path(sys.executable)), ('qemu_launcher', qemu), ('qemu_binary', qemu_binary),
            *((name, Path(shutil.which(name))) for name in ('gcc', 'nm', 'readelf')))}
        assert qemu_binary.read_bytes()[:4] == b'\x7fELF'
        transported = [(kind, nr | syscall_high32, a, b, c, d, expected, payload)
                       for kind, nr, a, b, c, d, expected, payload in prefix_rows]
        packed, manifest = pack_prefix(transported, preexec_fds)
        report.update(subject=elf_identity(image), initial_beta_sha256=sha(beta),
                      input_prefix=manifest, preexec_fds=list(preexec_fds), input_sha256=sha(packed),
                      explicit_syscall_high32=syscall_high32,
                      kernel_qualification=qualification, tools=tools, source_inputs=frozen,
                      qemu_version=command([qemu, '--version']).stdout.decode().strip())
        for name, value in (('subject.elf', image), ('beta.bin', beta), ('prefix.bin', packed)):
            (output / name).write_bytes(value)
        for source in source_paths():
            copy = output / 'inputs' / source.relative_to(ROOT)
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(source.read_bytes())
        initrd, report['init'] = build_init(output, image, beta, packed,
                                          subject_contains_assertions=subject_contains_assertions)
        retained_inputs = {str(item.relative_to(output)): sha(item.read_bytes())
                           for item in sorted(output.rglob('*')) if item.is_file()}
        assert report['init']['compiler'] == tools['gcc']
        records = output / 'records.bin'
        argv = [str(qemu), '-machine', configuration.board, '-cpu', 'qemu64,la57=off',
                '-m', '128M', '-smp', '1', '-accel', 'tcg', '-nodefaults', '-display', 'none',
                '-serial', 'stdio', '-monitor', 'none', '-no-reboot',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x4',
                '-chardev', 'file,id=records,path=' + str(records),
                '-device', 'isa-debugcon,iobase=0xe8,chardev=records',
                '-kernel', str(kernel), '-initrd', str(initrd),
                '-append', 'console=ttyS0 panic=-1 rdinit=/init no5lvl']
        report['process'] = dict(command=argv, board=configuration.board, timeout=False)
        save()
        try:
            process = subprocess.run(argv, capture_output=True, timeout=55)
            report['process']['exit'] = process.returncode
            (output / 'stdout').write_bytes(process.stdout)
            (output / 'stderr').write_bytes(process.stderr)
        except subprocess.TimeoutExpired as error:
            report['process'].update(exit=None, timeout=True)
            (output / 'stdout').write_bytes(error.stdout or b'')
            (output / 'stderr').write_bytes(error.stderr or b'')
            raise
        assert process.returncode == 33, (process.returncode, process.stdout[-3000:], process.stderr)
        assert process.stdout.count(b'HEPTAKERNEL_LINUX_SHMEM COMPLETE ') == 1
        assert all(sha((output / name).read_bytes()) == value for name, value in retained_inputs.items())
        assert (output / 'subject.elf').read_bytes() == image
        assert (output / 'beta.bin').read_bytes() == beta and (output / 'prefix.bin').read_bytes() == packed
        assert sha((output / 'init').read_bytes()) == report['init']['init_sha256']
        assert sha(initrd.read_bytes()) == report['init']['initramfs_sha256']
        observed = decode(records.read_bytes(), manifest, preexec_fds)
        report.update(observed)
        report['environment'] = environment_checks(observed, qualification, image, beta)
        (output / 'final-alpha.bin').write_bytes(bytes.fromhex(observed['final_alpha_hex']))
        (output / 'final-beta.bin').write_bytes(bytes.fromhex(observed['final_beta_hex']))
        assert frozen == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(source_paths())}
        assert tools == {name: tool_identity(row['path']) for name, row in tools.items()}
        assert qualification == kernel_builder.validate_reference(build)
        for item in sorted(output.rglob('*')):
            if item.is_file():
                artifacts[str(item.relative_to(output))] = sha(item.read_bytes())
        assert all(sha((output / name).read_bytes()) == value for name, value in artifacts.items())
        report.update(status='COMPLETE', complete_observation=True, source_and_tool_inputs_reread=True,
                      artifacts=artifacts, retained_inputs_before_execution=retained_inputs,
                      artifact_root=str(output), all_artifacts_reread=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report
