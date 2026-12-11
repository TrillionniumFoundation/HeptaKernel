#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check reference-file lifetime through ordinary close_range and exec."""
from __future__ import annotations

import argparse
import ctypes as C
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from linux_exec_reference import shmem_exec_files

SOURCE = r'''#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 4) return 10;
    for (int i = 1; i <= 2; ++i) {
        errno = 0;
        if (fcntl(atoi(argv[i]), F_GETFD) != -1 || errno != EBADF) return 11;
    }
    if (syscall(SYS_close_range, 0U, UINT_MAX, 0U) != 0) return 12;
    int fd = open(argv[3], O_RDWR);
    if (fd != 0) return 13;
    int alias = dup(fd);
    if (alias != 1) return 14;
    if (lseek(fd, 2, SEEK_SET) != 2) return 15;
    char bytes[6];
    if (read(alias, bytes, 2) != 2 || memcmp(bytes, "WX", 2)) return 16;
    if (lseek(fd, 0, SEEK_CUR) != 4) return 17;
    if (write(alias, "ok", 2) != 2) return 18;
    if (syscall(SYS_close_range, 0U, UINT_MAX, 0U) != 0) return 19;
    fd = open(argv[3], O_RDONLY);
    if (fd != 0) return 20;
    if (read(fd, bytes, 6) != 6 || memcmp(bytes, "UVWXok", 6)) return 21;
    return close(fd) == 0 ? 0 : 22;
}
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def observe(image, output, close_before_exec):
    label = 'close-before-exec' if close_before_exec else 'cloexec-at-exec'
    child_note = output / (label + '-child.json')
    with shmem_exec_files(image, 'hepta-reference-lifetime-') as (root, backing):
        descriptors = [entry['keeper_fd'] for entry in backing['files']]
        identity = [(os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in descriptors]
        assert all(fcntl.fcntl(fd, fcntl.F_GETFD) == fcntl.FD_CLOEXEC
                   for fd in descriptors)
        argv = ['alpha', *(str(fd) for fd in descriptors), str(root / 'beta')]
        pid = os.fork()
        if pid == 0:
            try:
                if close_before_exec:
                    close_range = C.CDLL(None, use_errno=True).close_range
                    close_range.argtypes = (C.c_uint, C.c_uint, C.c_int)
                    close_range.restype = C.c_int
                    if close_range(0, 0xffffffff, 0) != 0:
                        raise OSError(C.get_errno(), 'close_range before exec')
                writable = os.open(root / 'alpha', os.O_WRONLY | os.O_CLOEXEC)
                try:
                    try:
                        os.execve(root / 'alpha', argv, {})
                    except OSError as error:
                        assert error.errno == errno.ETXTBSY, error
                    else:
                        raise AssertionError('exec returned without an error')
                finally:
                    os.close(writable)
                child_note.write_text(json.dumps({
                    'expected_busy_exec_errno': errno.ETXTBSY,
                    'writable_description_closed': True,
                    'close_before_exec': close_before_exec,
                }, sort_keys=True) + '\n')
                os.execve(root / 'alpha', argv, {})
            except BaseException as error:
                child_note.write_text(json.dumps({'error': repr(error)}) + '\n')
                os._exit(111)
        _, status = os.waitpid(pid, 0)
        note = json.loads(child_note.read_text())
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (label, status, note)
        assert note['expected_busy_exec_errno'] == errno.ETXTBSY
        assert (root / 'alpha').read_bytes() == image
        assert (root / 'beta').read_bytes() == b'UVWXok'
        assert [(os.fstat(fd).st_dev, os.fstat(fd).st_ino)
                for fd in descriptors] == identity
        row = {'case': label, 'status': 'PASS', 'program_exit_status': 0,
               'child_observation': note, 'reference_backing': backing,
               'parent_backing_identity_preserved': True,
               'final_beta_hex': b'UVWXok'.hex(),
               'successful_exec_of_identical_elf': True,
               'post_exec_keeper_descriptors_absent': True,
               'post_exec_complete_close_range_calls': 2,
               'shared_description_cursor_observed': True}
    for fd in descriptors:
        try:
            os.fstat(fd)
        except OSError as error:
            assert error.errno == errno.EBADF
        else:
            raise AssertionError('parent backing descriptor remained open')
    row['parent_backing_descriptors_closed_after_context'] = True
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert os.uname().sysname == 'Linux'
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    inputs = {name: sha((ROOT / name).read_bytes()) for name in
              ('tests/linux_exec_reference.py', 'tests/test_linux_exec_reference.py')}
    source = output / 'ordinary-file-workload.c'
    source.write_text(SOURCE)
    image_path = output / 'ordinary-file-workload'
    compiler = Path(shutil.which('cc')).resolve()
    command = [str(compiler), '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
               str(source), '-o', str(image_path)]
    process = subprocess.run(command, capture_output=True, check=True)
    assert not process.stdout and not process.stderr
    image = image_path.read_bytes()
    report = {'schema': 'heptakernel.linux-exec-reference-lifetime.v1',
              'status': 'PASS', 'inputs': inputs, 'linux_release': os.uname().release,
              'compiler': str(compiler), 'compiler_sha256': sha(compiler.read_bytes()),
              'compile_command': command, 'workload_source_sha256': sha(source.read_bytes()),
              'workload_elf_sha256': sha(image), 'observations': [],
              'scope': 'Ordinary reference-file lifetime; no HIA or whole-Linux qualification.'}
    for close_first in (False, True):
        report['observations'].append(observe(image, output, close_first))
    assert inputs == {name: sha((ROOT / name).read_bytes()) for name in inputs}
    report['source_inputs_reread'] = True
    (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'status': 'PASS', 'cases': len(report['observations']),
                      'report': str(output / 'report.json')}))


if __name__ == '__main__':
    main()
