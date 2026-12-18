import json
import os
from pathlib import Path
import shutil
import stat
import sys

def path_observation(value):
    path = Path(value)
    try:
        details = path.stat()
    except FileNotFoundError:
        return {'path': str(path), 'exists': False}
    except OSError as error:
        return {'path': str(path), 'exists': None, 'error_type': type(error).__name__, 'errno': error.errno}
    kind = 'directory' if stat.S_ISDIR(details.st_mode) else 'regular_file' if stat.S_ISREG(details.st_mode) else 'other'
    return {'path': str(path), 'exists': True, 'kind': kind}

def filesystem_observation(value):
    path = Path(value)
    try:
        details = os.statvfs(path)
    except OSError as error:
        return {'path': str(path), 'read_succeeded': False, 'error_type': type(error).__name__, 'errno': error.errno}
    return {
        'path': str(path), 'read_succeeded': True,
        'total_bytes': details.f_blocks * details.f_frsize,
        'free_bytes': details.f_bfree * details.f_frsize,
        'available_bytes': details.f_bavail * details.f_frsize,
    }

operator_home_path = Path.home()
machine_uname = os.uname()
tool_names = ('git', 'gcc', 'bwrap', 'objdump', 'python3.12', 'dpkg-deb')
known_paths = {
    'previously_known_build_root': '/data/heptakernel-284970-build',
    'fixed_core_compiler': '/home/qian-qi/heptakernel-284970-build/toolchains/core-compiler/native-compiler',
    'fixed_disjoint_compiler_directory': '/home/qian-qi/heptakernel-284970-build/toolchains/link-disjoint-compiler',
    'fixed_disjoint_compiler_binary': '/home/qian-qi/heptakernel-284970-build/toolchains/link-disjoint-compiler/compiler-rebuilt-2',
}
report = {
    'schema': 'heptakernel.ai395-readonly-environment-preflight.v1',
    'status': 'OBSERVATIONS_COLLECTED',
    'uname': {name: getattr(machine_uname, name) for name in ('sysname', 'nodename', 'release', 'version', 'machine')},
    'sys_version': sys.version,
    'uid': os.getuid(), 'effective_uid': os.geteuid(),
    'cwd': os.getcwd(), 'operator_home_path': str(operator_home_path),
    'tools': {name: shutil.which(name) for name in tool_names},
    'filesystems': {
        'data': filesystem_observation('/data'),
        'operator_home': filesystem_observation(operator_home_path),
    },
    'known_paths': {name: path_observation(value) for name, value in known_paths.items()},
    'build_environment_qualified': False,
    'project_source_content_read': False,
    'project_compilers_invoked': 0,
    'installation_or_clone_performed': False,
    'system_files_opened_for_writing': 0,
    'other_jobs_started_or_stopped': 0,
}
print(json.dumps(report, sort_keys=True, indent=2))
