from pathlib import Path
import hashlib
import os
import subprocess
import sys
project = Path.cwd().resolve()
frozen = project / 'compatibility/hia-compact/toolchain-lock.json'
selected = project
materialization = None
materializer = None
if frozen.is_file():
    expected_lock = '7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac'
    assert hashlib.sha256(frozen.read_bytes()).hexdigest() == expected_lock, 'compact successor release requires its own explicit source binding'
    materialization = project / 'build/compact-released-source'
    materializer = [sys.executable, '-I', '-S', '-B',
        str(project / 'tools/materialize_released_source.py'),
        '--release-checkout', str(project / '.upstream/heptakernel-compact-release'),
        '--release-commit', '58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07',
        '--source-inputs', str(project / 'validation/hia-compact-released-20261214/source-inputs.json'),
        '--source-inputs-sha256', '7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2',
        '--release-lock', 'compatibility/hia-compact/toolchain-lock.json',
        '--release-lock-sha256', expected_lock]
    subprocess.run([*materializer, '--output', str(materialization)], check=True)
    selected = materialization / 'source'
elif os.environ.get('GITHUB_REF') == 'refs/heads/main':
    raise SystemExit('main requires the measured compact compiler release lock')
command = [sys.executable, '-I', '-S', '-B',
    str(selected / 'tools/bootstrap_hia_compact.py'),
    '--root', str(project / '.upstream/hepta-core'),
    '--disjoint-compiler-dir', str(project / 'build/link-disjoint-compiler'),
    '--kernel-compiler-dir', str(project / 'build/kernel-compiler'),
    '--core-compiler', str(project / 'build/core-compiler/native-compiler'),
    '--output', str(project / 'build/compact-compiler')]
if not frozen.is_file():
    command.append('--candidate')
subprocess.run(command, check=True)
if materializer is not None:
    subprocess.run([*materializer, '--verify-report',
                    str(materialization / 'report.json')], check=True)
