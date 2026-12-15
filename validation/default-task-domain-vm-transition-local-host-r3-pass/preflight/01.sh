git config --global --add safe.directory "$GITHUB_WORKSPACE"
git config --global --add safe.directory "$GITHUB_WORKSPACE/.toolchain/hepta-core"
git config --global --add safe.directory "$GITHUB_WORKSPACE/.toolchain/hepta-kernel"
mkdir -p build/default-task-domain-vm-transition-source-state build/default-task-domain-vm-transition-environment
git rev-parse HEAD > build/default-task-domain-vm-transition-source-state/source-commit.txt
test "$(cat build/default-task-domain-vm-transition-source-state/source-commit.txt)" = "$GITHUB_SHA"
git diff --exit-code
git status --porcelain --untracked-files=all > build/default-task-domain-vm-transition-source-state/before.txt
cat build/default-task-domain-vm-transition-source-state/before.txt
test ! -s build/default-task-domain-vm-transition-source-state/before.txt
dpkg-query -W python3 binutils gcc git libc6 > build/default-task-domain-vm-transition-environment/packages.txt
python3 -I -S -B - <<'PYCODE'
import ast,subprocess
from pathlib import Path
for root in (Path('.toolchain/hepta-core'),Path('.toolchain/hepta-kernel')):
    tree=ast.parse((root/'tools/hia_selfhost_contract.py').read_text())
    entries=[node.value for node in tree.body if isinstance(node,ast.Assign)
        and any(isinstance(target,ast.Name) and target.id=='SOURCE_FILES' for target in node.targets)]
    assert len(entries)==1
    files=ast.literal_eval(entries[0])
    assert all(isinstance(name,str) and not name.startswith('/') and '..' not in Path(name).parts for name in files)
    subprocess.run(['git','-C',str(root),'sparse-checkout','add','--stdin'],
        input=''.join('/'+name+'\n' for name in files),text=True,check=True)
PYCODE
