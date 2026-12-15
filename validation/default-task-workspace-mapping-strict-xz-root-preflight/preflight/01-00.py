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
