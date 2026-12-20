from pathlib import Path
import json
import sys

assert __debug__ and not sys.flags.optimize
root = Path(sys.argv[1]).resolve()
kind = sys.argv[2]
sys.path[:0] = [str(root / 'tools'), str(root / 'tests')]
if kind == 'native101':
    import disk_init_import_start_runtime_build_support as owner
    paths = owner.source_paths()
    binding = owner.integration_binding()
elif kind == 'native':
    import disk_init_timer_activate_runtime_build_support as owner
    paths = owner.source_paths()
    binding = owner.integration_binding()
elif kind == 'image':
    import build_disk_init_timer_activate_runtime as owner
    paths = owner.source_paths()
    binding = owner.source_contract()
elif kind == 'guest':
    import test_disk_init_timer_activate_guest as owner
    paths = set(owner.runtime.source_paths()) | set(owner.normal.source_paths())
    paths |= owner.runtime.native.base.component.python_closure([Path(owner.__file__).resolve()])
    paths |= {root / 'tools/disk_init_timer_activate_runtime.mk', owner.timer_component.DOUBLE,
        root / 'docs/native-disk-init-timer-activate-image.md'}
    binding = owner.source_contract()
else:
    assert kind == 'producer_restore'
    import bootstrap_hia_timercall as owner
    paths = {root / 'tools/restore_hia_timercall_release.py', owner.LOCK, *owner.input_paths()}
    binding = dict(profile='hepta.hia.program.timercall.v1', compiler_executions=0)
names = sorted(str(Path(path).resolve().relative_to(root)) for path in paths)
assert len(names) == len(set(names)) and all((root / name).is_file() for name in names)
print(json.dumps(dict(status='PASS_SOURCE_ONLY', group=kind, source_paths=names, binding=binding), sort_keys=True))
