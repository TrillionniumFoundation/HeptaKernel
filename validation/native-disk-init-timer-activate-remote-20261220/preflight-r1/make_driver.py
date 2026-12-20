from pathlib import Path
import ast
import hashlib
import json

base = Path(__file__).resolve().parent
old_path = base.parent / 'runtime101-runner-r2/runtime101_driver.py'
old = old_path.read_text()
probe = (base / 'probe_source.py').read_text()
reread = (base / 'reread_guest.py').read_text()

def change(text, before, after, count=1):
    assert text.count(before) == count, (before, text.count(before), count)
    return text.replace(before, after)

header = old[:old.index('VALIDATE_PRODUCERS =')]
header = change(header, 'Fresh exact-source native101, final image and normal guest pipeline.',
    'Fresh exact-source native102, final image, all original gates and independent saved guest replay.')
header = change(header, "('native101', 'image101', 'normal101')", "('native102', 'image102', 'normal102')")
header = change(header, "OBJECT_DONOR = Path('/home/qq/heptakernel-runtime98-951e7f116f9f')\n",
    "OBJECT_DONOR = Path('/home/qq/heptakernel-runtime98-951e7f116f9f')\nTIMERCALL = BASE / 'timercall-restored/release'\n")
header = change(header, "    'compact-compiler-dir': COMPACT,\n", "    'compact-compiler-dir': COMPACT,\n    'timercall-compiler-dir': TIMERCALL,\n")
validation_node = next(node for node in ast.parse(old).body if isinstance(node,ast.Assign)
    and any(isinstance(target,ast.Name) and target.id=='VALIDATE_PRODUCERS' for target in node.targets))
validate = ast.literal_eval(validation_node.value)
validate = change(validate, "actual['compact']=row\n", """actual['compact']=row
restoration_path=Path(sys.argv[5]); restored=json.loads(restoration_path.read_bytes())
assert restored['status']=='PASS_RELEASE_RESTORATION'
assert restored['archive_members']==manifest['timercall_archive_members']==1554
assert restored['restored_release_files']==manifest['timercall_release_files']==776
assert restored['compiler_executions']==restored['native_entries']==restored['privileged_terminal_calls']==restored['guest_executions']==0
assert restored['release_rebuilt'] is restored['runtime_qualified'] is False
assert restored['source_and_restored_members_reread_unchanged'] is True
timer=importlib.import_module('bootstrap_hia_timercall')
row=timer.validate_compiler(restoration_path.parent/'release')
assert row==restored['compiler']
assert row['compiler_sha256']==manifest['timercall_compiler_sha256']
assert row['report_sha256']==manifest['timercall_report_sha256']
assert row['source_inputs_sha256']==manifest['timercall_source_inputs_sha256']
assert row['metadata_section']=='.hia.tabi' and row['metadata_magic']=='HIATMW01' and row['metadata_contract']==10
actual['timercall']=row
""")
snapshot = old[old.index('def producer_snapshot('):old.index('\n\nPROBE_GROUP =')]
snapshot = change(snapshot, "profiles = {**qualified['profiles'],'compact':validated['profiles']['compact']}",
    "profiles = {**qualified['profiles'],'compact':validated['profiles']['compact'],'timercall':validated['profiles']['timercall']}")
snapshot = change(snapshot, "directory = COMPACT if name=='compact' else TOOLCHAIN/(name+'-compiler')",
    "directory = TIMERCALL if name=='timercall' else COMPACT if name=='compact' else TOOLCHAIN/(name+'-compiler')")
snapshot = change(snapshot, '    return result\n', """    restoration = TIMERCALL.parent/'restoration-report.json'
    result[str(restoration)] = identity(restoration)
    member_manifest = ROOT/manifest['timercall_member_manifest']
    expected_members = json.loads(member_manifest.read_bytes())
    assert len(expected_members)==1554
    expected_release = {name:row for name,row in expected_members.items() if name.startswith('release/')}
    assert len(expected_release)==776
    actual_names = set()
    for path in TIMERCALL.rglob('*'):
        assert not path.is_symlink()
        if path.is_file():
            name = str(path.relative_to(TIMERCALL.parent))
            actual_names.add(name)
            row = identity(path)
            assert {key:row[key] for key in ('bytes','sha256')}==expected_release[name]
            result[str(path)] = row
    assert actual_names==set(expected_release)
    return result
""")
setup = old[old.index('def main():'):old.index('    native_probe = json.loads(command(')]
setup = change(setup, 'heptakernel.runtime101-complete-fixed-source-manifest.v1', 'heptakernel.runtime102-complete-fixed-source-manifest.v1')
setup = change(setup, "{'native','image','guest'}", "{'native101','native','image','guest','producer_restore'}")
setup = change(setup, "    assert len(ARGUMENTS)==13\n", "    assert manifest['additional_timercall_producer_profiles']==1\n    assert len(ARGUMENTS)==14\n")
setup = change(setup, 'Runtime101 exact source dedicated temporary storage', 'Runtime102 exact source dedicated temporary storage')
old_native_checks = old[old.index("    assert report['schema']=='heptakernel.disk-init-import-start-runtime-native-build.v1'"):
    old.index("    command('native101-saved-verify'")]
old_native_checks = change(old_native_checks, "manifest['groups']['native']", "manifest['groups']['native101']", 2)
ending = old[old.index("\n\nif __name__=='__main__':"):]
driver = header + 'VALIDATE_PRODUCERS = ' + repr(validate) + '\n\n\n' + snapshot
driver += '\n\nPROBE_GROUP = '+repr(probe)+'\n\nINDEPENDENT_REREAD = '+repr(reread)+'\n\n'
driver += setup + (base/'preflight.txt').read_text() + old_native_checks + (base/'qualification.txt').read_text() + ending
ast.parse(driver)
old_ast,new_ast=ast.parse(old),ast.parse(driver)
checks={}
for name in ('sha','identity','dump','remaining','command','git','sources'):
    first=next(node for node in old_ast.body if isinstance(node,ast.FunctionDef) and node.name==name)
    second=next(node for node in new_ast.body if isinstance(node,ast.FunctionDef) and node.name==name)
    assert ast.dump(first,include_attributes=False)==ast.dump(second,include_attributes=False)
    checks[name]=True
assert 'BUDGET = 14400' in driver and "command('native102-build',args,limit=10800)" in driver
(base/'runtime102_driver.py').write_text(driver)
preservation=dict(status='PASS_RUNNER_SOURCE_PRESERVATION_ONLY',
    original_driver_sha256=hashlib.sha256(old.encode()).hexdigest(),
    candidate_driver_sha256=hashlib.sha256(driver.encode()).hexdigest(),
    original_helper_ASTs_unchanged=checks,original_total_budget_seconds=14400,
    original_native_stage_limit_seconds=10800,original_producer_validation_limit_seconds=900,
    original_producer_profiles_retained=13,additional_timercall_profiles=1,
    original_native101_assertions_retained_on_actual_same_build_prefix=True,
    original_native101_source_group_only_change='native -> native101',
    native_entries=0,guest_executions=0)
(base/'driver-preservation.json').write_text(json.dumps(preservation,indent=2,sort_keys=True)+'\n')
print(json.dumps(preservation,sort_keys=True))
