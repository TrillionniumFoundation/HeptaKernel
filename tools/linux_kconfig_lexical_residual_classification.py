#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-tree and original upstream test roster classification, not file-open tracing."""
import argparse,json,re
from pathlib import Path
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_inventory as inventory
import linux_kconfig_observed_inventory as observation

OLD=('x86','cross','arm','cross2','cross3','cross4','um','csky')
NODE=re.compile(r'^.*?scripts/kconfig/tests/(.+?)/__init__\.py::(\S+) \[command\]$',re.M)
def run(source,validation,logs):
    tracked=fixed.tracked_tree(source)
    profiles=[];lexical=None
    for name in OLD:
        rows,scope=inventory.read_profiles(inventory.read_evidence(validation/f'linux-kconfig-evaluated-{name}-20261224'))
        if lexical is None:lexical=scope
        if lexical!=scope:raise ValueError('historical lexical scope differs')
        profiles.extend(rows)
    for arch in ('hexagon','xtensa'):
        rows,scope,_=observation.held_rows(inventory.read_evidence(validation/f'linux-kconfig-evaluated-{arch}-hold-20261224'),arch)
        if scope!=lexical:raise ValueError('held lexical scope differs')
        profiles.extend(rows)
    seen={d['path'] for p in profiles for d in p['dependencies']}
    residual=set(lexical)-seen
    if len(residual)!=42:raise ValueError('unexpected structural residual size')
    report=json.loads((validation/'linux-kconfig-explicit-mips64-20261224/report.json').read_bytes())
    witnesses=[]
    for name,logpath in zip(('initial','cold'),logs):
        raw=logpath.read_bytes();stdout,stderr=raw.split(b'\n--- STDERR ---\n',1)
        oracle=report['passes'][len(witnesses)]['testconfig']
        if fixed.digest(stdout)!=oracle['stdout_sha256'] or fixed.digest(stderr)!=oracle['stderr_sha256']:raise ValueError('original test log differs from actual report')
        text=stdout.decode('utf-8','strict')
        nodes=list(NODE.finditer(text))
        if len(nodes)!=21 or text.count('\nPASSED\n')!=21 or not re.search(r'=+\s+21 passed\s+in [0-9.]+s\s+=+',text):raise ValueError('original test roster differs')
        rows=[]
        for k,match in enumerate(nodes):
            block=text[match.end():nodes[k+1].start() if k+1<len(nodes) else len(text)]
            directory='scripts/kconfig/tests/'+match.group(1)
            test=directory+'/__init__.py'
            fixture=directory+'/Kconfig'
            for p in (test,fixture):fixed.verify_file(source,p,tracked[p])
            if fixture not in residual:raise ValueError('unexpected fixture in kernel-root scope')
            retcodes=[int(x) for x in re.findall(r'\[retcode\]\n(-?\d+)\n',block)]
            if not retcodes or '\nPASSED\n' not in block:raise ValueError('original conf verdict absent')
            commands=re.findall(r'(?m)^.*?/scripts/kconfig/conf (.+ Kconfig)$',block)
            if len(commands)!=len(retcodes):raise ValueError('original conf call roster differs')
            diagnostics=[line for line in block.splitlines() if re.search(r'Kconfig\.inc[123]',line)]
            rows.append({'node':match.group(1)+'::'+match.group(2),'test_blob':tracked[test][2],'fixture':fixture,
                         'fixture_blob':tracked[fixture][2],'conf_modes':commands,'return_codes':retcodes,'test_passed':True,
                         'include_diagnostics':diagnostics})
        witnesses.append({'name':name,'original_stdout_sha256':oracle['stdout_sha256'],'original_stderr_sha256':oracle['stderr_sha256'],'cases':rows})
    if witnesses[0]['cases']!=witnesses[1]['cases']:raise ValueError('cold original fixture roster differs')
    source_rows=[]
    tested={r['fixture'] for r in witnesses[0]['cases']}
    for path in sorted(residual):
        fixed.verify_file(source,path,tracked[path])
        if path.startswith('Documentation/kbuild/'):kind='documentation_example_not_kernel_root_include'
        elif path.startswith('scripts/kconfig/tests/'):
            if path in tested:kind='original_test_entrypoint_fixture_with_passing_roster'
            else:
                directory=path.rsplit('/',1)[0]+'/Kconfig'
                basename=path.rsplit('/',1)[1]
                if not any(r['fixture']==directory and any(basename in line for line in r['include_diagnostics']) for r in witnesses[0]['cases']):raise ValueError('unbound include diagnostic: '+path)
                kind='original_negative_test_include_named_in_actual_diagnostic'
        elif path=='tools/sched_ext/Kconfig':kind='standalone_config_assignment_fragment_not_Kconfig_source_evaluation'
        elif path.startswith('tools/verification/rvgen/rvgen/templates/'):kind='generator_template_not_rendered'
        elif path.startswith('tools/verification/rvgen/tests/golden/'):kind='generator_golden_fixture_not_evaluated'
        else:raise ValueError('unclassified residual path')
        source_rows.append({'path':path,'git_blob':tracked[path][2],'classification':kind})
    conftest='scripts/kconfig/tests/conftest.py'
    fixed.verify_file(source,conftest,tracked[conftest])
    raw=(source/conftest).read_bytes()
    if b'self._test_dir = os.path.dirname(str(request.fspath))' not in raw or b"extra_env['srctree'] = self._test_dir" not in raw or b"command += [mode, 'Kconfig']" not in raw:raise ValueError('pinned upstream fixture binding changed')
    counts={}
    for r in source_rows:counts[r['classification']]=counts.get(r['classification'],0)+1
    return {'schema':'heptakernel.linux-kconfig-lexical-residual-classification.v1','linux_commit':fixed.COMMIT,'linux_root_tree':fixed.TREE,
       'structural_root_include_union_unchanged':len(seen),'structural_unobserved_candidates':len(residual),'counts':counts,
       'source_rows':source_rows,'test_fixture_conftest_git_blob':tracked[conftest][2],'original_two_test_witnesses':witnesses,
       'file_open_trace_status':'HOLD_PTRACE_OPERATION_NOT_PERMITTED_NO_BYPASS',
       'limits':['Source role classification only: no assertion that any path is unreachable under all inputs','Original test fixtures are purpose-specific, not kernel-root includes','Documentation example and generator template/golden files not executed in this audit','Standalone config assignment fragment not enabled or applied','No runtime or full rewrite claim'],'inventory_complete':False,'full_rewrite_complete':False}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--validation',type=Path,required=True);p.add_argument('--initial-log',type=Path,required=True);p.add_argument('--cold-log',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    r=run(a.source,a.validation,(a.initial_log,a.cold_log))
    with a.out.open('xb') as f:f.write(fixed.json_bytes(r))
    print(json.dumps(r['counts'],sort_keys=True))
