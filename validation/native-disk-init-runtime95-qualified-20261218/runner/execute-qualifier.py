#!/usr/bin/env python3
import hashlib,pathlib,runpy,sys
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
HERE=pathlib.Path(__file__).resolve().parent
ROOT=pathlib.Path('/home/qq/heptakernel-hia-8fc1-20261218/HeptaKernel-descriptor-start-qualified')
CHECKER=HERE/'source/tools/qualify_disk_init_descriptor_start.py'
assert hashlib.sha256(CHECKER.read_bytes()).hexdigest()=='6f26c1e032b36c66f95b9599111419de1852f9bf477ac03f426770fc7c5139ab'
namespace=runpy.run_path(str(CHECKER),run_name='heptakernel_runtime95_independent_reaggregation')
main=namespace['main']
assert main.__globals__['__file__']==str(CHECKER)
main.__globals__['ROOT']=ROOT
main.__globals__['SOURCE']=ROOT/'src/disk_init_descriptor_start.hepta'
main.__globals__['WORKFLOW']=ROOT/'.github/workflows/native-disk-init-descriptor-start.yml'
assert main.__globals__['__file__']==str(CHECKER)
sys.argv=[str(CHECKER),'--runtime-report',str(ROOT/'build/descriptor-start-runtime/revisions/20261218T105420Z-7c1bde8283f3/build/report.json'),'--report-prefix',str(ROOT/'build/descriptor-start'),'--expected-counts',str(ROOT/'compatibility/disk-init-descriptor-start-ci-counts.json'),'--source-commit','d420f7ae9447ef69dd580af6b6b69ca96d3f6b32','--output',str(HERE/'qualification')]
main()
