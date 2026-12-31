import json,pathlib,subprocess,sys
root=pathlib.Path('/tmp/heptakernel-a10c-core-failure-page-review-v1')
argv=[sys.executable,'-I','-S','-B',str(root/'check_saved_failure_pages.py'),'/tmp/heptakernel-a10c-atomic64-core-ci-run-52979265949-recovered-v2/audit-r1',str(root/'report.json')]
(root/'argv.json').write_text(json.dumps(argv,indent=2)+'\n')
p=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
(root/'stdout').write_bytes(p.stdout);(root/'stderr').write_bytes(p.stderr)
(root/'exit.json').write_text(json.dumps({'exit_code':p.returncode,'new_subject_calls':0},indent=2)+'\n')
print(p.stdout.decode());print(p.stderr.decode());sys.exit(p.returncode)
