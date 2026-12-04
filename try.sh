#!/bin/sh
# Synthetic demonstration only. Run from a trusted copy on macOS.
set -eu
cd "$(dirname "$0")"
kit=$(pwd -P)
wheel=jithox-0.2.0rc1-py3-none-any.whl
shasum -a 256 -c SHA256SUMS || exit 2
python3 -Ic 'import sys; sys.exit(0 if sys.version_info >= (3,9,6) else "Python 3.9.6+ required")'
# TemporaryDirectory owns only the directory it creates, never an existing venv.
python3 -I - "$kit" "$wheel" <<'PY'
import os, subprocess, sys, tempfile
from pathlib import Path
kit, wheel = Path(sys.argv[1]), sys.argv[2]
with tempfile.TemporaryDirectory(prefix='jithox-first-run-') as td:
    tmp = Path(td)
    env = dict(HOME=td, PATH=os.defpath, TMPDIR=td, PIP_CONFIG_FILE=os.devnull)
    def run(args, **kw):
        return subprocess.run(args, cwd=tmp, env=env, text=True, timeout=60, **kw)
    run([sys.executable,'-I','-m','venv',str(tmp/'env')],check=True)
    bin_dir = tmp/'env'/'bin'
    run([bin_dir/'python','-I','-m','pip','--disable-pip-version-check','install','--no-index','--no-deps','--no-cache-dir','-q',kit/wheel],check=True)
    fixtures=kit/'example'
    for name,expected in [('approval-removed',1),('write-closed',0)]:
        result = run([bin_dir/'jithox','verify','policy',fixtures/(name+'.json'),'--checks',fixtures/'checks.json','--tools',fixtures/'tools.json','--base',fixtures/'base.json'],capture_output=True)
        print(f'\n{name}: verifier exit {result.returncode}\n{result.stdout}',end='')
        if result.stderr: print(result.stderr,file=sys.stderr,end='')
        if result.returncode!=expected or (name=='approval-removed' and 'Weakened: tools.write_note.require_approval: off' not in result.stdout.splitlines()):
            sys.exit('DEMO FAILED: unexpected result; do not treat as verified.')
print('\nDEMO PASSED: removing approval was flagged; closing the tool was accepted.')
PY
