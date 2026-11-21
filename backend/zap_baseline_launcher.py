#!/usr/bin/env python3
"""Launch the pinned ZAP baseline with private writable runtime files."""
import os
import subprocess
import sys
import tempfile


def main():
    with tempfile.TemporaryDirectory(prefix='redteam-zap-') as working:
        environment = os.environ.copy()
        environment['HOME'] = working
        # -silent prevents the packaged baseline from updating/installing
        # add-ons at runtime. The image ships the reviewed ZAP distribution.
        result = subprocess.run(
            [sys.executable, '/opt/redteam-zap/zap-baseline.py',
             '-z', '-silent', *sys.argv[1:]],
            cwd=working, env=environment,
        )
        return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
