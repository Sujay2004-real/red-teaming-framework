"""Isolate already installed Linux lab-tool dependencies from the API image.

Runs only during the scanner Docker build. It retains the reviewed dependency
tree without downloading a second copy, rewrites known CLI shebangs and removes
the shared site-packages before Docker restores the clean API dependency tree.
"""
from pathlib import Path
import json
import shutil
import sysconfig
import venv


def main():
    source = Path(sysconfig.get_paths()['purelib']).resolve()
    expected = Path('/usr/local/lib/python3.12/site-packages')
    if source != expected or not source.is_dir():
        raise RuntimeError('This helper is restricted to the reviewed Linux scanner image.')
    private = Path('/opt/redteam-lab-tools')
    venv.EnvBuilder(with_pip=False).create(private)
    destination = private / 'lib/python3.12/site-packages'
    shutil.copytree(source, destination, dirs_exist_ok=True)
    commands = {
        'nxc': 'nxc',
        'nxcdb': 'nxcdb',
        'enum4linux-ng': 'enum4linux-ng',
        'impacket-secretsdump': 'secretsdump.py',
        'impacket-psexec': 'psexec.py',
        'impacket-wmiexec': 'wmiexec.py',
        'impacket-GetUserSPNs': 'GetUserSPNs.py',
        'impacket-GetNPUsers': 'GetNPUsers.py',
    }
    for logical, original in commands.items():
        installed = Path('/usr/local/bin') / original
        if not installed.is_file():
            raise RuntimeError(f'Required installed lab-tool entry point missing: {original}')
        body = installed.read_bytes()
        if not body.startswith(b'#!') or b'\n' not in body:
            raise RuntimeError(f'Unexpected non-script lab-tool entry point: {original}')
        body = b'#!/opt/redteam-lab-tools/bin/python\n' + body.split(b'\n', 1)[1]
        entry = private / 'bin' / logical
        entry.write_bytes(body)
        entry.chmod(0o755)
        public = Path('/usr/local/bin') / logical
        if public.exists() or public.is_symlink():
            public.unlink()
        public.symlink_to(entry)
    manifest = Path('/opt/tool-versions.json')
    metadata = json.loads(manifest.read_text())
    metadata['lab_tool_environment'] = str(private)
    metadata['api_dependencies'] = 'Restored from clean API stage after lab-tool isolation.'
    manifest.write_text(json.dumps(metadata, sort_keys=True))
    # The source is an explicitly verified Linux image directory. No host files
    # or target data are involved. The next Docker COPY restores API packages.
    shutil.rmtree(source)
    print('Isolated NetExec, enum4linux-ng and Impacket; API packages will be restored.')


if __name__ == '__main__':
    main()
