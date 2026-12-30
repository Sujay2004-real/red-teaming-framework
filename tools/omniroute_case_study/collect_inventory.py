"""Read-only inventory and tool-version smoke checks inside the scanner image."""
import json
import pathlib
import re
import shutil
import subprocess
from datetime import datetime, timezone

TOOLS = ['curl', 'nmap', 'whatweb', 'sslscan', 'sqlmap', 'nuclei',
         'zap-baseline.py', 'zap.sh', 'searchsploit', 'hydra', 'smbclient',
         'nxc', 'enum4linux-ng', 'impacket-secretsdump', 'impacket-psexec',
         'impacket-wmiexec', 'impacket-GetUserSPNs', 'impacket-GetNPUsers',
         'proxychains4', 'ssh', 'dig', 'traceroute']
report = {'collected_at': datetime.now(timezone.utc).isoformat(),
          'tools': {tool: shutil.which(tool) for tool in TOOLS},
          'metasploit': 'Not installed; use the separately configured Kali VM.',
          'versions': {}, 'smoke_checks': {}}
manifest = pathlib.Path('/opt/tool-versions.json')
if manifest.is_file():
    report['versions'] = json.loads(manifest.read_text())
for tool, arguments in [('curl', ['--version']), ('nmap', ['--version']),
                        ('nuclei', ['-version']), ('sqlmap', ['--version']),
                        ('zap.sh', ['-version']), ('nxc', ['--version'])]:
    try:
        result = subprocess.run([tool, *arguments], capture_output=True,
                                text=True, timeout=50)
        output = result.stdout + result.stderr
        expected_exit_codes = [0]
        passed = result.returncode == 0
        if tool == 'nxc':
            # The inspected pinned cli.py deliberately calls sys.exit(1)
            # after printing --version. Keep that real code and require a
            # banner matching the installed manifest's immutable revision.
            revision = report['versions'].get('netexec_revision', '')[:8]
            expected_exit_codes = [0, 1]
            banner = (bool(revision) and bool(re.search(
                r'(?m)^\d+\.\d+\.\d+ - [^\n]+ - ' + re.escape(revision) + r' - \d+\s*$',
                output)))
            passed = result.returncode in expected_exit_codes and banner and 'Traceback' not in output
        report['smoke_checks'][tool] = {'exit_code': result.returncode,
                                       'expected_exit_codes': expected_exit_codes,
                                       'passed': bool(passed), 'output': output[:1500]}
    except (OSError, subprocess.TimeoutExpired) as error:
        report['smoke_checks'][tool] = {'passed': False, 'error': str(error)}
result = subprocess.run(['python', '-m', 'pip', 'check'], capture_output=True,
                        text=True, timeout=50)
report['smoke_checks']['api_dependency_consistency'] = {
    'exit_code': result.returncode, 'expected_exit_codes': [0],
    'passed': result.returncode == 0, 'output': (result.stdout + result.stderr)[:3000]}
import importlib.metadata
report['api_package_versions'] = {
    name: importlib.metadata.version(name) for name in ['requests', 'cryptography', 'paramiko']}
print(json.dumps(report, indent=2))
if not all(report['tools'].values()):
    raise SystemExit(1)
