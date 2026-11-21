"""Target-free Linux scanner startup checks, executed inside the scanner."""
import json
import platform
import shutil
import subprocess

from modules.policy_engine import policy_engine


def check_runtime():
    tools = sorted(set(policy_engine.tool_registry()) - {'msfconsole'})
    report = {
        'system': platform.system(),
        'kernel': platform.release(),
        'architecture': platform.machine(),
        'tools': {tool: shutil.which(tool) for tool in tools},
        'checks': {},
        'metasploit': 'Use the separately configured Kali VM over SSH.',
    }
    for name, command in (
        ('dependencies', ['python', '-m', 'pip', 'check']),
        ('nmap', ['nmap', '--version']),
        ('nuclei', ['nuclei', '-version']),
    ):
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            report['checks'][name] = {
                'passed': result.returncode == 0,
                'output': (result.stdout + result.stderr)[:2000],
            }
        except (OSError, subprocess.TimeoutExpired) as error:
            report['checks'][name] = {'passed': False, 'error': str(error)}
    report['passed'] = (report['system'] == 'Linux' and all(report['tools'].values())
                        and all(check['passed'] for check in report['checks'].values()))
    return report


if __name__ == '__main__':
    result = check_runtime()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['passed'] else 1)
