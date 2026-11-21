"""Linux target planning through real policy checks, without scanning a target."""
import shlex

import pytest

from modules.planners import draft_impact_plan, draft_lateral_plan, post_exploitation_steps
from modules.policy_engine import policy_engine


SCOPES = ['192.0.2.10', '192.0.2.11']
SHELL = {'kind': 'shell', 'remote_id': '3', 'state': 'open',
         'host': SCOPES[0], 'username': 'root', 'privilege': 'root'}
SSH_CREDENTIAL = {'id': 7, 'host': SCOPES[0], 'service': 'ssh', 'username': 'tester',
                  'validated': True, 'has_secret': True, 'secret_kind': 'password'}


def check_policy(steps):
    for step in steps:
        valid, reason, _ = policy_engine.validate_command(
            step['command'], SCOPES, expected_tool=step['tool'], aggressive=True)
        assert valid, reason


@pytest.mark.parametrize('planner', [post_exploitation_steps, draft_impact_plan])
def test_linux_command_shell_collects_kernel_and_distribution(planner):
    steps, _ = planner([SHELL], [], [], SCOPES[0], SCOPES, aggressive=True)
    assert any("sessions -C 'uname -r' -i 3" in step['command'] for step in steps)
    assert any("sessions -C 'cat /etc/os-release' -i 3" in step['command'] for step in steps)
    assert not any('post/windows/' in step['command'] or 'systeminfo' in step['command'] for step in steps)
    check_policy(steps)


@pytest.mark.parametrize('kind', ['cmd', 'powershell', 'shell'])
def test_windows_shell_keeps_windows_enumeration(kind):
    shell = {**SHELL, 'kind': kind, 'username': 'NT AUTHORITY\\SYSTEM', 'privilege': 'system'}
    steps, _ = post_exploitation_steps([shell], [], [], SCOPES[0], SCOPES, aggressive=True)
    assert any('systeminfo' in step['command'] for step in steps)
    assert not any('uname -r' in step['command'] or '/etc/os-release' in step['command'] for step in steps)
    check_policy(steps)


def test_ssh_follow_up_and_lateral_checks_do_not_use_smb_flags():
    for planner in (post_exploitation_steps, draft_lateral_plan):
        steps, _ = planner([], [SSH_CREDENTIAL], [{'address': SCOPES[1]}],
                           SCOPES[0], SCOPES, aggressive=True)
        assert steps
        for step in steps:
            assert shlex.split(step['command'])[:2] == ['nxc', 'ssh']
            assert '--shares' not in step['command'] and '--sessions' not in step['command']
            assert '$$loot:7$$' in step['command']
        check_policy(steps)


def test_ssh_credential_does_not_draft_windows_credential_dumping():
    steps, notes = draft_impact_plan([], [SSH_CREDENTIAL], [], SCOPES[0], SCOPES, aggressive=True)
    assert steps == []
    assert any('not supported for ssh' in note for note in notes)


@pytest.mark.parametrize('planner', [post_exploitation_steps, draft_impact_plan])
def test_linux_session_proof_still_requires_lab_authorization(planner):
    assert planner([SHELL], [], [], SCOPES[0], SCOPES, aggressive=False)[0] == []


def test_closed_shell_never_drafts_remote_commands():
    steps, _ = post_exploitation_steps([{**SHELL, 'state': 'closed'}], [], [],
                                       SCOPES[0], SCOPES, aggressive=True)
    assert steps == []
