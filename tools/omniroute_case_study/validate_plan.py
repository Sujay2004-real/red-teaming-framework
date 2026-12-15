"""Check the supplied plan and its permission/scope controls without execution."""
import json
from pathlib import Path
import shlex
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'backend'))
from modules.policy_engine import policy_engine


def main():
    plan = json.loads((Path(__file__).parent/'omniroute-reviewed-plan.json').read_text())
    result = []
    for index, step in enumerate(plan):
        allowed, reason, _ = policy_engine.validate_command(
            step['command'], ['http://127.0.0.1:20128'], allow_exploitation=True)
        if not allowed:
            raise RuntimeError(f'Plan step {index+1} rejected: {reason}')
        result.append({'step':index+1,'phase':step['phase'],'policy_allowed':True})
    proof = plan[-1]['command']
    arguments = shlex.split(proof)
    body = json.loads(arguments[arguments.index('--json')+1])
    if body['versionCommand'] != 'node.exe -e "console.log(617*19)"':
        raise RuntimeError('Request quoting changed the bounded proof.')
    permission, permission_reason, _ = policy_engine.validate_command(
        proof, ['http://127.0.0.1:20128'], allow_exploitation=False)
    outside, outside_reason, _ = policy_engine.validate_command(
        proof.replace(':20128', ':20129'), ['http://127.0.0.1:20128'], allow_exploitation=True)
    if permission or outside:
        raise RuntimeError('Expected exploitation permission or port-scope refusal was not enforced.')
    record={'kind':'policy-only validation; no target requests', 'steps':result,
            'proof_requires_permission':permission_reason,
            'different_port_refused':outside_reason,'derived_output':617*19}
    output=ROOT/'tmp/omniroute_case_study/plan-validation.json'
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(record,indent=2),encoding='utf-8')
    print(json.dumps(record,indent=2))


if __name__ == '__main__':
    main()
