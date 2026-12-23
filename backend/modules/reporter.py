from jinja2 import Environment, FileSystemLoader, select_autoescape
import os

class Reporter:
    def __init__(self):
        from modules.explanations import highlight_segments, transcript_segments
        self.template_dir = os.path.join(os.path.dirname(__file__), 'templates')
        self.env = Environment(loader=FileSystemLoader(self.template_dir), autoescape=select_autoescape(['html']))
        self.env.globals.update(highlight_segments=highlight_segments, transcript_segments=transcript_segments)

    def generate_html_report(self, target, objective, findings, executions, output_path, engagement_brief=None, analysis_mode='', current_phase='recon', phase_summary=None, attack_paths=None, provenance=None, campaign=None, objective_result=None, framework_report=None, plan=None, plan_explanations=None, coverage=None):
        from modules.exploitation_examples import exploitation_example
        from modules.explanations import explain_execution, explain_finding, explain_plan
        findings = [{**finding, 'exploitation_example': exploitation_example(finding),
                     'explanation': finding.get('explanation') or explain_finding(finding, executions)} for finding in findings]
        # Highlights cover every retained line; per-line explanations stay in the UI.
        executions = [{**execution, 'explanation': explain_execution(execution, limit=max(60,
            (execution.get('stdout') or '').count('\n') + (execution.get('stderr') or '').count('\n') + 2))} for execution in executions]
        plan = plan if plan is not None else [{'tool': e.get('tool_name') or e.get('tool'), 'command': e.get('command', ''),
                                               'reason': '', 'phase': e.get('phase') or 'recon'} for e in executions]
        plan_explanations = plan_explanations if plan_explanations is not None else explain_plan(plan)
        template = self.env.get_template('report_template.html')
        severity_counts = {level: sum(1 for f in findings if f.get('severity') == level) for level in ('Critical','High','Medium','Low')}
        verified_counts = {
            'verified': sum(1 for f in findings if f.get('verification') == 'verified'),
            'attempted': sum(1 for f in findings if f.get('verification') == 'attempted'),
        }
        # Only the facts a report reader needs from the letter: who asked for
        # the work, under which reference, and what they ruled out. The raw
        # letter text stays out of the deliverable.
        brief = engagement_brief if isinstance(engagement_brief, dict) else {}
        engagement = {
            'client_name': brief.get('client_name') or '',
            'engagement_ref': brief.get('engagement_ref') or '',
            'test_window': brief.get('test_window') or '',
            'objectives': [str(o) for o in (brief.get('objectives') or [])][:20],
            'out_of_scope': [str(o) for o in (brief.get('out_of_scope') or [])][:20],
            'prohibited': [str(o) for o in (brief.get('prohibited') or [])][:20],
        }
        # The post-compromise evidence, normalized so the template never has to
        # defend itself. Loot rows arrive already masked by serialize_loot; the
        # plaintext never reaches this layer.
        evidence = campaign if isinstance(campaign, dict) else {}
        post_exploitation = {
            key: [row for row in (evidence.get(key) or []) if isinstance(row, dict)]
            for key in ('footholds', 'loot', 'hosts', 'children')
        }
        html = template.render(target=target, objective=objective, findings=findings, executions=executions, plan=plan, plan_explanations=plan_explanations, total_findings=len(findings), severity_counts=severity_counts, verified_counts=verified_counts, engagement=engagement, analysis_mode=analysis_mode or '', current_phase=current_phase or 'recon', phase_summary=phase_summary or [], attack_paths=attack_paths or [], provenance=provenance or {}, post_exploitation=post_exploitation, objective_result=objective_result or {}, framework=framework_report or {}, coverage=coverage or {})
        from modules.report_versions import atomic_write
        atomic_write(output_path, html.encode('utf-8'))
        return output_path

reporter = Reporter()
