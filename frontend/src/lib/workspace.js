export const WORKSPACE_PAGES = [
  { name: 'Assessments', icon: 'planner', hint: 'Engagements, plans, findings and reports', keywords: 'home overview evidence activity workflow' },
  { name: 'Attack paths', icon: 'graph', hint: 'Findings that combine on one origin', keywords: 'graph correlation chain severity verification endpoint findings' },
  { name: 'Scenarios', icon: 'layers', hint: 'Reusable, versioned assessment workflows', keywords: 'library techniques campaigns' },
  { name: 'Targets', icon: 'target', hint: 'Registered assets and application scope', keywords: 'hosts devices authorization inventory' },
  { name: 'Settings', icon: 'settings', hint: 'AI providers, execution engines and your team', keywords: 'configuration api key kali ssh workers' },
  { name: 'Phone demo', icon: 'phone', hint: 'A guided live demo on your Android phone', keywords: 'mobile android termux scrcpy exploit lab' },
]

export const PAGE_DETAILS = {
  Assessments: { title: 'Assessment workspace', description: 'A clear path from authorized scope to evidence you can explain.' },
  'Attack paths': { title: 'Attack paths', description: 'Which findings combine on one origin — correlation, not a demonstrated chain.' },
  Scenarios: { title: 'Scenario library', description: 'Repeatable workflows. Reviewed commands. A reliable starting point.' },
  Targets: { title: 'Your target inventory', description: 'Keep the assets, boundaries, and rules of your engagement in one place.' },
  Settings: { title: 'Make it your workspace', description: 'Connect your tools, choose your execution engine, and bring your team.' },
  'Phone demo': { title: 'Phone demo', description: 'Set up, verify, present, and retest a real application flaw.' },
}
