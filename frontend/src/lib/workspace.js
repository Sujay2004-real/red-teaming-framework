export const WORKSPACE_PAGES = [
  { name: 'Assessments', icon: 'planner', hint: 'Engagements, plans, findings and reports', keywords: 'home overview evidence activity workflow' },
  { name: 'Scenarios', icon: 'layers', hint: 'Reusable, versioned assessment workflows', keywords: 'library techniques campaigns' },
  { name: 'Targets', icon: 'target', hint: 'Registered assets and application scope', keywords: 'hosts devices authorization inventory' },
  { name: 'Settings', icon: 'settings', hint: 'AI providers, execution engines and your team', keywords: 'configuration api key kali ssh workers' },
]

export const PAGE_DETAILS = {
  Assessments: { title: 'Assessments', description: 'Pick an assessment on the left, or start a new one.' },
  Scenarios: { title: 'Scenario library', description: 'Choose a scenario, pick a target, review the commands.' },
  Targets: { title: 'Targets', description: 'What you are allowed to test, and the rules that apply.' },
  Settings: { title: 'Settings', description: 'AI provider, where commands run, and who has access.' },
}
