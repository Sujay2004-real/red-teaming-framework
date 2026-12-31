import { useEffect, useMemo, useRef, useState } from 'react'
import './App.css'
import './workspace.css'
import { useAssessment } from './lib/useAssessment'
import { useExecution } from './lib/useExecution'
import { useRecommendations } from './lib/useRecommendations'
import ReportVersions from './components/ReportVersions'
import ScopePolicy from './components/ScopePolicy'
import {
  API, HEALTH_POLL_MS, UNREACHABLE,
  createRequest, fetchProtectedObjectUrl, getOperatorKey, loadStoredKey, setOperatorKey,
} from './lib/api'
import {
  FALLBACK_CAPABILITIES, engagementPhases, PHASE_LABEL, PLAN_SOURCE_NOTE, rulesDiffer, samePlan, suggestedObjective,
} from './lib/constants'
import { AppContext } from './lib/AppContext'
import ApiKeyGate from './components/ApiKeyGate'
import ConfigurationPanel from './components/ConfigurationPanel'
import TargetPanel from './components/TargetPanel'
import NewAssessmentPanel from './components/NewAssessmentPanel'
import LetterPanel from './components/LetterPanel'
import CrewPanel from './components/CrewPanel'
import PhasePipeline from './components/PhasePipeline'
import AssessmentsPanel from './components/AssessmentsPanel'
import PlanEditor from './components/PlanEditor'
import AnalysisPanel from './components/AnalysisPanel'
import FindingsPanel from './components/FindingsPanel'
import AuditTrailPanel from './components/AuditTrailPanel'
import CampaignPanel from './components/CampaignPanel'
import ObjectiveEvidence from './components/ObjectiveEvidence'
import ScenarioLibrary from './components/ScenarioLibrary'
import WorkflowPanel from './components/WorkflowPanel'
import TeamPanel from './components/TeamPanel'
import Icon from './components/Icon'
import WorkspaceChrome from './components/WorkspaceChrome'
import WorkspaceWelcome from './components/WorkspaceWelcome'
import CommandPalette from './components/CommandPalette'
import CopyBlock from './components/CopyBlock'
import NextAction from './components/NextAction'
import ErrorBoundary from './components/ErrorBoundary'
import { PAGE_DETAILS } from './lib/workspace'
import { ASSESSMENT_TABS, formatRoute, parseRoute } from './lib/route'

// The single-page control center. App owns the shared state and the request
// lifecycle; each panel in components/ renders one slice of it and receives
// exactly the data it needs. The panels never hold secrets and read only
// server-confirmed state.
function App() {
  const [targets, setTargets] = useState([]), [assessments, setAssessments] = useState([])
  // A failure has to look different from a confirmation and stay until read.
  const [message, setMessage] = useState({ text: '', kind: 'info' }), [busy, setBusy] = useState(false)
  const notice = message.text
  const setNotice = text => setMessage({ text, kind: 'info' })
  const showError = text => setMessage({ text, kind: 'error' })
  const [ready, setReady] = useState(false), [principal, setPrincipal] = useState(null)
  const routed = useRef(false), handled = useRef(new Set())
  const [page, setPage] = useState('Assessments'), [tab, setTab] = useState('Overview')
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [searchOpen, setSearchOpen] = useState(false)
  const [presenting, setPresenting] = useState(false)
  const assessmentView = useRef(null)
  const importView = useRef(null)
  const [rememberKey, setRememberKey] = useState(false)
  const [catalogPage, setCatalogPage] = useState(0), [catalogTotal, setCatalogTotal] = useState(0)
  const [reportedTotal, setReportedTotal] = useState(null)
  const refreshVersion = useRef(0)
  const recoverRef = useRef(null)
  const savedSettings = useRef({})
  const [savedExecutionMode, setSavedExecutionMode] = useState('local')
  const [reportRevision, setReportRevision] = useState(0)
  const busyRef = useRef(false)
  const [reviewedPolicy, setReviewedPolicy] = useState({ max_executions: 100, max_rate: 30 })
  // Server plan lives on `selected`; `draftPlan` holds unsaved edits so the
  // progress gauges below can never describe a plan the backend has not seen.

  // The adaptive next-step proposals for the assessment in view: the last
  // /next-steps response (manual or automatic), and which of its candidates
  // the operator has ticked. Proposals are never a plan on their own — they
  // only become one when the operator adds them to the draft and saves,
  // exactly like a hand-typed step.
  const [nextProposals, setNextProposals] = useState(null)
  const [pickedCandidates, setPickedCandidates] = useState(new Set())
  const [capabilities, setCapabilities] = useState(FALLBACK_CAPABILITIES)
  const [target, setTarget] = useState({ name: '', scope_domain_ip: '', authorized_scopes: '', criticality: 70 })
  const [assessment, setAssessment] = useState({ target_id: '', objective: '', requirements: '' })
  const [requirementFile, setRequirementFile] = useState(null)
  // Two ways into an assessment: mode 'letter' drives one registered target
  // (the PDF import path), mode 'prompt' lets the operator pick several
  // targets and describe the engagement in their own words.
  const [assessmentMode, setAssessmentMode] = useState('letter')
  // Mode 'prompt' state: which registered targets the operator picked, and
  // the free-text engagement prompt the framework plans from.
  const [promptTargetIds, setPromptTargetIds] = useState([])
  const [promptText, setPromptText] = useState('')
  // The parsed client engagement letter: what the agent was asked to do.
  const [brief, setBrief] = useState(null), [briefFilename, setBriefFilename] = useState(''), [briefText, setBriefText] = useState(''), [briefWarnings, setBriefWarnings] = useState([])
  // AI stays off until the operator chooses a preset or a custom provider.
  const [settings, setSettings] = useState({ gemini_api_key: '', api_base_url: '', model_name: '', proxy_url: '', proxy_username: '', proxy_password: '', gemini_configured: false, proxy_configured: false, proxy_password_configured: false, provider_ready: false, execution_mode: 'local', ssh_host: '', ssh_port: 22, ssh_username: '', ssh_password: '', ssh_password_configured: false })
  const [savedProviderBaseUrl, setSavedProviderBaseUrl] = useState('')
  // The last "Test connection" result against the Kali attacker VM: the
  // machine's real identity (OS, kernel, SSH host key) and tool inventory,
  // shown so the operator — and an audience — can see which box will run
  // the approved commands.
  const [sshTest, setSshTest] = useState(null)
  const [loading, setLoading] = useState(true)
  // Which agent card is mid-flight right now; '' means the crew is idle. Bound
  // to real request lifecycles rather than a timer, so an agent only ever
  // "works" while an actual request is in flight.
  const [activeAgent, setActiveAgent] = useState('')
  // Human-sentence activity feed, newest first, capped so a long session
  // stays readable.
  const [feed, setFeed] = useState([])
  const pushFeed = (text, kind = 'info') => setFeed(entries => [{ text, kind, at: Date.now() }, ...entries].slice(0, 30))
  // Live backend reachability, polled independently of any button so dead
  // buttons always have a visible cause instead of a silent failure.
  const [backendUp, setBackendUp] = useState(null)
  const backendUpRef = useRef(null)
  // The step whose approval request is mid-flight, so its own button says
  // "Running…" during a long command instead of looking disabled for no reason.

  // Set when a popup blocker swallowed the report tab; a plain link needs no
  // user gesture, so the report stays one click away.
  const [reportUrl, setReportUrl] = useState('')
  useEffect(() => () => { if (reportUrl) URL.revokeObjectURL(reportUrl) }, [reportUrl])
  // Live terminal: which execution is being streamed, and the output fetched
  // so far. The command's real output scrolls in as the scanner produces it.

  // Elapsed seconds for the running command's status line, ticking locally
  // between polls so the terminal never looks frozen.


  // The operator API key, entered once and remembered per browser. A 401 from
  // the backend raises the key prompt; until a valid key is saved, protected
  // endpoints are unreachable by design. The live value lives in api.js (the
  // request wrapper reads it at call time); this state only drives re-render.
  const [apiKey, setApiKey] = useState(getOperatorKey)
  const [keyInput, setKeyInput] = useState('')
  const [keyPrompt, setKeyPrompt] = useState(false)
  const [keyError, setKeyError] = useState(''), [keyBusy, setKeyBusy] = useState(false)

  const request = useMemo(
    () => createRequest(getOperatorKey, () => setKeyPrompt(true)),
    [])

  const refresh = async ({ replaceSettings = false } = {}) => {
    const version = ++refreshVersion.current
    const requestKey = getOperatorKey()
    let t, a, s, c, me
    try {
      [t, a, s, c, me] = await Promise.all([request('/targets/'), request(`/catalog/assessments?offset=${catalogPage * 30}&limit=30`), request('/settings'), request('/capabilities').catch(() => null), request('/team/me').catch(() => null)])
    } catch (error) {
      if (version !== refreshVersion.current || requestKey !== getOperatorKey()) return
      throw error
    }
    if (version !== refreshVersion.current || requestKey !== getOperatorKey()) return
    setReady(true); setPrincipal(me)
    setTargets(t); setAssessments(a.items); setCatalogTotal(a.total)
    const previousSettings = savedSettings.current
    savedSettings.current = s
    setSavedExecutionMode(s.execution_mode || 'local')
    setSavedProviderBaseUrl(s.api_base_url || '')
    setSettings(values => {
      const next = { ...values, ...s }
      if (replaceSettings) delete next.provider_preset
      if (!replaceSettings) for (const key of Object.keys(s)) {
        if (key in previousSettings && values[key] !== previousSettings[key]) next[key] = values[key]
      }
      return next
    })
    setReportedTotal(a.reported_total ?? null)
    if (catalogPage > 0 && catalogPage * 30 >= a.total) setCatalogPage(Math.max(0, Math.ceil(a.total / 30) - 1))
    if (Array.isArray(c) && c.length) setCapabilities(c)
  }
  const { selected, draftPlan, setDraftPlan, openAssessment, reloadAssessment, clearAssessment } = useAssessment(request, showError)
  const { runningStep, liveExec, liveElapsed } = useExecution(selected, request,
    async id => { await reloadAssessment(id); await refresh(); pushFeed('Execution finished; evidence and attempt history are available in Activity.') }, showError)
  useRecommendations(selected?.id, request, batch => { if (handled.current.has(batch.id)) return; setNextProposals(batch); setPickedCandidates(new Set()) })
  // A proposal belongs to the phase it was drawn for. Once the assessment has
  // moved on, or the operator has answered it, it must not come back.
  const proposals = nextProposals?.phase === (selected?.current_phase || 'recon') ? nextProposals : null
  const closeProposals = () => { if (nextProposals?.id) handled.current.add(nextProposals.id); setNextProposals(null); setPickedCandidates(new Set()) }
  /* eslint-disable react-hooks/exhaustive-deps */
  useEffect(() => { refresh().catch(e => showError(e.message)).finally(() => setLoading(false)) }, [catalogPage])
  /* eslint-enable react-hooks/exhaustive-deps */

  // After an outage everything on screen may be stale, the open assessment
  // included, and the message about the outage is no longer true.
  useEffect(() => {
    recoverRef.current = () => {
      setMessage(current => current.text === UNREACHABLE ? { text: '', kind: 'info' } : current)
      refresh().catch(() => { })
      if (selected) reloadAssessment(selected.id)
    }
  })

  // Saving the key retries the whole refresh immediately, so the operator
  // sees the workspace the moment the key is right instead of reloading.
  const saveApiKey = async e => {
    e.preventDefault()
    const value = keyInput.trim()
    if (!value || keyBusy) return
    const previous = getOperatorKey(), wasStored = loadStoredKey() === previous && !!previous
    setKeyBusy(true); setKeyError('')
    setOperatorKey(value)
    try {
      await request('/settings')
      await refresh()
      setOperatorKey(value, rememberKey)
      setApiKey(value); setKeyInput(''); setKeyPrompt(false); setNotice('')
    } catch (error) {
      setOperatorKey(previous, wasStored)
      setKeyError(error.status === 401 ? 'This key was not accepted. Check the operator key and try again.' : error.message)
    } finally { setKeyBusy(false); setLoading(false) }
  }
  // A dead backend turns every button into a silent no-op, so reachability is
  // polled on its own schedule and announced in a banner. Coming back online
  // triggers a refresh, because the UI's data is stale by the length of the
  // outage. /health needs no operator key, so the poll works pre-unlock.
  useEffect(() => {
    const check = async () => {
      let up = false
      try {
        const controller = new AbortController()
        const timer = setTimeout(() => controller.abort(), 5000)
        try { up = (await fetch(API + '/health', { signal: controller.signal })).ok } finally { clearTimeout(timer) }
      } catch { up = false }
      if (up && backendUpRef.current === false) recoverRef.current?.()
      backendUpRef.current = up
      setBackendUp(up)
    }
    check()
    const interval = setInterval(check, HEALTH_POLL_MS)
    return () => clearInterval(interval)
  }, [])
  // The agent argument lights the matching crew card for exactly as long as
  // the request is in flight; the finally clause guarantees it clears even on
  // failure, so no agent is ever left "working" after a crash.
  const run = async (agent, fn) => { if (busyRef.current) return; busyRef.current = true; setBusy(true); setNotice(''); setActiveAgent(agent || ''); try { await fn() } catch (e) { showError(e.message) } finally { busyRef.current = false; setBusy(false); setActiveAgent('') } }
  // Buttons explain themselves while their own agent works, so a minute-long
  // request reads as progress instead of a dead UI.
  const agentBusy = agent => busy && activeAgent === agent

  // The single payload both "Save configuration" and "Test connection" send,
  // so the connection test always probes exactly what is on screen.
  const settingsPayload = () => JSON.stringify({
    gemini_api_key: settings.gemini_api_key || '', api_base_url: settings.api_base_url || '',
    model_name: settings.model_name || '', proxy_url: settings.proxy_url || '',
    proxy_username: settings.proxy_username || '', proxy_password: settings.proxy_password || '',
    execution_mode: settings.execution_mode || 'local', ssh_host: settings.ssh_host || '',
    ssh_port: Math.min(65535, Math.max(1, Number(settings.ssh_port) || 22)),
    ssh_fingerprint: settings.ssh_fingerprint || '', ssh_private_key: settings.ssh_private_key || '', ssh_key_passphrase: settings.ssh_key_passphrase || '',
    ssh_username: settings.ssh_username || '', ssh_password: settings.ssh_password || '',
  })
  const saveSettings = e => { e.preventDefault(); return run('', async () => {
    // Compare against what was stored before this save. Testing the submitted
    // proxy_url alone announced "clearing the proxy URL also cleared its stored
    // credentials" to every operator who had never configured a proxy at all.
    const clearedProxy = settings.proxy_configured && !settings.proxy_url
    const clearedVm = settings.ssh_password_configured && !settings.ssh_host
    await request('/settings', { method: 'PUT', body: settingsPayload() })
    setSettings(v => ({ ...v, gemini_api_key: '', proxy_password: '', ssh_password: '', ssh_private_key: '', ssh_key_passphrase: '' }))
    await refresh({ replaceSettings: true })
    setNotice(clearedProxy ? 'Settings saved. Clearing the proxy URL also cleared its stored credentials.' : clearedVm ? 'Settings saved. Clearing the VM host also cleared its stored password.' : 'Settings saved. Secrets are masked after storage.')
  }) }
  // Saves the form first, then connects: the endpoint tests the stored
  // configuration, so what gets verified is what executions will use.
  const testSshConnection = () => run('', async () => {
    setSshTest(null)
    await request('/settings', { method: 'PUT', body: settingsPayload() })
    setSettings(v => ({ ...v, gemini_api_key: '', proxy_password: '', ssh_password: '', ssh_private_key: '', ssh_key_passphrase: '' }))
    await refresh({ replaceSettings: true })
    try {
      const result = await request('/settings/ssh-test', { method: 'POST' })
      setSshTest(result)
      pushFeed(`Reached the attacker VM ${result.user}@${result.host} — ${result.os}.`, 'ok')
      const problems = [...(result.tmux_ok ? [] : ['tmux']), ...(result.missing || [])]
      setNotice(problems.length
        ? `Connected to ${result.host}, but the VM is missing: ${problems.join(', ')}. Run “${result.install_hint}” inside the VM.`
        : `Kali VM verified: ${result.user}@${result.host} — ${result.os}, kernel ${result.kernel}. Approved commands will run in its tmux session.`)
    } catch (e) {
      setSshTest(null)
      throw e
    }
  })
  const addTarget = e => {
    e.preventDefault()
    return run('registrar', async () => {
      const created = await request('/targets/', { method: 'POST', body: JSON.stringify({ ...target, criticality: Math.min(100, Math.max(0, Number(target.criticality) || 0)), authorized_scopes: target.authorized_scopes.split(',').map(x => x.trim()).filter(Boolean), exploitation_authorized: !!target.exploitation_authorized, aggressive_lab: !!(target.exploitation_authorized && target.aggressive_lab) }) })
      // The backend keeps the existing record, so none of the rules typed here
      // took effect. Saying "registered" would misstate what is enforced.
      if (created.already_registered) throw new Error(`${created.scope_domain_ip} is already registered as “${created.name}”. Its existing scope and rules still apply; nothing in this form was saved.`)
      setTarget({ name: '', scope_domain_ip: '', authorized_scopes: '', criticality: 70, exploitation_authorized: false, aggressive_lab: false })
      await refresh()
      pushFeed(`Registered “${created.name}” as an authorized target.`)
      setNotice(`“${created.name}” is registered. Next, create an assessment for it.`)
    })
  }
  const createAssessment = e => run('planner', async () => { e.preventDefault(); let requirements = assessment.requirements, warnings = []; if (requirementFile) { const form = new FormData(); form.append('file', requirementFile); const data = await request('/requirements/extract', { method: 'POST', body: form }); requirements = data.text; warnings = data.warnings || [] } const selectedTarget = targets.find(t => t.id === Number(assessment.target_id)); const briefApplies = !!brief && !!selectedTarget && brief.targets.some(t => t.address === selectedTarget.scope_domain_ip); const a = await request('/assessments/', { method: 'POST', body: JSON.stringify({ ...assessment, target_id: Number(assessment.target_id), requirements, ...(briefApplies ? { engagement_brief: brief } : {}) }) }); setAssessment({ target_id: '', objective: '', requirements: '' }); setRequirementFile(null); await refresh(); await openWorkspaceAssessment(a.id); pushFeed(`Drafted a ${a.plan.length}-step plan for assessment #${a.id}. Nothing runs until you approve it.`, a.plan_source === 'ai-filtered' ? 'ok' : 'info'); const dropped = a.restricted_steps_dropped || 0; setNotice((PLAN_SOURCE_NOTE[a.plan_source] || '') + (dropped ? ` Removed ${dropped} step${dropped > 1 ? 's' : ''} using tools the client's letter restricts for this target.` : '') + warnings.map(text => ` ${text}`).join('')) })
  // The second way in: the operator picks one or more registered targets
  // and writes the engagement as their own prompt. The prompt becomes the
  // objective the planner plans from — with an AI provider configured it
  // steers the drafted commands, without one the policy-checked default
  // plan for each target is used. One assessment is drafted per target so
  // per-target scopes, criticality and letter restrictions still apply.
  const createFromPrompt = e => run('planner', async () => {
    e.preventDefault()
    const text = promptText.trim()
    if (!text) throw new Error('Write your prompt first — describe what this assessment should look for.')
    if (!promptTargetIds.length) throw new Error('Pick at least one registered target for this prompt.')
    const picked = promptTargetIds.map(id => targets.find(t => t.id === id)).filter(Boolean)
    if (!picked.length) throw new Error('The selected targets are no longer registered; pick again.')
    let firstId = null, totalDropped = 0
    const drafted = []
    try {
      for (const t of picked) {
        const a = await request('/assessments/', { method: 'POST', body: JSON.stringify({ target_id: t.id, objective: text }) })
        totalDropped += a.restricted_steps_dropped || 0
        drafted.push(t.id)
        if (firstId === null) firstId = a.id
      }
    } catch (error) {
      if (!drafted.length) throw error
      // Keep only the unfinished targets selected, so trying again cannot
      // create a second assessment for the ones that worked.
      setPromptTargetIds(ids => ids.filter(id => !drafted.includes(id)))
      await refresh()
      throw new Error(`Drafted ${drafted.length} of ${picked.length} plans, then stopped: ${error.message} The remaining targets are still selected, so you can try again.`, { cause: error })
    }
    await refresh(); await openWorkspaceAssessment(firstId)
    setPromptTargetIds([])
    pushFeed(`Drafted ${picked.length} plan${picked.length !== 1 ? 's' : ''} from your prompt for ${picked.map(t => t.name).join(', ')}. Nothing runs until you approve it.`, 'ok')
    setNotice(`Drafted ${picked.length} plan${picked.length !== 1 ? 's' : ''} from your prompt${totalDropped ? ` — ${totalDropped} step${totalDropped > 1 ? 's' : ''} using tools the client's letter restricts were removed` : ''}. Review the commands, then approve each one when you're ready.`)
  })
  const togglePromptTarget = id => setPromptTargetIds(ids => ids.includes(id) ? ids.filter(x => x !== id) : [...ids, id])
  const savePlan = () => run('planner', async () => { const id = selected.id; await request(`/assessments/${id}/plan`, { method: 'PUT', body: JSON.stringify({ plan: draftPlan, plan_version: selected.plan_version }) }); await reloadAssessment(id, { discardDraft: true }); await refresh(); pushFeed(`Saved the edited plan for assessment #${id}.`); setNotice('Command plan saved and ready for individual approval.') })
  const deleteStep = index => window.confirm(`Delete step ${index + 1} from this plan? This cannot be undone. Any recorded evidence is kept.`) && run('planner', async () => {
    const id = selected.id
    await request(`/assessments/${id}/steps/${index}`, { method: 'DELETE', body: JSON.stringify({ plan_version: selected.plan_version }) })
    await reloadAssessment(id, { discardDraft: true })
    await refresh()
    pushFeed(`Deleted step ${index + 1} from the remaining work. Recorded evidence is retained.`)
    setNotice('Step deleted. Continue with the remaining commands, or analyze results when this phase is ready.')
  })
  // The assessment id is captured up front so switching assessments
  // mid-request cannot write one assessment's results into another. The command
  // is queued in the background (the request returns as soon as the job is
  // accepted), and the live terminal reconnects to its output after the reload.
  // runningStep lights the exact button that is mid-flight, so a long command
  // reads as progress rather than a dead UI.
  const execute = index => run('executor', async () => {
    const id = selected.id
    await request(`/assessments/${id}/execute`, { method: 'POST', body: JSON.stringify({ step_index: index, approved: true, background: true, plan_version: selected.plan_version }) })
    await reloadAssessment(id)
    pushFeed(`Step ${index + 1} queued. You can reconnect to its output after a reload.`)
  })
  const cancelExecution = () => run('executor', async () => {
    const active = selected.executions.find(e => !e.complete)
    if (!active) return
    await request(`/assessments/${selected.id}/executions/${active.id}/cancel`, { method: 'POST' })
    setNotice('Cancellation requested. Waiting for the worker to stop the command.')
  })
  const analyze = () => run('analyst', async () => { const id = selected.id; const d = await request(`/assessments/${id}/analyze`, { method: 'POST' }); await reloadAssessment(id); await refresh(); pushFeed(`Correlated the outputs into ${d.findings_count || 0} finding${(d.findings_count || 0) !== 1 ? 's' : ''} (${d.analyzer} mode).`, 'ok'); const failed = d.failed_steps || []; const auto = d.auto_drafted; if (auto && auto.steps > 0) pushFeed(`Auto-drafted ${auto.steps} ${PHASE_LABEL(auto.phase).toLowerCase()} step${auto.steps !== 1 ? 's' : ''} from the findings — review and approve each one.`, 'ok'); if (auto && auto.note) pushFeed(`Next phase not drafted: ${auto.note}`, 'warn'); setNotice(failed.length ? `Analysis complete, but ${failed.length > 1 ? 'steps' : 'step'} ${failed.map(i => i + 1).join(', ')} failed to run — findings may be incomplete.` : (auto && auto.steps > 0 ? `Analysis complete (${d.analyzer}). ${auto.steps} ${PHASE_LABEL(auto.phase).toLowerCase()} step${auto.steps !== 1 ? 's' : ''} drafted from the findings — review them below.` : `Analysis complete (${d.analyzer}).`)) })
  // The report is downloaded through a key-authenticated blob fetch: the
  // plain /reports/{id} URL now requires the X-API-Key header, which a
  // browser tab link cannot send.
  const report = () => run('reporter', async () => {
    const id = selected.id
    const d = await request(`/assessments/${id}/report`, { method: 'POST' })
    const url = await fetchProtectedObjectUrl(d.download_url, getOperatorKey)
    // A visible link retains a real user gesture and works with popup blockers.
    setReportUrl(url)
    setReportRevision(v => v + 1)
    await reloadAssessment(id); await refresh()
    pushFeed('Report ready. Open it from the reporting panel to review the evidence and provenance.', 'ok')
    setNotice('Report generated. Use “Open generated report” to view it.')
  })
  const downloadReport = () => run('reporter', async () => {
    const url = await fetchProtectedObjectUrl(`/reports/${selected.id}`, getOperatorKey)
    const link = document.createElement('a')
    link.href = url; link.download = `security-assessment-${selected.id}.html`; link.click()
    setTimeout(() => URL.revokeObjectURL(url), 10000)
  })
  const importBrief = file => {
    return run('reader', async () => {
      const form = new FormData(); form.append('file', file)
      const data = await request('/engagement/parse', { method: 'POST', body: form })
      setBrief(data.engagement); setBriefFilename(data.filename); setBriefText(data.text || ''); setBriefWarnings(data.warnings || [])
      const n = data.engagement.targets.length
      pushFeed(`Read “${data.filename}” — ${n} authorized target${n > 1 ? 's' : ''}, ${data.engagement.objectives?.length || 0} objectives, ${data.engagement.out_of_scope?.length || 0} out-of-scope item${(data.engagement.out_of_scope?.length || 0) !== 1 ? 's' : ''}.`, 'ok')
      setNotice(`I've read “${data.filename}” — ${n} authorized target${n > 1 ? 's' : ''} found. Review the brief and register each target below.`)
    })
  }
  const registerBriefTarget = t => run('registrar', async () => {
    const created = await request('/targets/', {
      method: 'POST', body: JSON.stringify({
        name: t.name || t.address,
        scope_domain_ip: t.address,
        authorized_scopes: (t.scopes && t.scopes.length) ? t.scopes : [t.address],
        criticality: Number.isFinite(t.criticality) ? t.criticality : 70,
        restricted_tools: t.restricted_tools || [],
        exploitation_authorized: !!t.exploitation_authorized,
        engagement_policy: reviewedPolicy,
      })
    })
    await refresh()
    setAssessment({ target_id: String(created.id), objective: suggestedObjective(brief, t), requirements: briefText })
    // The backend refuses to fork a second target for an address already on
    // file, so a stale register click says "already registered" instead of
    // silently creating the duplicate the letter never asked for.
    if (created.already_registered) {
      pushFeed(`“${created.name}” was already on file — reusing the registered target.`)
      setNotice(`“${created.name}” was already registered; the existing target is selected. Generate its command plan below.`)
      return
    }
    pushFeed(`Registered “${created.name}”${created.restricted_tools?.length ? ` (no ${created.restricted_tools.join(', ')})` : ''}${created.exploitation_authorized ? ' — the letter authorizes controlled verification' : ''}.`, 'ok')
    setNotice(`“${created.name}” is registered${created.restricted_tools?.length ? ` — ${created.restricted_tools.join(', ')} will be refused on this target per the client's letter` : ''}${created.exploitation_authorized ? ' and the letter authorizes controlled exploitation for it' : ''}. Now generate its command plan.`)
  })
  // One click from letter to ready-to-approve plans: register every target in
  // the brief, then draft an assessment for each so the operator lands on a
  // plan they can review. The crew cards alternate registrar/planner as the
  // loop moves between the two kinds of work. A target this same letter
  // already has an assessment for is skipped — re-running setup used to stack
  // a duplicate of every plan on top of the first run's (the "3 assessments
  // show as 6" bug). Clear the workspace first for a genuinely fresh run.
  const setupFromBrief = () => run('registrar', async () => {
    let firstId = null, registered = 0, drafted = 0, skipped = 0
    const keptRules = []
    const letterRef = brief.engagement_ref
    // Ask the backend rather than the sidebar: the sidebar holds one page of
    // assessments and no letter reference, so it can never answer this.
    const prior = new Map()
    for (let offset = 0, total = 1; letterRef && offset < total; offset += 100) {
      const found = await request(`/catalog/assessments?engagement_ref=${encodeURIComponent(letterRef)}&offset=${offset}&limit=100`)
      total = found.total
      for (const item of found.items) if (!prior.has(item.target_id)) prior.set(item.target_id, item.id)
    }
    try {
      for (const t of brief.targets) {
        const existing = targets.find(x => x.scope_domain_ip === t.address)
        const created = existing || await request('/targets/', {
          method: 'POST', body: JSON.stringify({
            name: t.name || t.address,
            scope_domain_ip: t.address,
            authorized_scopes: (t.scopes && t.scopes.length) ? t.scopes : [t.address],
            criticality: Number.isFinite(t.criticality) ? t.criticality : 70,
            restricted_tools: t.restricted_tools || [],
            exploitation_authorized: !!t.exploitation_authorized,
            engagement_policy: reviewedPolicy,
          })
        })
        if (!existing) registered++
        else if (rulesDiffer(existing, t)) keptRules.push(existing.name)
        if (prior.has(created.id)) {
          skipped++
          if (firstId === null) firstId = prior.get(created.id)
          continue
        }
        setActiveAgent('planner')
        const a = await request('/assessments/', { method: 'POST', body: JSON.stringify({ target_id: created.id, objective: suggestedObjective(brief, t), requirements: briefText, engagement_brief: brief }) })
        drafted++
        if (firstId === null) firstId = a.id
        setActiveAgent('registrar')
      }
    } catch (error) {
      // Show what was created before the failure instead of a stale list.
      if (registered || drafted) await refresh().catch(() => { })
      throw error
    }
    await refresh(); if (firstId !== null) await openWorkspaceAssessment(firstId)
    pushFeed(`Set up the whole letter: ${registered} target${registered !== 1 ? 's' : ''} registered, ${drafted} plan${drafted !== 1 ? 's' : ''} drafted${skipped ? `, ${skipped} already set up earlier` : ''}. Each waits for your approval.`, 'ok')
    const summary = skipped
      ? `This letter was already set up: ${drafted} new plan${drafted !== 1 ? 's' : ''} drafted, ${skipped} target${skipped !== 1 ? 's' : ''} kept their existing assessment${skipped !== 1 ? 's' : ''}. Use “Clear workspace” first if you want a completely fresh run.`
      : `All set — ${drafted} plan${drafted !== 1 ? 's' : ''} drafted from the letter. Review the commands, then approve each one when you're ready.`
    // The existing record wins, so a stricter letter is not enforced yet.
    if (keptRules.length) showError(`${summary} Check the rules: ${keptRules.join(', ')} ${keptRules.length > 1 ? 'were' : 'was'} already registered with different rules from this letter, and the earlier rules still apply.`)
    else setNotice(summary)
  })
  const toolNames = useMemo(() => new Set(capabilities.flatMap(group => (group.tools || []).map(tool => tool.name))), [capabilities])
  const executionByStep = useMemo(() => new Map((selected?.executions || []).map(execution => [execution.step_index, execution])), [selected])
  // Gauges and the Analyze gate read the *saved* plan. Reading the draft let a
  // local "enabled" toggle light up Analyze while the backend still expected
  // the step to run, and the request then failed with a 409.
  const enabledSteps = useMemo(() => (selected?.plan || []).map((step, index) => ({ step, index })).filter(({ step, index }) => step.enabled !== false && !selected?.framework_state?.removed_steps?.[index]), [selected])
  const completedSteps = useMemo(() => enabledSteps.filter(({ index }) => executionByStep.get(index)?.complete), [enabledSteps, executionByStep])
  // Analysis is gated on the CURRENT phase's steps only: earlier phases were
  // already analyzed, and later phases have not been drafted yet.
  const currentPhase = selected?.current_phase || 'recon'
  const phaseSteps = useMemo(() => enabledSteps.filter(({ step }) => (step.phase || 'recon') === currentPhase), [enabledSteps, currentPhase])
  const phaseCompleted = useMemo(() => phaseSteps.filter(({ index }) => executionByStep.get(index)?.complete || selected?.framework?.nodes?.some(node => node.index === index && node.status === 'skipped')), [phaseSteps, executionByStep, selected])
  const planLocked = (selected?.executions?.length || 0) > 0
  // What is actually frozen is the executed prefix, not the plan: an executed
  // step is an audit fact and keeps its tool, command and position, while an
  // unexecuted step — including one just proposed mid-engagement, or a whole
  // phase not yet run — stays editable. This is the same per-step rule the
  // plan-update endpoint enforces, and the reason a proposal can be accepted
  // in a phase that is already under way. Any change to the frozen prefix is
  // refused here and refused again by the backend.
  const planEditable = !selected?.scenario && !selected?.executions?.some(e => { const old = selected.plan?.[e.step_index], next = draftPlan[e.step_index]; return !next || ['tool', 'command', 'phase', 'enabled'].some(k => old?.[k] !== next?.[k]) })
  const planDirty = !!selected && !samePlan(draftPlan, selected.plan)
  const selectedTarget = useMemo(() => targets.find(t => t.id === selected?.target_id), [targets, selected])
  const phaseHasDeletedSteps = (selected?.plan || []).some((step, index) => (step.phase || 'recon') === currentPhase && selected?.framework_state?.removed_steps?.[index])
  const canAnalyze = !!selected && selected.status !== 'running' && selected.framework_state?.control !== 'completed' && !planDirty && (phaseSteps.length > 0 || phaseHasDeletedSteps) && phaseCompleted.length === phaseSteps.length
  const canReport = selected?.status === 'analyzed' || selected?.status === 'reported'

  // The engagement phases the stepper visualises. Each phase reads only
  // saved state (registered targets, parsed brief, current phase, analysis
  // records, report status), so the tracker never claims progress the
  // backend has not made.
  const phases = useMemo(() => {
    const registered = targets.length > 0
    const hasBrief = !!brief
    const analyzed = new Set(selected?.analyzed_phases || [])
    const reported = selected?.status === 'reported'
    const plan = selected?.plan || []
    const phaseCount = p => plan.filter(step => (step.phase || 'recon') === p).length
    const reconSteps = plan.map((step, index) => ({ step, index })).filter(({ step, index }) => (step.phase || 'recon') === 'recon' && step.enabled !== false && !selected?.framework_state?.removed_steps?.[index])
    const reconRecorded = reconSteps.filter(({ index }) => executionByStep.get(index)?.complete).length
    return engagementPhases(!!selectedTarget?.aggressive_lab).map(phase => {
      const { key, label, caption } = phase
      let done = false, captionText = caption
      if (key === 'scoping') {
        done = !!selectedTarget || (hasBrief && registered)
        captionText = selectedTarget ? 'Target scope registered and enforced' : hasBrief && registered ? 'Letter read; targets registered' : caption
      } else if (key === 'recon') {
        done = analyzed.has('recon')
        captionText = done ? 'Recon executed and analyzed' : !reconSteps.length ? 'No enabled reconnaissance steps' : reconRecorded === 0 ? `${reconSteps.length} step${reconSteps.length === 1 ? '' : 's'} awaiting your approval` : `${reconRecorded} / ${reconSteps.length} steps recorded — analysis pending`
      } else if (key === 'vuln_analysis') {
        done = analyzed.has('recon')
        captionText = analyzed.has('recon') ? `${selected?.finding_count || 0} correlated findings` : 'Analyze the recon output to complete this phase'
      } else if (key === 'exploitation') {
        done = analyzed.has('exploitation')
        captionText = done ? 'Findings verified with controlled exploits' : phaseCount('exploitation') ? `${phaseCount('exploitation')} verification steps planned` : selectedTarget?.exploitation_authorized ? 'Ready to draft verification steps from the findings' : 'Letter does not authorize exploitation for this target'
      } else if (key === 'post_exploitation') {
        done = analyzed.has('post_exploitation')
        captionText = done ? 'Bounded impact evidence collected' : phaseCount('post_exploitation') ? `${phaseCount('post_exploitation')} bounded steps planned` : 'Drafted after exploitation findings are analyzed'
      } else if (key === 'credential_validation') {
        done = analyzed.has('credential_validation')
        captionText = done ? 'Recovered credentials proven to authenticate' : phaseCount('credential_validation') ? `${phaseCount('credential_validation')} validation steps planned` : 'Drafted once post-exploitation recovers a credential'
      } else if (key === 'lateral_movement') {
        done = analyzed.has('lateral_movement')
        captionText = done ? 'Proven access re-used across the scope' : phaseCount('lateral_movement') ? `${phaseCount('lateral_movement')} movement steps planned` : 'Drafted once a recovered credential is validated'
      } else if (key === 'impact') {
        done = analyzed.has('impact')
        captionText = done ? 'Objective demonstrated end to end' : phaseCount('impact') ? `${phaseCount('impact')} impact steps planned` : 'Drafted once lateral movement is analyzed'
      } else if (key === 'reporting') {
        done = reported
        captionText = reported ? 'Report ready to download' : 'Generated after the engagement evidence is complete'
      }
      const blocked = ['exploitation', 'post_exploitation'].includes(key) && !selectedTarget?.exploitation_authorized
      return { key, label, caption: captionText, done, blocked }
    })
  }, [targets, brief, selected, selectedTarget, executionByStep])

  // Can the next phase's plan be drafted right now? Requires the previous
  // phase analyzed, and the letter's authorization for exploitation phases.
  const nextDraftable = useMemo(() => {
    if (!selected) return null
    const current = selected.current_phase || 'recon'
    const analyzed = new Set(selected.analyzed_phases || [])
    if ((selected.plan || []).some(step => (step.phase || 'recon') === current)) return null
    if (current === 'vuln_analysis' && analyzed.has('recon')) return 'exploitation'
    if (current === 'post_exploitation' && analyzed.has('exploitation')) return 'post_exploitation'
    // The lab-only campaign phases are drafted from the phase the assessment
    // has advanced into, exactly like the base chain, and only for a target in
    // aggressive lab mode.
    if (selectedTarget?.aggressive_lab) {
      for (const phase of ['credential_validation', 'lateral_movement', 'impact']) {
        if (current === phase) return phase
      }
    }
    return null
  }, [selected, selectedTarget])

  const draftPhase = phase => run('planner', async () => {
    const id = selected.id
    const d = await request(`/assessments/${id}/phases/${phase}/plan`, { method: 'POST' })
    await reloadAssessment(id)
    await refresh()
    pushFeed(`Drafted ${d.drafted_steps} ${PHASE_LABEL(phase)} steps for assessment #${id}. Nothing runs until you approve it.`, 'ok')
    setNotice(`Drafted ${d.drafted_steps} ${PHASE_LABEL(phase)} step${d.drafted_steps !== 1 ? 's' : ''} from the analysis — review each one, then approve it when you're ready.`)
  })

  // Ask what to do next, given what has actually been observed. This proposes
  // and nothing else: candidates land in the panel for the operator to pick
  // from, and accepting them goes through the ordinary Save plan path, so the
  // policy checks and the immutability rules apply to them identically.
  const proposeNextSteps = () => run('planner', async () => {
    const id = selected.id
    const data = await request(`/assessments/${id}/next-steps`, { method: 'POST' })
    setNextProposals(data)
    setPickedCandidates(new Set())
    const refused = data.refused.length ? `, ${data.refused.length} refused by the policy engine` : ''
    pushFeed(`Proposed ${data.candidates.length} next step${data.candidates.length !== 1 ? 's' : ''} for assessment #${id}${refused}. Nothing runs until you approve it.`, data.candidates.length ? 'ok' : '')
  })

  const addPickedCandidates = () => {
    if (!proposals || !pickedCandidates.size) return
    const chosen = proposals.candidates.filter((_, index) => pickedCandidates.has(index))
    setDraftPlan(plan => [...plan, ...chosen])
    closeProposals()
    setTab('Plan')
    pushFeed(`Added ${chosen.length} proposed step${chosen.length !== 1 ? 's' : ''} to the plan for assessment #${selected.id}. Save the plan so approvals run them.`, 'ok')
    setNotice(`Added ${chosen.length} proposed step${chosen.length !== 1 ? 's' : ''} to the plan — review and edit them, then save the plan.`)
  }

  // Everything below is view state for the run being inspected: clearing the
  // workspace or one assessment must drop it all, or the panels would keep
  // describing an assessment the backend no longer has.
  const forgetAssessment = () => { clearAssessment(); setReportUrl(''); setNextProposals(null); setPickedCandidates(new Set()) }
  const clearBrief = () => { setBrief(null); setBriefFilename(''); setBriefText(''); setBriefWarnings([]) }
  const deleteAssessment = id => {
    if (!window.confirm(`Delete assessment #${id} with its executions, findings and report? This cannot be undone.`)) return
    run('', async () => {
      await request(`/assessments/${id}`, { method: 'DELETE' })
      if (selected?.id === id) forgetAssessment()
      await refresh()
      pushFeed(`Deleted assessment #${id}.`)
      setNotice(`Assessment #${id} deleted.`)
    })
  }
  // The persisted database is why every reload showed the last engagement's
  // results: assessments survive across sessions until they are explicitly
  // removed. This is the fresh board between two letters or two demos; the
  // provider and VM configuration stays because it describes the operator's
  // setup, not the engagement.
  const resetWorkspace = () => {
    if (!window.confirm('Clear the whole workspace? Every registered target, assessment, execution, finding and report is permanently deleted. Your provider and VM configuration is kept.')) return
    run('', async () => {
      const d = await request('/workspace/reset', { method: 'POST' })
      forgetAssessment()
      clearBrief()
      setAssessment({ target_id: '', objective: '', requirements: '' }); setRequirementFile(null)
      setPromptTargetIds([]); setPromptText(''); setFeed([])
      await refresh()
      pushFeed(`Cleared the workspace — ${d.deleted.assessments} assessment${d.deleted.assessments !== 1 ? 's' : ''} and ${d.deleted.targets} target${d.deleted.targets !== 1 ? 's' : ''} removed.`, 'ok')
      setNotice('Workspace cleared — ready for a new engagement letter.')
    })
  }

  // The agent crew the cards animate. `working` comes from the live request
  // lifecycle (`activeAgent`); `done` reads saved state only, so a card never
  // claims an agent finished work the backend has not recorded.
  const crew = useMemo(() => {
    const findings = selected?.finding_count || 0
    const planned = !!selected && (selected.plan || []).length > 0
    const current = selected?.current_phase || 'recon'
    const analyzed = new Set(selected?.analyzed_phases || [])
    return [
      { key: 'reader', emoji: '📄', name: 'Brief reader', idle: 'Waiting for the client letter', working: 'Reading the letter…', done: !!brief, doneText: briefFilename ? `Read “${briefFilename}”` : '' },
      { key: 'registrar', emoji: '🗂️', name: 'Registrar', idle: 'Registers authorized targets', working: 'Registering targets…', done: targets.length > 0, doneText: targets.length ? `${targets.length} target${targets.length !== 1 ? 's' : ''} on file` : '' },
      { key: 'planner', emoji: '🧭', name: 'Planner', idle: 'Drafts commands for your approval', working: 'Drafting the command plan…', done: planned, doneText: planned ? `${(selected.plan || []).length} steps awaiting approval` : '' },
      { key: 'executor', emoji: '⚡', name: 'Executor', idle: 'Runs only what you approve', working: 'Running the approved command…', done: completedSteps.length > 0, doneText: completedSteps.length ? `${completedSteps.length}/${enabledSteps.length} commands complete` : '' },
      { key: 'exploiter', emoji: '🎯', name: 'Exploiter', idle: 'Verifies findings when the letter allows', working: 'Planning controlled verification…', done: analyzed.has('exploitation'), doneText: analyzed.has('exploitation') ? 'Findings verified' : current === 'exploitation' ? 'Exploitation phase active' : '' },
      { key: 'analyst', emoji: '🔎', name: 'Analyst', idle: 'Correlates and scores findings', working: 'Correlating outputs…', done: selected?.status === 'analyzed' || selected?.status === 'reported', doneText: findings ? `${findings} finding${findings !== 1 ? 's' : ''} scored` : '' },
      { key: 'reporter', emoji: '📝', name: 'Reporter', idle: 'Writes the client report', working: 'Writing the report…', done: selected?.status === 'reported', doneText: selected?.status === 'reported' ? 'Report ready to download' : '' },
    ]
  }, [brief, briefFilename, targets, selected, completedSteps, enabledSteps])

  useEffect(() => {
    if (!planDirty) return
    const warn = event => { event.preventDefault(); event.returnValue = '' }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [planDirty])
  const lock = () => { refreshVersion.current++; setOperatorKey(''); setApiKey(''); setKeyInput(''); setKeyError(''); setKeyPrompt(true); setSearchOpen(false); setPresenting(false); forgetAssessment(); setTargets([]); setAssessments([]); setCatalogTotal(0); setReportedTotal(null); setSettings({}); savedSettings.current = {}; setSshTest(null); setFeed([]); setPrincipal(null); clearBrief(); setPromptText(''); setPromptTargetIds([]); setRequirementFile(null); setAssessment({ target_id: '', objective: '', requirements: '' }); setPage('Assessments') }
  const navigateAssessment = async (id, tab) => {
    if (selected?.id === id) { setPage('Assessments'); if (tab) setTab(tab); setSidebarOpen(false); requestAnimationFrame(() => assessmentView.current?.focus()); return true }
    if (planDirty && !window.confirm('Discard unsaved plan edits?')) return false
    return openWorkspaceAssessment(id, tab)
  }
  const closeAssessment = () => {
    if (planDirty && !window.confirm('Discard unsaved plan edits?')) return false
    forgetAssessment(); setPresenting(false); setPage('Assessments'); window.scrollTo(0, 0)
    return true
  }
  const startAssessment = (event, action) => {
    event?.preventDefault()
    if (planDirty && !window.confirm('Discard unsaved plan edits and create a new assessment?')) return
    action(event)
  }
  const openWorkspaceAssessment = async (id, tab = 'Overview') => {
    const opened = await openAssessment(id)
    if (opened) {
      setNextProposals(null); setPickedCandidates(new Set()); setReportUrl(''); setTab(tab)
      setPage('Assessments')
      setPresenting(false)
      setSidebarOpen(false)
      requestAnimationFrame(() => { assessmentView.current?.focus({ preventScroll: true }); assessmentView.current?.scrollIntoView({ block: 'start' }) })
    }
    return !!opened
  }
  const navigateWorkspace = name => { setPage(name); setPresenting(false); setSidebarOpen(false); window.scrollTo(0, 0) }
  const showImport = () => {
    setPage('Assessments'); setTab('Overview'); setPresenting(false)
    requestAnimationFrame(() => {
      const panel = importView.current
      const details = panel?.querySelector('details')
      if (details) details.open = true
      panel?.scrollIntoView({ block: 'start', behavior: window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
      panel?.querySelector('[role="button"]')?.focus({ preventScroll: true })
    })
  }
  useEffect(() => {
    if (!apiKey || keyPrompt) return
    const shortcuts = event => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); setSearchOpen(open => !open) }
      else if (event.key === 'Escape' && !searchOpen && presenting) setPresenting(false)
    }
    window.addEventListener('keydown', shortcuts)
    return () => window.removeEventListener('keydown', shortcuts)
  }, [apiKey, keyPrompt, searchOpen, presenting])
  // The view is mirrored in the URL. The first pass reads it (reload, bookmark);
  // after that navigation writes it, and Back or Forward reads it again.
  const route = formatRoute({ page, assessmentId: selected?.id, tab })
  const applyRoute = async () => {
    const wanted = parseRoute(window.location.hash)
    if (!wanted) return true
    if (wanted.assessmentId) return navigateAssessment(wanted.assessmentId, wanted.tab)
    if (wanted.page === 'Assessments' && selected) return closeAssessment()
    navigateWorkspace(wanted.page)
    return true
  }
  const applyRouteRef = useRef(null)
  useEffect(() => { applyRouteRef.current = async () => { if (!await applyRoute()) window.history.replaceState(null, '', route) } })
  useEffect(() => {
    if (!ready || keyPrompt) return
    if (!routed.current) { routed.current = true; if (parseRoute(window.location.hash)) { applyRouteRef.current(); return } }
    if (window.location.hash !== route) window.history.pushState(null, '', route)
  }, [ready, keyPrompt, route])
  useEffect(() => {
    if (!ready || keyPrompt) return
    const back = () => applyRouteRef.current()
    window.addEventListener('popstate', back)
    return () => window.removeEventListener('popstate', back)
  }, [ready, keyPrompt])
  useEffect(() => { document.title = `${page === 'Assessments' && selected ? `#${selected.id} ${tab}` : page} · Red Team Control Center` }, [page, selected, tab])
  const [noticeHeld, setNoticeHeld] = useState(false)
  useEffect(() => {
    if (!message.text || message.kind === 'error' || noticeHeld) return
    const timer = setTimeout(() => setMessage({ text: '', kind: 'info' }), 12_000)
    return () => clearTimeout(timer)
  }, [message, noticeHeld])
  const app = { request, run, pushFeed, busy, activeAgent, agentBusy, notice, setNotice }

  if (keyPrompt) return <ApiKeyGate keyInput={keyInput} setKeyInput={setKeyInput} onSave={saveApiKey} remember={rememberKey} setRemember={setRememberKey} error={keyError} busy={keyBusy} backendUp={backendUp} />
  if (loading) return <main className="loading-screen" role="status"><div className="loading-mark" aria-hidden="true" /><p>Loading control center…</p></main>

  if (!ready) return <main className="loading-screen connect-screen"><section className="panel" role="alert"><h1>{backendUp === false ? 'Waiting for the backend' : 'The workspace could not be loaded'}</h1><p>{notice || `Nothing is answering at ${API}.`}</p>{backendUp === false && <><p className="muted">Start it from the project folder. This page connects by itself as soon as it answers.</p><CopyBlock text="docker compose up" label="Copy the start command" /></>}<button type="button" onClick={() => refresh().then(() => setNotice('')).catch(e => showError(e.message))}>Try again</button></section></main>

  const next = { selected, selectedTarget, nextDraftable, running: runningStep !== null, planDirty, canAnalyze, canReport, onReviewPlan: () => setTab('Plan'), onDraftPhase: draftPhase, onAnalyze: analyze, onReport: () => setTab('Report') }

  return <AppContext.Provider value={app}>
    <WorkspaceChrome page={page} onNavigate={navigateWorkspace} backendUp={backendUp} executionMode={savedExecutionMode} apiKey={apiKey} onLock={lock} onSearch={() => setSearchOpen(true)} presenting={presenting} onTogglePresentation={() => setPresenting(value => !value)} canPresent={page === 'Assessments' && !!selected}>
      {busy && <div className="busy-bar" aria-hidden="true" />}
      {backendUp === false && <div className="offline-banner" role="status">Backend offline at <code>{API}</code>. Start the backend to resume your work.</div>}
      {principal?.role === 'viewer' && <div className="offline-banner" role="note">You are signed in as {principal.name} with a viewer key. You can read everything here; creating, approving and analyzing need an operator key.</div>}
      {notice && <div className={`notice workspace-notice ${message.kind}`} role={message.kind === 'error' ? 'alert' : 'status'} onMouseEnter={() => setNoticeHeld(true)} onMouseLeave={() => setNoticeHeld(false)} onFocus={() => setNoticeHeld(true)} onBlur={() => setNoticeHeld(false)}><span>{notice}</span><button aria-label="Dismiss notification" onClick={() => { setNotice(''); setNoticeHeld(false) }}><Icon name="close" /></button></div>}
      {(page !== 'Assessments' || !selected) && <div className="page-heading"><h1>{PAGE_DETAILS[page].title}</h1><p>{PAGE_DETAILS[page].description}</p></div>}
      {page === 'Assessments' && !selected && <section className="stats" aria-label="Workspace totals"><div><Icon name="target" /><b>{targets.length}</b><span>Authorized targets</span></div><div><Icon name="planner" /><b>{catalogTotal}</b><span>Assessments</span></div><div><Icon name="reporter" /><b>{reportedTotal ?? '—'}</b><span>Reports completed</span></div><div><Icon name="analyst" /><b>{settings.provider_ready ? 'AI' : 'Local'}</b><span>{settings.provider_ready ? 'Provider configured' : 'Deterministic analyzer'}</span></div></section>}

      <ErrorBoundary key={page}>
      {page === 'Scenarios' && <div className="settings-layout" id="workspace-content" tabIndex={-1}><ScenarioLibrary targets={targets} onNavigateTargets={() => navigateWorkspace('Targets')} onCreated={async id => { await refresh(); await openWorkspaceAssessment(id) }} /></div>}
      {page === 'Settings' && <div className="settings-layout two-up" id="workspace-content" tabIndex={-1}><ConfigurationPanel settings={settings} setSettings={value => { setSettings(value); setSshTest(null) }} savedProviderBaseUrl={savedProviderBaseUrl} sshTest={sshTest} onSave={saveSettings} onTestSsh={testSshConnection} /><TeamPanel /></div>}
      {page === 'Targets' && <div className="settings-layout targets-layout" id="workspace-content" tabIndex={-1}>
        <section className="target-inventory"><div className="panel-title"><div><span className="eyebrow">AUTHORIZED SCOPE</span><h2>Registered targets</h2></div><span className="tag">{targets.length} total</span></div>
          {!targets.length && <div className="empty"><Icon name="target" /><b>No targets registered yet</b><span>Add your first target using the form below, or import an engagement letter in Assessments.</span></div>}
          {targets.map(t => <article className="panel target-card" key={t.id}><div className="panel-title"><h3>{t.name}</h3><Icon name="target" /></div><code>{t.scope_domain_ip}</code><p><span className="muted">Authorized scopes</span><br />{(t.authorized_scopes || []).join(', ') || 'Primary host only'}</p><div className="target-badges"><span className="tag">{t.exploitation_authorized ? 'Verification authorized' : 'Assessment only'}</span>{t.aggressive_lab && <span className="tag">Lab mode</span>}</div><details className="target-rules"><summary>Scope rules<Icon name="chevron" /></summary><ScopePolicy value={t.engagement_policy || {}} readOnly /></details></article>)}
        </section><TargetPanel target={target} setTarget={setTarget} onAdd={addTarget} />
      </div>}
      </ErrorBoundary>
      {page === 'Assessments' && <div className="workspace">
        <button className="secondary workspace-switcher" aria-expanded={sidebarOpen} aria-controls="assessment-sidebar" onClick={() => setSidebarOpen(v => !v)}><Icon name="planner" /><span>{selected ? 'Switch or create an assessment' : 'Browse or create an assessment'}</span><Icon name="chevron" /></button>
        <aside id="assessment-sidebar" className={`assessment-sidebar${sidebarOpen ? ' sidebar-open' : ''}`}>
          <AssessmentsPanel assessments={assessments} targets={targets} selected={selected} onOpen={navigateAssessment} onDelete={deleteAssessment} onReset={resetWorkspace} canReset={!principal?.role || principal.role === 'admin'} />
          {catalogTotal > 30 && <div className="pagination"><button className="secondary" disabled={!catalogPage} onClick={() => setCatalogPage(p => p - 1)}>Previous</button><span>{catalogPage + 1} / {Math.ceil(catalogTotal / 30)}</span><button className="secondary" disabled={(catalogPage + 1) * 30 >= catalogTotal} onClick={() => setCatalogPage(p => p + 1)}>Next</button></div>}
          <NewAssessmentPanel targets={targets} brief={brief} briefFilename={briefFilename} mode={assessmentMode} setMode={setAssessmentMode} assessment={assessment} setAssessment={setAssessment} requirementFile={requirementFile} setRequirementFile={setRequirementFile} promptTargetIds={promptTargetIds} togglePromptTarget={togglePromptTarget} promptText={promptText} setPromptText={setPromptText} onCreateFromLetter={event => startAssessment(event, createAssessment)} onCreateFromPrompt={event => startAssessment(event, createFromPrompt)} onNavigateTargets={() => setPage('Targets')} />
        </aside>
        <section className="main-column" id="workspace-content" ref={assessmentView} tabIndex={-1} aria-label="Assessment workspace">
          {selected && <>
            <div className="view-head">
            <div className="assessment-heading panel"><div><div className="assessment-crumb"><button type="button" className="text-button all-assessments" onClick={closeAssessment}><Icon name="arrow" />All assessments</button><span className="muted">#{selected.id} · plan v{selected.plan_version}</span></div><h2>{selectedTarget?.name || 'Authorized assessment'}</h2><code className="assessment-address">{selectedTarget?.scope_domain_ip}</code><p title={selected.objective}>{selected.objective}</p></div><div className="assessment-meta"><span className={`status ${selected.status}`}>{selected.status.replaceAll('_', ' ')}</span><span className="muted">{PHASE_LABEL(currentPhase)}</span><span className="assessment-progress">{completedSteps.length}<small> / {enabledSteps.length} steps recorded</small></span><progress aria-label="Recorded command progress" value={completedSteps.length} max={enabledSteps.length || 1} /></div></div>
            <nav className="assessment-tabs" aria-label="Assessment sections">{ASSESSMENT_TABS.filter(name => name !== 'Campaign' || selectedTarget?.aggressive_lab).map(name => <button key={name} aria-current={tab === name ? 'page' : undefined} className={tab === name ? 'active' : 'secondary'} onClick={() => setTab(name)}><Icon name={{ Overview: 'activity', Plan: 'terminal', Workflow: 'layers', Campaign: 'exploiter', Findings: 'analyst', Activity: 'executor', Report: 'reporter' }[name]} />{name}{name === 'Findings' ? ` (${selected.finding_count || 0})` : ''}</button>)}</nav>
            {planDirty && <div className="notice" role="status">Unsaved plan changes{tab !== 'Plan' && <button className="secondary compact" onClick={savePlan} disabled={busy || !planEditable}>Save plan</button>}</div>}
            {runningStep !== null && <div className="run-banner" role="status"><Icon name="activity" />Step {runningStep + 1} {liveExec?.state || 'queued'} · {liveElapsed}s <button className="secondary compact" onClick={() => setTab('Plan')}>View output</button><button className="danger compact" onClick={cancelExecution} disabled={busy}>Cancel execution</button></div>}
            </div>
            <div className="view-body" key={`${selected.id}-${tab}`}><ErrorBoundary>
            {tab === 'Overview' && <PhasePipeline selected={selected} selectedTarget={selectedTarget} phases={phases} nextDraftable={nextDraftable} currentPhase={currentPhase} nextProposals={proposals} pickedCandidates={pickedCandidates} setPickedCandidates={setPickedCandidates} planEditable={planEditable} onDraftPhase={draftPhase} onPropose={proposeNextSteps} onDismissProposals={closeProposals} onAddPicked={addPickedCandidates} {...next} />}
            {tab === 'Plan' && <NextAction {...next} hideReview />}
            {tab === 'Plan' && <PlanEditor selected={selected} selectedTarget={selectedTarget} draftPlan={draftPlan} setDraftPlan={setDraftPlan} executionByStep={executionByStep} runningStep={runningStep} liveExec={liveExec} liveElapsed={liveElapsed} planLocked={planLocked} planEditable={planEditable} planDirty={planDirty} capabilities={capabilities} toolNames={toolNames} onSave={savePlan} onExecute={execute} onDelete={deleteStep} />}
            {tab === 'Report' && <AnalysisPanel selected={selected} currentPhase={currentPhase} phaseSteps={phaseSteps} phaseCompleted={phaseCompleted} planDirty={planDirty} canAnalyze={canAnalyze} canReport={canReport} reportUrl={reportUrl} onAnalyze={analyze} onReport={report} onDownloadReport={downloadReport} />}
            {tab === 'Workflow' && <WorkflowPanel key={selected.id} assessment={selected} onChanged={async () => { await reloadAssessment(selected.id); await refresh() }} onRetest={async id => { await refresh(); await openWorkspaceAssessment(id) }} onReviewPlan={() => setTab('Plan')} />}
            {tab === 'Campaign' && <CampaignPanel key={selected.id} assessmentId={selected.id} aggressive={!!selectedTarget?.aggressive_lab} onChanged={async () => { await reloadAssessment(selected.id); await refresh() }} />}
            {tab === 'Findings' && <FindingsPanel key={selected.id} assessment={selected} assessments={assessments} />}
            {tab === 'Activity' && <><CrewPanel crew={crew} activeAgent={activeAgent} feed={feed} onClearFeed={() => setFeed([])} /><AuditTrailPanel assessmentId={selected.id} executions={selected.executions} /></>}
            {tab === 'Report' && <ReportVersions assessmentId={selected.id} status={selected.status} revision={reportRevision} />}
            {(tab === 'Overview' || tab === 'Report') && <ObjectiveEvidence result={selected.objective_result} />}
            </ErrorBoundary></div>
          </>}
          {!selected && <div className="view-body"><WorkspaceWelcome onImport={showImport} onScenarios={() => navigateWorkspace('Scenarios')} onAddTarget={() => navigateWorkspace('Targets')} progress={{ targets: targets.length, assessments: catalogTotal, reported: reportedTotal }} />
          <div className="letter-container" ref={importView}><LetterPanel brief={brief} briefFilename={briefFilename} targets={targets} warnings={briefWarnings} onClear={clearBrief} onImport={importBrief} onRegisterTarget={registerBriefTarget} onSetup={() => startAssessment(null, setupFromBrief)} rules={<><p>Review the letter’s exclusions and dates before registering targets.</p><ScopePolicy value={reviewedPolicy} onChange={setReviewedPolicy} /></>} /></div></div>}
        </section>
      </div>}
    </WorkspaceChrome>
    {searchOpen && <CommandPalette assessments={assessments} targets={targets} onNavigate={navigateWorkspace} onAssessment={navigateAssessment} onClose={() => setSearchOpen(false)} />}
  </AppContext.Provider>
}
export default App
