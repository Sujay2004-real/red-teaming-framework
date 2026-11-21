import { useEffect, useRef, useState } from 'react'
import { useApp } from '../lib/AppContext'
import { PHONE_LAB_COMMAND, PHONE_LAB_DOWNLOAD, PHONE_PATCH_COMMAND, phoneDemoAddress, phoneDemoPayload } from '../lib/phoneDemo'
import CopyBlock from './CopyBlock'
import Icon from './Icon'

const STAGES = ['Prepare the phone', 'Set the endpoint', 'Review the demo']
const PHASE_NAMES = { recon: 'Reach the app', exploitation: 'Verify the flaw', post_exploitation: 'Prove bounded impact' }

export default function PhoneDemo({ targets, executionMode, onTargetsChanged, onCreated, confirmCreate }) {
  const { request, busy, pushFeed } = useApp()
  const [stage, setStage] = useState(0)
  const [address, setAddress] = useState('')
  const [prepared, setPrepared] = useState(null)
  const [working, setWorking] = useState(false)
  const [error, setError] = useState('')
  const operation = useRef(null)
  useEffect(() => () => operation.current?.abort(), [])

  const prepare = async event => {
    event.preventDefault()
    if (operation.current || busy) return
    let resolved
    try { resolved = phoneDemoAddress(address) } catch (e) { setError(e.message); return }
    const controller = new AbortController()
    operation.current = controller
    setWorking(true); setError(''); setPrepared(null)
    try {
      const existing = targets.find(target => target.scope_domain_ip === resolved.scope)
      const target = existing || await request('/targets/', {
        method: 'POST', signal: controller.signal,
        body: JSON.stringify({ name: 'Pocket Lab · my phone', scope_domain_ip: resolved.scope,
          authorized_scopes: [resolved.scope], criticality: 30, exploitation_authorized: true, aggressive_lab: false,
          engagement_policy: { max_executions: 12, max_rate: 10,
            review_notes: 'Owner-operated phone demo. Only the synthetic /products application endpoint is in scope. SQL injection verification and database banner evidence.' } }),
      })
      if (!target.exploitation_authorized) throw new Error('This lab endpoint is already registered for assessment only. Start Pocket Lab on a different port and enter its new URL to create a verification-enabled demo target.')
      const payload = phoneDemoPayload(target.id, resolved.endpoint)
      const preview = await request('/framework/preview', { method: 'POST', body: JSON.stringify(payload), signal: controller.signal })
      if (controller.signal.aborted) return
      await onTargetsChanged()
      if (controller.signal.aborted) return
      setPrepared({ payload, preview, resolved, target })
      setStage(2)
    } catch (e) { if (!controller.signal.aborted) setError(e.message) }
    finally {
      operation.current = null
      if (!controller.signal.aborted) setWorking(false)
    }
  }

  const create = async () => {
    if (!prepared || operation.current || busy || (confirmCreate && !confirmCreate())) return
    const controller = new AbortController()
    operation.current = controller
    setWorking(true); setError('')
    try {
      const result = await request('/framework/assessments', { method: 'POST', body: JSON.stringify(prepared.payload), signal: controller.signal })
      if (controller.signal.aborted) return
      pushFeed('Phone demo campaign created. The three commands are ready for individual review and approval.', 'ok')
      await onCreated(result.id)
    } catch (e) { if (!controller.signal.aborted) setError(e.message) }
    finally {
      operation.current = null
      if (!controller.signal.aborted) setWorking(false)
    }
  }

  return <div className="phone-demo">
    <section className="demo-hero">
      <div><span className="eyebrow"><span className="accent-dot" />DEMO STUDIO</span><h2>Your phone.<br /><em>A live proof.</em></h2><p>Run an app exploit remotely from your laptop. Follow the requests on your phone, show the evidence, and repeat the test after the fix.</p><div className="hero-chips"><span><Icon name="phone" />Android + Termux</span><span><Icon name="exploiter" />Verified SQL injection</span><span><Icon name="reporter" />Evidence → report</span></div></div>
      <div className="device-route" aria-label="Demo architecture: laptop scanner connects to the phone-hosted demo app"><div className="route-device laptop"><Icon name="target" /><b>Your laptop</b><small>Framework + scanner</small></div><div className="route-connection"><span /><Icon name="arrow" /><small>HTTP / local network</small></div><div className="route-device phone"><Icon name="phone" /><b>Your phone</b><small>Pocket Lab app</small></div><span className="route-caption">Live execution starts after your approval</span></div>
    </section>
    <div className="demo-layout">
      <section className="panel demo-wizard" aria-label="Phone demo setup">
        <ol className="demo-stepper">{STAGES.map((name, index) => <li key={name} className={index === stage ? 'current' : index < stage ? 'done' : ''}><button type="button" disabled={working || index > stage} aria-current={index === stage ? 'step' : undefined} onClick={() => { setStage(index); setError('') }}><span>{index < stage ? <Icon name="check" /> : `0${index + 1}`}</span><b>{name}</b></button></li>)}</ol>
        {stage === 0 && <div className="wizard-body">
          <span className="eyebrow">01 / PHONE SETUP</span><h3>Put a tiny lab on your phone.</h3><p className="muted">Install <a href="https://f-droid.org/packages/com.termux/" target="_blank" rel="noreferrer">Termux</a>, download this Python file, and transfer it to the phone’s Downloads folder. It uses only Python’s standard library.</p>
          <a className="button-link" href={PHONE_LAB_DOWNLOAD} download="phone-lab.py"><Icon name="download" />Download Pocket Lab<small>.py · no extra dependencies</small></a>
          <p className="field-label">Run these commands in Termux</p><CopyBlock text={PHONE_LAB_COMMAND} label="Copy phone setup commands" />
          <p className="helper-note"><Icon name="info" /><span>Allow Termux storage access when prompted and keep it in the foreground. Open <code>http://127.0.0.1:8765</code> on the phone to see the app.</span></p>
          <div className="wizard-actions"><span className="muted">Next: connect from the laptop</span><button onClick={() => setStage(1)}>The lab is running<Icon name="arrow" /></button></div>
        </div>}
        {stage === 1 && <form className="wizard-body" onSubmit={prepare}>
          <span className="eyebrow">02 / CONNECTION</span><h3>Point the framework at the app.</h3><p className="muted">Connect the phone and scanner to the same Wi-Fi or your own hotspot. Find the phone’s IP in its Wi-Fi network details.</p>
          <div className="field-group"><label htmlFor="phone-app-url">Phone app URL</label><input id="phone-app-url" type="url" required maxLength={1000} autoComplete="off" inputMode="url" placeholder="http://192.168.1.42:8765" value={address} disabled={working || busy} aria-describedby="phone-url-help" onChange={event => { setAddress(event.target.value); setPrepared(null); setError('') }} /><small id="phone-url-help">The demo scopes only <code>/products?id=1</code> on this app. The first approved command checks reachability.</small></div>
          <div className="engine-note"><Icon name="terminal" /><div><b>{executionMode === 'kali_vm' ? 'Kali VM scanner' : 'Local worker / scanner'}</b><p>Use an address reachable from this engine. A phone’s Wi-Fi IP works for native, Docker, and Kali when they share a reachable network.</p></div></div>
          <details className="help-details"><summary><Icon name="cable" />Using a USB cable?<Icon name="chevron" /></summary><p>For a native laptop scanner, enable USB debugging, accept your laptop’s pairing prompt, and forward the lab’s port:</p><CopyBlock text="adb devices\nadb forward tcp:8765 tcp:8765" label="Copy USB forwarding commands" /><p>Then enter <code>http://127.0.0.1:8765</code>. Docker and remote Kali workers need an address reachable from their own environment; use the Wi-Fi route for those setups.</p></details>
          <div className="wizard-actions"><button type="button" className="secondary" onClick={() => { setStage(0); setError('') }} disabled={working}>Back</button><button disabled={working || busy || !address.trim()}>{working ? 'Preparing your plan…' : 'Review demo plan'}<Icon name="arrow" /></button></div>
        </form>}
        {stage === 2 && prepared && <div className="wizard-body">
          <span className="eyebrow">03 / PLAN REVIEW</span><h3>Three steps. Evidence at each one.</h3><p className="muted">A fixed scenario verifies the query parameter, then collects the database version only if the injection is independently confirmed.</p>
          <div className="demo-scope"><Icon name="shield" /><div><small>DEMO APPLICATION ENDPOINT</small><code>{prepared.resolved.endpoint}</code><span>Verification enabled · {prepared.target.engagement_policy?.max_executions ?? 100}-attempt budget</span></div></div>
          {prepared.preview.tools && <div className="tool-checks" aria-label="Scanner tool availability">{Object.entries(prepared.preview.tools).map(([tool, status]) => <span key={tool} className={status === 'available' ? 'available' : 'unavailable'}><Icon name={status === 'available' ? 'check' : 'info'} /><b>{tool}</b>{status.replaceAll('_', ' ')}</span>)}</div>}
          <ol className="demo-command-list">{prepared.preview.plan.map((item, index) => <li key={item.scenario_node || index}><div><span className="step-number">{index + 1}</span><b>{PHASE_NAMES[item.phase] || item.phase}</b><span className="tag">{item.tool}</span></div><code>{item.command}</code><p>{item.reason}</p></li>)}</ol>
          <p className="helper-note"><Icon name="info" /><span>Creating the campaign saves the plan. Open Plan to approve each command, then use Overview to analyze the phase.</span></p>
          <div className="wizard-actions"><button className="secondary" disabled={working} onClick={() => { setStage(1); setPrepared(null); setError('') }}>Edit endpoint</button><button disabled={working || busy} onClick={create}>{working ? 'Creating campaign…' : 'Create phone demo'}<Icon name="arrow" /></button></div>
        </div>}
        {error && <p className="inline-error wizard-error" role="alert">{error}</p>}
      </section>
      <aside className="demo-companion">
        <section className="panel demo-rundown"><span className="eyebrow">YOUR PRESENTATION</span><h3>A demo with a clear story.</h3><ol><li><span>01</span><div><b>Discover</b><p>Capture the phone app’s HTTP response.</p></div></li><li><span>02</span><div><b>Verify</b><p>Show the scanner’s SQL-injection proof and its evidence receipt.</p></div></li><li><span>03</span><div><b>Explain the impact</b><p>Collect the database version from the verified injection point.</p></div></li><li><span>04</span><div><b>Fix & retest</b><p>Restart in patched mode, create a retest in Workflow, and compare outcomes.</p></div></li></ol></section>
        <details className="panel help-details"><summary><Icon name="target" /><b>Control the phone’s screen</b><Icon name="chevron" /></summary><p>Use scrcpy over an explicitly paired USB connection to display and control Android from the laptop during the demo.</p><CopyBlock text="winget install --exact Genymobile.scrcpy\nadb devices\nscrcpy" label="Copy screen mirroring commands" /><small>Enable USB debugging and accept the laptop on the phone first. Screen control comes from this paired connection; the framework’s exploit proof comes from the app test.</small></details>
        <details className="panel help-details"><summary><Icon name="refresh" /><b>Patch & clean up</b><Icon name="chevron" /></summary><p>Stop the lab with Ctrl+C, then run the patched variant:</p><CopyBlock text={PHONE_PATCH_COMMAND} label="Copy patched lab command" /><p>After the retest, stop the app, remove any USB forward with <code>adb forward --remove tcp:8765</code>, and record cleanup in Workflow. The lab’s records and request log clear when it stops.</p></details>
        <div className="demo-footnote"><Icon name="phone" /><p>The demonstrated access is to the demo application and its synthetic database. The UI reports the actual scanner outcomes.</p></div>
      </aside>
    </div>
  </div>
}
