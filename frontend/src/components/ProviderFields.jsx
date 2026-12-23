import { useState } from 'react'
import { useApp } from '../lib/AppContext'
import { PROVIDER_PRESETS, normalizeProviderUrl, providerSelection } from '../lib/providerPresets'

export default function ProviderFields({ settings, setSettings, savedProviderBaseUrl = '' }) {
  const { request } = useApp()
  const [probe, setProbe] = useState(null)
  const [testing, setTesting] = useState(false)
  const selection = providerSelection(settings)
  // A verdict only describes the exact values it tested; editing any of them
  // hides it so a stale "connected" can never sit next to a different key.
  const signature = JSON.stringify([settings.api_base_url, settings.model_name, settings.gemini_api_key])
  const verdict = probe && probe.signature === signature ? probe : null
  const preset = PROVIDER_PRESETS.find(item => item.id === selection)
  const storedKeyMatches = settings.gemini_configured && normalizeProviderUrl(settings.api_base_url) === normalizeProviderUrl(savedProviderBaseUrl)
  const changeEndpoint = value => setSettings(current => ({
    ...current,
    provider_preset: 'custom',
    api_base_url: value,
    gemini_api_key: normalizeProviderUrl(value) === normalizeProviderUrl(current.api_base_url) ? current.gemini_api_key : '',
  }))
  const changeField = (field, value) => setSettings(current => ({
    ...current, provider_preset: preset ? undefined : 'custom', [field]: value,
  }))
  const chooseProvider = id => setSettings(current => {
    if (id === 'custom') return { ...current, provider_preset: 'custom' }
    const next = PROVIDER_PRESETS.find(item => item.id === id)
    const baseUrl = next?.baseUrl || ''
    return {
      ...current,
      provider_preset: id === 'local' ? 'local' : undefined,
      api_base_url: baseUrl,
      model_name: next?.model || '',
      gemini_api_key: next && normalizeProviderUrl(baseUrl) === normalizeProviderUrl(current.api_base_url) ? current.gemini_api_key : '',
    }
  })

  const canTest = !!(settings.api_base_url?.trim() && settings.model_name?.trim() && (settings.gemini_api_key || storedKeyMatches))
  const testConnection = async () => {
    const tested = signature
    setTesting(true)
    try {
      const result = await request('/settings/provider-test', { method: 'POST', body: JSON.stringify({
        gemini_api_key: settings.gemini_api_key || '', api_base_url: settings.api_base_url || '', model_name: settings.model_name || '' }) })
      setProbe({ signature: tested, ok: !!result.ok, message: result.message, latency: result.latency_ms })
    } catch (error) {
      setProbe({ signature: tested, ok: false, message: error.message || 'The test could not be run.' })
    } finally { setTesting(false) }
  }

  return <fieldset className="provider-fields config-section">
    <legend>AI provider</legend>
    <label htmlFor="provider-preset">Provider</label>
    <select id="provider-preset" value={selection} onChange={e => chooseProvider(e.target.value)}>
      <option value="local">Local only (no API key)</option>
      {PROVIDER_PRESETS.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
      <option value="custom">Custom / OpenAI-compatible</option>
    </select>
    {selection === 'local' ? <p className="provider-hint">The built-in planner and analyzer run locally. Saving this option disconnects the AI provider and removes its stored key.</p> : <>
      {preset && <div className="provider-hint provider-key-link">
        <span>{preset.help}</span>
        <a href={preset.keyUrl} target="_blank" rel="noopener noreferrer">Get an API key <span aria-hidden="true">↗</span></a>
      </div>}
      <div className="provider-grid">
        <div className="provider-field">
          <label htmlFor="provider-api-key">API key</label>
          <input id="provider-api-key" type="password" autoComplete="off" spellCheck={false} maxLength={10000}
            required={!!preset && !storedKeyMatches} aria-describedby="provider-key-help"
            placeholder={storedKeyMatches ? 'Configured ••••••••' : 'Paste your API key'}
            value={settings.gemini_api_key || ''} onChange={e => changeField('gemini_api_key', e.target.value.trim())} />
          <small id="provider-key-help">{storedKeyMatches ? 'Leave blank to keep the stored key.' : settings.gemini_configured ? 'Enter a key for this endpoint. The previous provider’s key will be removed when you save.' : 'Encrypted before storage and never returned by the API.'}</small>
        </div>
        <div className="provider-field">
          <label htmlFor="provider-model">Model name</label>
          <input id="provider-model" placeholder="your-model-name" maxLength={255} required={!!preset}
            value={settings.model_name || ''} onChange={e => changeField('model_name', e.target.value)} />
          <small>{preset ? 'Pre-filled. You can use any model your account offers.' : 'Enter the model ID provided by your service.'}</small>
        </div>
      </div>
      <div className="provider-test">
        <button type="button" className="secondary" disabled={!canTest || testing} onClick={testConnection}>{testing ? 'Testing…' : 'Test connection'}</button>
        <span className={verdict ? (verdict.ok ? 'test-result good' : 'test-result bad') : 'test-result'} role="status" aria-live="polite">
          {verdict ? `${verdict.ok ? '✓' : '✗'} ${verdict.message}${verdict.ok && verdict.latency ? ` (${verdict.latency} ms)` : ''}` : canTest ? 'Not tested yet. Test before saving to confirm the key works.' : 'Enter a key and model to enable testing.'}
        </span>
      </div>
      <details className="provider-endpoint" open={!preset}>
        <summary>Endpoint settings{preset && <span>Filled in automatically</span>}</summary>
        <label htmlFor="provider-base-url">Base URL</label>
        <input id="provider-base-url" type="url" maxLength={2000} placeholder="https://your-provider.example/v1"
          value={settings.api_base_url || ''} onChange={e => changeEndpoint(e.target.value)} />
        <small>Use an OpenAI-compatible base URL. Changing the endpoint requires its own API key.</small>
      </details>
    </>}
  </fieldset>
}
