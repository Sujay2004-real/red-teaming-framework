import { useState } from 'react'
import Icon from './Icon'

export default function CopyBlock({ text, label = 'Copy instructions', title = 'Terminal' }) {
  const [message, setMessage] = useState('')
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setMessage('Copied to clipboard') }
    catch { setMessage('Select the instructions below and copy them manually.') }
  }
  return <div className="copy-block">
    <div className="copy-block-bar"><span><Icon name="terminal" />{title}</span><button type="button" className="secondary compact" onClick={copy} aria-label={label}><Icon name={message === 'Copied to clipboard' ? 'check' : 'copy'} />Copy</button></div>
    <pre tabIndex={0}>{text}</pre>
    {message && <small className="copy-feedback" role="status">{message}</small>}
  </div>
}
