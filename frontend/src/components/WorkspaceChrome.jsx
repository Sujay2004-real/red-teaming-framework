import { useEffect, useRef, useState } from 'react'
import { WORKSPACE_PAGES } from '../lib/workspace'
import Icon from './Icon'

export default function WorkspaceChrome({ page, onNavigate, backendUp, executionMode, apiKey,
  onLock, onSearch, presenting, onTogglePresentation, canPresent, children }) {
  const [menuOpen, setMenuOpen] = useState(false)
  const rail = useRef(null), menuButton = useRef(null)
  const navigate = name => { setMenuOpen(false); if (menuOpen) menuButton.current?.focus(); onNavigate(name) }
  useEffect(() => {
    if (!menuOpen) return
    rail.current?.querySelector('button[aria-current], button')?.focus()
    const close = () => { setMenuOpen(false); menuButton.current?.focus() }
    const escape = event => { if (event.key === 'Escape') { event.preventDefault(); close() } }
    const outside = event => { if (!rail.current?.contains(event.target) && !menuButton.current?.contains(event.target)) setMenuOpen(false) }
    document.addEventListener('keydown', escape)
    document.addEventListener('pointerdown', outside)
    return () => { document.removeEventListener('keydown', escape); document.removeEventListener('pointerdown', outside) }
  }, [menuOpen])
  const navItem = item => <button type="button" key={item.name} className={`rail-link${page === item.name ? ' active' : ''}`} aria-current={page === item.name ? 'page' : undefined} onClick={() => navigate(item.name)}><Icon name={item.icon} /><span>{item.name}</span>{item.name === 'Phone demo' && <small aria-hidden="true">LAB</small>}{page === item.name && <i aria-hidden="true" />}</button>
  return <main className={`app-shell${presenting ? ' is-presenting' : ''}`}>
    <a className="skip-link" href="#workspace-content">Skip to workspace</a>
    <aside className={`workspace-rail${menuOpen ? ' menu-open' : ''}`} id="workspace-navigation" aria-label="Workspace navigation" ref={rail}>
      <div className="rail-brand"><span className="brand-mark"><Icon name="mark" /></span><div><b>Red Team</b><span>Control Center</span></div></div>
      <div className="rail-workspace"><span className="workspace-dot" /><span>Operator workspace</span><Icon name="chevron" /></div>
      <nav aria-label="Workspace"><span className="rail-label">WORKSPACE</span>{WORKSPACE_PAGES.slice(0, -1).map(navItem)}<span className="rail-label demo-label">DEMONSTRATE</span>{navItem(WORKSPACE_PAGES[WORKSPACE_PAGES.length - 1])}</nav>
      <div className="rail-bottom"><div className="rail-engine"><span className="engine-symbol"><Icon name="server" /></span><div><small>EXECUTION ENGINE</small><b>{executionMode === 'kali_vm' ? 'Kali VM' : 'Local worker'}</b></div><span className="engine-dot" aria-hidden="true" /></div><p>{executionMode === 'kali_vm' ? 'Kali VM engine' : 'Local execution engine'}</p><div className="rail-version"><span>Evidence-led. Operator-driven.</span><b>v4.0</b></div></div>
    </aside>
    <div className="shell-main">
      <header className="workspace-header">
        <div className="header-location"><button type="button" className="secondary compact mobile-menu" aria-label="Toggle workspace navigation" aria-expanded={menuOpen} aria-controls="workspace-navigation" ref={menuButton} onClick={() => setMenuOpen(open => !open)}><Icon name={menuOpen ? 'close' : 'menu'} /></button><div className="breadcrumb"><span>Workspace</span><span className="breadcrumb-slash">/</span><b>{presenting ? 'Focus view' : page}</b></div></div>
        <div className="header-actions"><button type="button" className="secondary workspace-search" onClick={onSearch} aria-label="Search workspace (Ctrl+K)"><Icon name="search" /><span>Jump to…</span><kbd>Ctrl K</kbd></button><span className={`health ${backendUp === true ? 'connected' : backendUp === false ? 'disconnected' : 'checking'}`} role="status"><i />{backendUp === true ? 'Backend connected' : backendUp === false ? 'Backend offline' : 'Checking connection'}</span>{canPresent && <button type="button" className="secondary compact focus-toggle" aria-label={presenting ? 'Exit focus view' : 'Focus view'} aria-pressed={presenting} title="A distraction-free assessment view for presenting" onClick={onTogglePresentation}><Icon name={presenting ? 'collapse' : 'expand'} /><span>{presenting ? 'Exit focus view' : 'Focus view'}</span></button>}<button className="secondary compact lock-button" onClick={onLock} title={apiKey ? 'Lock this operator session' : 'Enter an operator key'}><Icon name="lock" /><span>Lock</span></button></div>
      </header>
      <div className="shell-content">{children}</div>
    </div>
  </main>
}
