import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { WORKSPACE_PAGES } from '../lib/workspace'
import Icon from './Icon'

export default function CommandPalette({ assessments, targets, onNavigate, onAssessment, onClose }) {
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const dialog = useRef(null), input = useRef(null)
  const items = useMemo(() => {
    const names = new Map(targets.map(target => [target.id, target.name]))
    return [...WORKSPACE_PAGES.map(item => ({ ...item, id: `page-${item.name}`, kind: 'Page' })),
      ...assessments.map(item => ({ id: `assessment-${item.id}`, assessmentId: item.id,
        name: `#${item.id} · ${names.get(item.target_id) || 'Assessment'}`, icon: 'planner',
        hint: item.objective || 'Open assessment', keywords: item.status.replaceAll('_', ' '), kind: 'Assessment' }))]
  }, [assessments, targets])
  const results = useMemo(() => items.filter(item => `${item.name} ${item.hint} ${item.keywords}`.toLowerCase().includes(query.trim().toLowerCase())), [items, query])
  const choose = item => {
    if (!item) return
    onClose()
    if (item.assessmentId) onAssessment(item.assessmentId)
    else onNavigate(item.name)
  }
  useEffect(() => {
    const previous = document.activeElement
    input.current?.focus()
    return () => { if (previous?.isConnected) previous.focus() }
  }, [])
  useEffect(() => { dialog.current?.querySelector(`[data-result="${active}"]`)?.scrollIntoView({ block: 'nearest' }) }, [active])
  const keyboard = event => {
    if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); onClose() }
    if (event.target === input.current && ['ArrowDown', 'ArrowUp'].includes(event.key)) {
      event.preventDefault()
      setActive(index => results.length ? (index + (event.key === 'ArrowDown' ? 1 : -1) + results.length) % results.length : 0)
    }
    if (event.target === input.current && event.key === 'Enter') { event.preventDefault(); choose(results[active]) }
    if (event.key === 'Tab') {
      const controls = [...dialog.current.querySelectorAll('input, button:not(:disabled)')].filter(control => control.tabIndex >= 0)
      const first = controls[0], last = controls[controls.length - 1]
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus() }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus() }
    }
  }
  return createPortal(<div className="palette-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) onClose() }}>
    <section className="command-palette" role="dialog" aria-modal="true" aria-label="Search workspace" ref={dialog} onKeyDown={keyboard}>
      <div className="palette-search"><Icon name="search" /><input ref={input} type="search" role="combobox" aria-label="Find a page or assessment" aria-expanded="true" aria-autocomplete="list" aria-controls="workspace-search-results" aria-activedescendant={results.length ? `workspace-result-${active}` : undefined} aria-describedby="workspace-search-help" autoComplete="off" placeholder="Where would you like to go?" value={query} onChange={event => { setQuery(event.target.value); setActive(0) }} /><button type="button" className="secondary compact" aria-label="Close workspace search" onClick={onClose}><Icon name="close" /></button></div>
      <div className="palette-results"><span className="rail-label">PAGES & LOADED ASSESSMENTS</span><div id="workspace-search-results" role="listbox" aria-label="Matching destinations">{results.map((item, index) => <button type="button" role="option" aria-selected={index === active} tabIndex={-1} id={`workspace-result-${index}`} className={`palette-result${index === active ? ' active' : ''}`} data-result={index} key={item.id} onClick={() => choose(item)}><span className="palette-icon"><Icon name={item.icon} /></span><span><b>{item.name}</b><small>{item.hint}</small></span><span className="palette-kind">{item.kind}</span><Icon name="arrow" /></button>)}</div>{!results.length && <div className="palette-empty" role="status"><Icon name="search" /><b>No matches for “{query}”</b><p>Try a page name, target, or assessment objective.</p></div>}</div>
      <p className="sr-only" id="workspace-search-help">Use the up and down arrow keys to choose a destination and Enter to open it. Escape closes search.</p>
      <div className="palette-footer"><span><kbd>↑</kbd><kbd>↓</kbd> Navigate</span><span><kbd>↵</kbd> Open</span><span><kbd>Esc</kbd> Close</span></div>
    </section>
  </div>, document.body)
}
