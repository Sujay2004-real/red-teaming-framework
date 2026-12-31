import { useId } from 'react'

// Sections that share one place on screen. Every panel stays mounted and is
// only hidden, so switching never discards what was typed into a form.
export default function Tabs({ label, tabs, active, onChange }) {
  const id = useId()
  const move = event => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key]
    if (!step) return
    event.preventDefault()
    const next = (active + step + tabs.length) % tabs.length
    onChange(next)
    event.currentTarget.children[next].focus()
  }
  return <>
    <div className="section-tabs" role="tablist" aria-label={label} onKeyDown={move}>{tabs.map((tab, index) => <button type="button" role="tab" key={tab.name} id={`${id}-tab-${index}`} aria-controls={`${id}-panel-${index}`} aria-selected={index === active} tabIndex={index === active ? 0 : -1} onClick={() => onChange(index)}>{tab.name}</button>)}</div>
    {tabs.map((tab, index) => <div className="section-panel" role="tabpanel" key={tab.name} id={`${id}-panel-${index}`} aria-labelledby={`${id}-tab-${index}`} data-tab={index} hidden={index !== active}>{tab.content}</div>)}
  </>
}
