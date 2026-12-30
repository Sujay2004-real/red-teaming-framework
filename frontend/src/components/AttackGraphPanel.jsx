import { useCallback, useEffect, useMemo, useState } from 'react'
import { ReactFlow, Background, Controls, Handle, Position, useReactFlow } from '@xyflow/react'
import {
  buildPathGraph, filterPaths, hasFilters, matchesSearch, originOf, pathOrigins,
  SEVERITY_LEVELS, VERIFICATION_STATES, verificationOf,
} from '../lib/attackGraph'
import '@xyflow/react/dist/style.css'
import './AttackGraphPanel.css'

// The attack-path graph. The backend decides which findings belong to the same
// path (modules/attack_paths.py) and this panel draws that derivation without
// inventing a relationship of its own; the layout and filtering rules live in
// lib/attackGraph.js, where they are tested without a DOM.
//
// Severity, verification and origin remove findings from the drawing. The text
// query does not: hiding nodes as you type hides the shape of the path you are
// looking at, so a search dims what it misses and leaves the graph in place.

const nodeTypes = { finding: FindingNode }

function FindingNode({ data, selected }) {
  const finding = data.finding
  const severity = finding.severity || 'Low'
  return <div
    className={`attack-node severity-${severity} ${data.role === 'hub' ? 'is-hub' : ''} ${selected || data.picked ? 'is-picked' : ''} ${data.match === false ? 'is-dimmed' : ''}`}
  >
    <Handle type="target" position={Position.Left} className="attack-handle" isConnectable={false} />
    <div className="attack-node-head">
      <span className="attack-node-severity">{severity}</span>
      <span className="attack-node-id">#{finding.id}</span>
    </div>
    <p className="attack-node-title">{finding.title}</p>
    <code className="attack-node-endpoint">{finding.endpoint || 'target as a whole'}</code>
    <div className="attack-node-foot">
      <span className="attack-node-score"><b>{finding.priority_score ?? 0}</b> priority</span>
      {finding.verification && <span className={`attack-node-verify ${finding.verification}`}>{finding.verification}</span>}
    </div>
    <Handle type="source" position={Position.Right} className="attack-handle" isConnectable={false} />
  </div>
}

// Zooming is a side effect of selection, not state: the viewport asks React
// Flow to frame the picked node, or the whole path when nothing is picked.
function ViewportFocus({ focusId, token, ready }) {
  const flow = useReactFlow()
  const frame = useMemo(() => (focusId
    ? { nodes: [{ id: focusId }], padding: 1.2, duration: 320, maxZoom: 1.25 }
    : { padding: 0.22, duration: 320 }), [focusId])

  useEffect(() => {
    if (ready) flow.fitView(frame)
  }, [flow, frame, ready, token])
  return null
}

const pathKeyOf = (path, index) => (path
  ? `${index}:${(path.origins || []).join('|')}:${path.total_priority ?? ''}:${path.nodes?.length ?? 0}`
  : '')

const pathLabel = (path, index) => (path?.origins?.[0] || `Path ${index + 1}`)

const emptyFilters = { severities: [], verification: '', origin: '', search: '' }

export default function AttackGraphPanel({ paths = [], onOpenFinding }) {
  const [filters, setFilters] = useState(emptyFilters)
  const [requestedIndex, setRequestedIndex] = useState(0)
  const [picked, setPicked] = useState(null)
  const [ready, setReady] = useState(false)

  const structuralFilters = useMemo(
    () => ({ severities: filters.severities, verification: filters.verification, origin: filters.origin }),
    [filters.severities, filters.verification, filters.origin])

  const visiblePaths = useMemo(() => filterPaths(paths, structuralFilters), [paths, structuralFilters])
  const origins = useMemo(() => pathOrigins(paths), [paths])
  const severityCounts = useMemo(() => countBy(paths, finding => finding.severity || 'Low'), [paths])
  const verificationCounts = useMemo(() => countBy(paths, verificationOf), [paths])

  // Deriving the selection from the current list instead of resetting it in an
  // effect: filters can empty, or shorten, the list under the operator.
  const activeIndex = requestedIndex < visiblePaths.length ? requestedIndex : 0
  const activePath = visiblePaths[activeIndex]
  const activeKey = pathKeyOf(activePath, activeIndex)
  const pickedId = picked?.pathKey === activeKey ? picked.id : null

  const graph = useMemo(() => buildPathGraph(activePath), [activePath])
  // A search reports its hits across everything still drawn, not just the
  // path in view - "2 matching" that ignores the rest of the graph misleads.
  const matchTotal = useMemo(() => (filters.search
    ? visiblePaths.reduce((sum, path) => sum + path.nodes.filter(finding => matchesSearch(finding, filters.search)).length, 0)
    : 0), [visiblePaths, filters.search])

  const nodes = useMemo(() => graph.nodes.map(node => ({
    ...node,
    data: {
      ...node.data,
      picked: node.data.finding.id === pickedId,
      match: filters.search ? matchesSearch(node.data.finding, filters.search) : true,
    },
  })), [graph.nodes, pickedId, filters.search])

  const pickedFinding = activePath?.nodes?.find(finding => finding.id === pickedId) || null
  const focusNodeId = pickedFinding ? graph.nodes.find(node => node.data.finding.id === pickedId)?.id : null
  // The viewport refits whenever the drawing itself changes, so a filter that
  // removes half a path does not leave the camera framing empty space.
  const viewToken = `${activeIndex}:${graph.nodes.length}:${graph.edges.length}`

  const totalFindings = useMemo(() => paths.reduce((sum, path) => sum + (path.node_count ?? path.nodes?.length ?? 0), 0), [paths])
  const shownFindings = useMemo(() => visiblePaths.reduce((sum, path) => sum + path.nodes.length, 0), [visiblePaths])

  const patchFilters = useCallback(patch => {
    setFilters(current => ({ ...current, ...patch }))
    setPicked(null)
  }, [])

  const toggleSeverity = useCallback(level => {
    setFilters(current => ({
      ...current,
      severities: current.severities.includes(level)
        ? current.severities.filter(value => value !== level)
        : [...current.severities, level],
    }))
    setPicked(null)
  }, [])

  const clearFilters = useCallback(() => {
    setFilters(emptyFilters)
    setPicked(null)
  }, [])

  const selectPath = useCallback(index => {
    setRequestedIndex(index)
    setPicked(null)
  }, [])

  const pick = useCallback((event, node) => {
    const finding = node.data.finding
    setPicked(current => (current?.pathKey === activeKey && current.id === finding.id
      ? null
      : { pathKey: activeKey, id: finding.id }))
  }, [activeKey])

  // Previous/next keep the detail strip usable from the keyboard and for the
  // operator stepping through a path in priority order.
  const stepFinding = useCallback(offset => {
    if (!activePath?.nodes?.length) return
    const index = activePath.nodes.findIndex(finding => finding.id === pickedId)
    const next = activePath.nodes[(index + offset + activePath.nodes.length) % activePath.nodes.length]
    setPicked({ pathKey: activeKey, id: next.id })
  }, [activePath, pickedId, activeKey])

  if (!paths.length) {
    return <section className="panel attack-graph-panel">
      <div className="panel-title">
        <div>
          <h2>Attack paths</h2>
          <p className="muted">Findings that share an origin, drawn as one graph.</p>
        </div>
      </div>
      <p className="attack-graph-empty">
        No correlated findings yet. A path appears once an analysis links two or more
        findings on the same endpoint — a lone finding stays a finding.
      </p>
    </section>
  }

  return <section className="panel attack-graph-panel">
    <div className="panel-title">
      <div>
        <h2>Attack paths</h2>
        <p className="muted">Findings the analyzer correlated onto one origin, ranked by summed priority.</p>
      </div>
      <span className="attack-graph-count">{paths.length} {paths.length === 1 ? 'path' : 'paths'}</span>
    </div>

    <div className="attack-filters">
      <div className="attack-filter-group" role="group" aria-label="Filter findings by severity">
        {SEVERITY_LEVELS.map(level => <button
          key={level}
          type="button"
          className={`attack-filter-chip severity-${level}`}
          aria-pressed={filters.severities.includes(level)}
          onClick={() => toggleSeverity(level)}
        >
          {level}<b>{severityCounts[level] || 0}</b>
        </button>)}
      </div>

      <label className="attack-filter-field">
        <span>Verification</span>
        <select value={filters.verification} onChange={event => patchFilters({ verification: event.target.value })}>
          <option value="">Any state</option>
          {VERIFICATION_STATES.map(state => <option key={state} value={state}>
            {state[0].toUpperCase() + state.slice(1)}{verificationCounts[state] ? ` (${verificationCounts[state]})` : ''}
          </option>)}
        </select>
      </label>

      <label className="attack-filter-field">
        <span>Endpoint</span>
        <select value={filters.origin} onChange={event => patchFilters({ origin: event.target.value })}>
          <option value="">All endpoints</option>
          {origins.map(origin => <option key={origin} value={origin}>{origin}</option>)}
        </select>
      </label>

      <label className="attack-filter-field attack-filter-search">
        <span>Find a finding</span>
        <input
          type="search"
          value={filters.search}
          maxLength={120}
          placeholder="Title, endpoint, tool or id"
          onChange={event => patchFilters({ search: event.target.value })}
        />
      </label>

      {hasFilters(filters) && <button type="button" className="secondary compact" onClick={clearFilters}>Clear filters</button>}
    </div>

    <p className="attack-filter-summary" role="status">
      {shownFindings === totalFindings
        ? `${plural(totalFindings, 'finding')} in ${plural(visiblePaths.length, 'path', 'paths')}`
        : `${shownFindings} of ${plural(totalFindings, 'finding')} · ${visiblePaths.length} of ${plural(paths.length, 'path', 'paths')}`}
      {filters.search ? ` · ${matchTotal} matching "${filters.search.trim()}"` : ''}
    </p>

    {!visiblePaths.length ? <div className="attack-graph-empty">
      <p>No findings match these filters. Widen the severity or verification selection, or pick another endpoint.</p>
      <button type="button" className="secondary compact" onClick={clearFilters}>Clear filters</button>
    </div> : <div className="attack-graph-layout">
      <ol className="attack-path-list" aria-label="Attack paths, highest priority first">
        {visiblePaths.map((path, index) => {
          const total = Number(path.total_priority) || 0
          const peak = visiblePaths[0] ? Number(visiblePaths[0].total_priority) || 0 : 0
          const share = peak ? Math.round((total / peak) * 100) : 0
          return <li key={`${path.origins?.join('|') || 'path'}-${index}`}>
            <button
              type="button"
              className={`attack-path-item ${index === activeIndex ? 'is-active' : ''}`}
              aria-pressed={index === activeIndex}
              onClick={() => selectPath(index)}
            >
              <span className="attack-path-name">{pathLabel(path, index)}</span>
              <span className="attack-path-meta">
                {path.nodes.length === path.node_count || !path.node_count
                  ? plural(path.nodes.length, 'finding')
                  : `${path.nodes.length} of ${path.node_count} findings`}
                {path.verified ? ` · ${plural(path.verified, 'verified')}` : ''}
              </span>
              <span className="attack-path-meter" aria-hidden="true"><i style={{ width: `${share}%` }} /></span>
              <span className="attack-path-total">{total}</span>
            </button>
          </li>
        })}
      </ol>

      <div className="attack-graph-stage">
        {activePath?.narrative && <p className="attack-graph-narrative">
          {activePath.narrative}
          {activePath.narrative_source && <span className="attack-graph-source">
            {activePath.narrative_source === 'ai-provider' ? 'AI narrative' : 'Deterministic narrative'}
          </span>}
        </p>}

        <div className="attack-graph" aria-label={`Graph of ${activePath?.nodes?.length ?? graph.nodes.length} correlated findings`}>
          <ReactFlow
            key={`${activeIndex}:${graph.nodes.length}`}
            nodes={nodes}
            edges={graph.edges}
            nodeTypes={nodeTypes}
            onNodeClick={pick}
            onInit={() => setReady(true)}
            fitView
            fitViewOptions={{ padding: 0.22 }}
            minZoom={0.35}
            maxZoom={1.6}
            nodesConnectable={false}
          >
            <Background gap={22} size={1.4} />
            <Controls showInteractive={false} />
            <ViewportFocus focusId={focusNodeId} token={viewToken} ready={ready} />
          </ReactFlow>
        </div>

        <div className="attack-graph-legend">
          <span><i className="attack-legend-swatch severity-Critical" />Critical</span>
          <span><i className="attack-legend-swatch severity-High" />High</span>
          <span><i className="attack-legend-swatch severity-Medium" />Medium</span>
          <span><i className="attack-legend-swatch severity-Low" />Low</span>
          <span><i className="attack-legend-line solid" />same endpoint</span>
          <span><i className="attack-legend-line dashed" />correlated</span>
        </div>

        <p className="attack-graph-caveat">
          Shared origin is correlation, not a demonstrated sequence of compromise.
        </p>

        {pickedFinding && <div className="attack-node-detail" role="status">
          <div className="attack-node-detail-head">
            <span className={`severity-pill severity-${pickedFinding.severity || 'Low'}`}>{pickedFinding.severity || 'Low'}</span>
            <b>#{pickedFinding.id} {pickedFinding.title}</b>
          </div>
          <code>{pickedFinding.endpoint || 'target as a whole'}</code>
          <p className="muted">
            {pickedFinding.verification ? `Verification: ${pickedFinding.verification}` : 'No verification recorded'}
            {pickedFinding.source_tools?.length ? ` · ${pickedFinding.source_tools.join(', ')}` : ''}
            {` · priority ${pickedFinding.priority_score ?? 0}`}
          </p>
          <div className="attack-node-detail-actions">
            <button type="button" className="secondary compact" onClick={() => stepFinding(-1)}>Previous finding</button>
            <button type="button" className="secondary compact" onClick={() => stepFinding(1)}>Next finding</button>
            <button
              type="button"
              className="secondary compact"
              onClick={() => patchFilters({ origin: originOf(pickedFinding), severities: [], verification: '' })}
            >
              Only this endpoint
            </button>
            {onOpenFinding && <button type="button" className="secondary compact" onClick={() => onOpenFinding(pickedFinding)}>
              Open in findings
            </button>}
          </div>
        </div>}

        {!!activePath?.nodes?.length && <details className="attack-graph-list">
          <summary>Findings in this path ({activePath.nodes.length})</summary>
          <ol>
            {activePath.nodes.map(finding => <li key={finding.id}>
              <button
                type="button"
                className="attack-graph-list-link"
                onClick={() => setPicked({ pathKey: activeKey, id: finding.id })}
              >
                <span className={`severity-pill severity-${finding.severity || 'Low'}`}>{finding.severity || 'Low'}</span>
                <span>#{finding.id} {finding.title}</span>
              </button>
              <code>{finding.endpoint || 'target as a whole'}</code>
            </li>)}
          </ol>
        </details>}
      </div>
    </div>}
  </section>
}

function countBy(paths, keyOf) {
  const counts = {}
  paths.forEach(path => (path.nodes || []).forEach(finding => {
    const key = keyOf(finding)
    counts[key] = (counts[key] || 0) + 1
  }))
  return counts
}

const plural = (count, singular, pluralForm = `${singular}s`) => `${count} ${count === 1 ? singular : pluralForm}`
