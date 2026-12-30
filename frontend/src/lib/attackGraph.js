// The pure half of the attack-path graph: how a derived path becomes nodes and
// edges. Kept out of the component so the layout rules can be tested without a
// DOM, and so the component file exports only a component (fast refresh).

const NODE_WIDTH = 252
const COLUMN_GAP = 324
const ROW_GAP = 132

// Findings the per-tool parsers record when the output names no location.
// They describe the target as a whole, so they belong to one bucket rather
// than each becoming an origin of its own.
const NON_LOCATIONAL_ENDPOINTS = new Set([
  'HTTP response headers', 'HTTP response', 'TLS endpoint',
  'Version fingerprint', 'ZAP passive crawl',
])

/**
 * Normalise an endpoint to the host:port it lives on.
 *
 * This deliberately mirrors origin_key() in backend/modules/attack_paths.py:
 * the derived path was grouped with that rule, so drawing it with a different
 * one would split an origin the backend considered whole ('http://host:3000/x'
 * and 'host:3000/tcp' are the same place). If the backend rule changes, this
 * has to change with it.
 */
export function originOf(finding) {
  const endpoint = (finding?.endpoint || '').trim()
  if (!endpoint || NON_LOCATIONAL_ENDPOINTS.has(endpoint)) return 'target as a whole'
  const bare = endpoint
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .split('/tcp')[0].split('/udp')[0].split('/')[0]
  return bare.toLowerCase().replace(/\.$/, '') || endpoint.toLowerCase()
}

const priorityOf = finding => Number(finding?.priority_score) || 0

/**
 * Turn one derived path into React Flow nodes and edges.
 *
 * The backend decides membership; this decides placement. Findings are grouped
 * by the endpoint they were observed on, because shared origin is the edge the
 * backend can prove. Each group's highest-priority finding becomes the hub, so
 * one origin reads as one place with one loudest problem. Where a path spans
 * several origins the hubs are linked with a dashed "correlated" edge: the path
 * is one connected component, but which shared parameter joined those origins
 * is not in the payload, so the drawing must not claim it.
 */
export function buildPathGraph(path) {
  const findings = Array.isArray(path?.nodes) ? path.nodes : []
  if (!findings.length) return { nodes: [], edges: [] }

  const groups = new Map()
  findings.forEach(finding => {
    const key = originOf(finding)
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(finding)
  })

  // Columns run left to right, the loudest origin first, so the eye meets the
  // part of the path that carries the most priority.
  const ordered = [...groups.entries()]
    .map(([origin, members]) => ({ origin, members: [...members].sort((a, b) => priorityOf(b) - priorityOf(a)) }))
    .sort((a, b) => priorityOf(b.members[0]) - priorityOf(a.members[0]))

  const nodes = []
  const edges = []
  const hubs = []

  ordered.forEach((group, column) => {
    const x = column * COLUMN_GAP
    const offset = ((group.members.length - 1) * ROW_GAP) / 2
    const ids = group.members.map((finding, row) => {
      const id = `n-${column}-${row}`
      nodes.push({
        id,
        type: 'finding',
        position: { x, y: row * ROW_GAP - offset },
        data: { finding, role: row === 0 ? 'hub' : 'spoke' },
        width: NODE_WIDTH,
      })
      return id
    })
    hubs.push(ids[0])
    ids.slice(1).forEach(id => edges.push({
      id: `e-origin-${id}`,
      source: ids[0],
      target: id,
      type: 'smoothstep',
      className: 'attack-edge attack-edge-origin',
      label: 'same endpoint',
    }))
  })

  for (let index = 1; index < hubs.length; index += 1) {
    edges.push({
      id: `e-link-${index}`,
      source: hubs[index - 1],
      target: hubs[index],
      type: 'smoothstep',
      className: 'attack-edge attack-edge-correlated',
      label: 'correlated',
    })
  }

  return { nodes, edges }
}

// ---------------------------------------------------------------------------
// Filtering
//
// Severity, verification state and origin remove findings from the drawing;
// the text query does not. Removing on a typed query hides the shape of the
// path you are looking at, so a search dims what it does not match and leaves
// the graph where it was - the operator can see a hit in its context.

export const SEVERITY_LEVELS = ['Critical', 'High', 'Medium', 'Low']

// The verification column stores '' for "never attempted", so the filter needs
// a name for that state rather than offering an empty option.
export const VERIFICATION_STATES = ['verified', 'attempted', 'refuted', 'unverified']

export const verificationOf = finding => finding?.verification || 'unverified'

export function matchesFilters(finding, filters = {}) {
  const { severities = [], verification = '', origin = '' } = filters
  if (severities.length && !severities.includes(finding?.severity || 'Low')) return false
  if (verification && verificationOf(finding) !== verification) return false
  if (origin && originOf(finding) !== origin) return false
  return true
}

/**
 * Apply the structural filters to every path.
 *
 * A path whose findings are all filtered out is dropped rather than drawn
 * empty - an empty panel in the rail is a dead end. `node_count` keeps the
 * derived total so the rail can say "2 of 5 findings" instead of quietly
 * pretending the path got smaller.
 */
export function filterPaths(paths = [], filters = {}) {
  return paths
    .map(path => ({
      ...path,
      nodes: (path.nodes || []).filter(finding => matchesFilters(finding, filters)),
    }))
    .filter(path => path.nodes.length)
    .map(path => ({ ...path, visible_count: path.nodes.length }))
}

/** Every origin the graph can be filtered to, alphabetically. */
export function pathOrigins(paths = []) {
  const origins = new Set()
  paths.forEach(path => (path.nodes || []).forEach(finding => origins.add(originOf(finding))))
  return [...origins].sort()
}

export function matchesSearch(finding, query) {
  const needle = (query || '').trim().toLowerCase()
  if (!needle) return true
  return [finding?.title, finding?.endpoint, finding?.id, ...(finding?.source_tools || [])]
    .some(value => String(value ?? '').toLowerCase().includes(needle))
}

export const hasFilters = filters => !!(
  filters?.severities?.length || filters?.verification || filters?.origin || filters?.search?.trim())
