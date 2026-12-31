import { WORKSPACE_PAGES } from './workspace'

// The view lives in the URL hash, so reload, Back and a bookmark all return to
// the same assessment and tab. It holds no secrets: only a page name or an id.
export const ASSESSMENT_TABS = ['Overview', 'Plan', 'Workflow', 'Campaign', 'Findings', 'Activity', 'Report']
const slug = name => name.toLowerCase().replaceAll(' ', '-')

export const formatRoute = ({ page, assessmentId, tab }) => page === 'Assessments' && assessmentId
  ? `#/assessments/${assessmentId}/${slug(tab)}` : `#/${slug(page)}`

// Returns null for anything that is not a route, such as the skip link's hash.
export const parseRoute = hash => {
  const [, first, id, second] = hash.split('/')
  const page = hash.startsWith('#/') && WORKSPACE_PAGES.find(item => slug(item.name) === first)?.name
  if (!page) return null
  if (page !== 'Assessments' || !/^\d+$/.test(id || '')) return { page, assessmentId: null, tab: 'Overview' }
  return { page, assessmentId: Number(id), tab: ASSESSMENT_TABS.find(name => slug(name) === second) || 'Overview' }
}
