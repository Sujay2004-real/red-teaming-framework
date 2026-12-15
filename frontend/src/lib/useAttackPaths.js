import { useResource } from './useResource'
import { useApp } from './AppContext'

/**
 * The derived attack paths for one assessment.
 *
 * The server derives them with the same function the report uses, so the graph
 * cannot disagree with the document; `revision` re-fetches after an analysis
 * or a report has changed the finding set.
 */
export function useAttackPaths(assessmentId, revision = 0) {
  const { request } = useApp()
  const path = assessmentId ? `/assessments/${assessmentId}/attack-paths` : ''
  const { data, error, isLoading } = useResource(request, path, revision)
  return {
    paths: data?.paths || [],
    findingCount: data?.finding_count ?? 0,
    target: data?.target || '',
    error,
    isLoading,
  }
}
