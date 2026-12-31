import { useEffect, useRef, useState } from 'react'
import { LIVE_POLL_MS } from './api'
import { parseUtc } from './format'

export function useExecution(selected, request, onComplete, onError) {
  const [live, setLive] = useState(null)
  const callbacks = useRef({ onComplete, onError })
  useEffect(() => { callbacks.current = { onComplete, onError } }, [onComplete, onError])
  const active = selected?.executions?.find(e => !e.complete)
  const assessmentId = selected?.id, executionId = active?.id, attempt = active?.attempt
  useEffect(() => {
    if (!executionId) return
    const controller = new AbortController()
    let timer, cursor = 0, output = '', failures = 0
    const tick = async () => {
      try {
        const data = await request(`/assessments/${assessmentId}/executions/${executionId}/live?cursor=${cursor}`, { signal: controller.signal })
        if (controller.signal.aborted) return
        failures = 0
        output = (data.reset ? data.output : output + data.output).slice(-200000)
        cursor = data.cursor
        const elapsed = data.started_at ? Math.max(0, Math.floor((Date.now() - parseUtc(data.started_at)) / 1000)) : 0
        setLive({ ...data, output, elapsed, assessmentId, id: executionId })
        if (!data.running) { await callbacks.current.onComplete(assessmentId, executionId); return }
      } catch (error) {
        if (controller.signal.aborted) return
        // Report an outage once, then retry quietly and less often.
        if (failures++ === 0) callbacks.current.onError(error.message)
      }
      timer = setTimeout(tick, Math.min(10_000, LIVE_POLL_MS * 2 ** failures))
    }
    tick()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [assessmentId, executionId, attempt, request])
  const currentLive = live?.assessmentId === assessmentId && live?.id === executionId ? live : null
  return { runningStep: active?.step_index ?? null, liveExec: currentLive,
    liveElapsed: currentLive?.elapsed || 0 }
}
