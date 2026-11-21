const ANSI_ESCAPE = new RegExp(String.fromCharCode(27) + '\\[[0-?]*[ -/]*[@-~]', 'g')

export function highlightSegments(text, highlights = []) {
  // Match the backend's plain display text while preserving the stored capture.
  text = (text || '').replace(ANSI_ESCAPE, '')
  const intervals = []
  for (const needle of new Set(highlights)) {
    if (typeof needle !== 'string' || !needle) continue
    let start = text.indexOf(needle)
    while (start !== -1) {
      intervals.push([start, start + needle.length])
      start = text.indexOf(needle, start + needle.length)
    }
  }
  intervals.sort((a, b) => a[0] - b[0] || a[1] - b[1])
  const merged = []
  for (const [start, end] of intervals) {
    const last = merged.at(-1)
    if (last && start <= last[1]) last[1] = Math.max(last[1], end)
    else merged.push([start, end])
  }
  const segments = []
  let cursor = 0
  for (const [start, end] of merged) {
    if (cursor < start) segments.push({ text: text.slice(cursor, start), highlighted: false })
    segments.push({ text: text.slice(start, end), highlighted: true })
    cursor = end
  }
  if (cursor < text.length) segments.push({ text: text.slice(cursor), highlighted: false })
  return segments
}
