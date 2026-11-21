import { highlightSegments } from '../lib/evidenceHighlights'
import './ExplanationViews.css'

export function HighlightedText({ text = '', highlights = [], meaning }) {
  return highlightSegments(text, highlights).map((segment, index) => segment.highlighted
    ? <mark className="evidence-highlight" title={meaning || 'Text supporting the explanation'} key={index}>{segment.text}</mark>
    : segment.text)
}

export function HighlightedTranscript({ text = '', explanation, stream = 'stdout' }) {
  const byLine = new Map((explanation?.output_highlights || explanation?.evidence || [])
    .filter(row => (row.stream || row.label) === stream).map(row => [row.line_number, row.highlights]))
  const lines = (text || '').match(/[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+$/g) || []
  return lines.map((line, index) => <HighlightedText key={index} text={line} highlights={byLine.get(index + 1)} />)
}

export function HighlightLegend() {
  return <p className="highlight-legend"><mark className="evidence-highlight">Highlighted text</mark> identifies the part of the output supporting the explanation.</p>
}
