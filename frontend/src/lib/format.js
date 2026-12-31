// The API stores UTC and serializes it without an offset. JavaScript reads an
// offset-less timestamp as local time, so every one has to pass through here.
export const parseUtc = value => {
  if (!value) return null
  const date = new Date(/(Z|[+-]\d\d:?\d\d)$/.test(value) ? value : `${value}Z`)
  return Number.isNaN(date.getTime()) ? null : date
}
export const formatTime = value => parseUtc(value)?.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) || value || ''
