export const PHONE_LAB_DOWNLOAD = `${import.meta.env.BASE_URL}phone-lab.py`
export const PHONE_LAB_COMMAND = 'pkg install python\ntermux-setup-storage\npython ~/storage/downloads/phone-lab.py --host 0.0.0.0 --port 8765 --mode vulnerable'
export const PHONE_PATCH_COMMAND = 'python ~/storage/downloads/phone-lab.py --host 0.0.0.0 --port 8765 --mode patched'

// Bind the demo to the one lab endpoint. A root URL is a convenience input,
// never host-wide authorization. The API independently validates this scope.
export function phoneDemoAddress(value) {
  const text = value.trim()
  let url
  try { url = new URL(text) } catch { throw new Error('Enter the phone app URL, for example http://192.168.1.42:8765.') }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password || url.hash
    || /\s/.test(text) || !['/', '/products', '/products/'].includes(url.pathname)
    || [...url.searchParams.keys()].some(key => key !== 'id')) {
    throw new Error('Use the Pocket Lab root URL or /products endpoint, without credentials, fragments, or other parameters.')
  }
  const scope = `${url.origin}/products`
  if (scope.length > 255) throw new Error('The phone app URL is too long. Use its IP address and port.')
  return { scope, endpoint: `${scope}?id=1`, origin: url.origin }
}

export function phoneDemoPayload(targetId, endpoint) {
  return {
    scenario_id: 'phone-app-demo', version: '1.0.0', target_id: targetId,
    bindings: { url: endpoint, parameter: 'id' },
    objective: 'Phone demo: remotely verify SQL injection in the phone-hosted Pocket Lab, collect the database version, and retest the patched app using synthetic data.',
  }
}
