import '@testing-library/jest-dom/vitest'
import { cleanup, configure } from '@testing-library/react'
import { afterEach, vi } from 'vitest'

// jsdom has no layout or scrolling implementation; browser checks cover it.
Element.prototype.scrollIntoView = vi.fn()
window.scrollTo = vi.fn()
afterEach(cleanup)
// The view is kept in the URL, so each test has to start from a clean one.
afterEach(() => window.history.replaceState(null, '', '/'))
configure({ asyncUtilTimeout: 5000 })
