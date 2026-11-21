# Frontend development

React 19 and Vite 8 power the operator workspace.
[Product preview](../README.md) · [Operator guide](../docs/framework.md)

## Run and verify

Use Node.js 22, the CI baseline, and run from `frontend/`:

```sh
npm ci
npm run dev
npm test -- --maxWorkers=1
npm run lint
npm run build
```

Vite serves **localhost:5173**. `VITE_API_URL` defaults to
`http://localhost:8000`; production uses `/api` behind Nginx.
Configure API `CORS_ALLOW_ORIGINS` when serving the UI from another origin.
See [deployment](../docs/deployment.md) for backend startup.

## Source layout

| Path | Responsibility |
| --- | --- |
| `src/App.jsx`, `src/lib/AppContext.jsx` | Shared state, navigation and request lifecycle |
| `src/components/` | Assessment, scenario, evidence and settings panels |
| `src/lib/` | Authentication, API transport, polling and state hooks |
| `src/*.css`, `public/` | Presentation and static assets |
| `tests/components/`, `tests/lib/` | Component and request/state regression checks |
| `tests/test-setup.js` | Shared jsdom and Testing Library setup |

## Development conventions

- Bind async responses to the selected assessment and active operator key.
- Preserve unsaved edits during refresh; adopt saved state after an explicit save.
- Keep keyboard access, focus, labels and narrow-screen layouts usable.
- Show loading, empty and failed requests as different states.
- Treat the API as authoritative for approvals, scope, revisions and report availability.

Tests use mocked backend responses. For API contracts and release verification,
see [API reference](../docs/api-reference.md) and [testing](../docs/testing.md).
