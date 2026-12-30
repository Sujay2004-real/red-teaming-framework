// Providers expose the Chat Completions API used by the backend. Keep defaults
// here so adding a preset does not change storage or existing custom endpoints.
// Official endpoint references are listed in docs/deployment.md.
export const PROVIDER_PRESETS = [
  {
    id: 'openai', label: 'OpenAI (ChatGPT)',
    baseUrl: 'https://api.openai.com/v1', model: 'gpt-5.4-mini',
    keyUrl: 'https://platform.openai.com/api-keys',
    help: 'Use an OpenAI API key from the developer dashboard.',
  },
  {
    id: 'anthropic', label: 'Anthropic (Claude)',
    baseUrl: 'https://api.anthropic.com/v1', model: 'claude-sonnet-4-6',
    keyUrl: 'https://platform.claude.com/settings/keys',
    help: 'Use a workspace API key from Claude Console.',
  },
  {
    id: 'gemini', label: 'Google Gemini',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai', model: 'gemini-3.8-flash',
    keyUrl: 'https://aistudio.google.com/apikey',
    help: 'Use a Gemini API key from Google AI Studio.',
  },
  {
    id: 'openrouter', label: 'OpenRouter',
    baseUrl: 'https://openrouter.ai/api/v1', model: 'openrouter/auto',
    keyUrl: 'https://openrouter.ai/settings/keys',
    help: 'Use an OpenRouter API key. Auto Router selects a model for each request.',
  },
  {
    id: 'deepseek', label: 'DeepSeek',
    baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat',
    keyUrl: 'https://platform.deepseek.com/api_keys',
    help: 'Use a DeepSeek platform API key. Use deepseek-reasoner for the reasoning model.',
  },
  {
    id: 'mistral', label: 'Mistral AI',
    baseUrl: 'https://api.mistral.ai/v1', model: 'mistral-large-latest',
    keyUrl: 'https://console.mistral.ai/api-keys',
    help: 'Use a Mistral La Plateforme API key.',
  },
  {
    id: 'xai', label: 'xAI (Grok)',
    baseUrl: 'https://api.x.ai/v1', model: 'grok-4',
    keyUrl: 'https://console.x.ai',
    help: 'Use an xAI API key from the console.',
  },
  {
    id: 'together', label: 'Together AI',
    baseUrl: 'https://api.together.xyz/v1', model: 'meta-llama/Llama-3.3-70B-Instruct-Turbo',
    keyUrl: 'https://api.together.ai/settings/api-keys',
    help: 'Use a Together AI API key.',
  },
  {
    id: 'ollama', label: 'Ollama (local, OpenAI-compatible)',
    baseUrl: 'http://localhost:11434/v1', model: 'llama3.1',
    keyUrl: 'https://ollama.com/download',
    help: 'Runs on your own machine. Ollama ignores the key, so enter any placeholder such as "ollama".',
  },
  {
    id: 'groq', label: 'Groq',
    baseUrl: 'https://api.groq.com/openai/v1', model: 'openai/gpt-oss-120b',
    keyUrl: 'https://console.groq.com/keys',
    help: 'Use a GroqCloud API key.',
  },
]

export const normalizeProviderUrl = value => (value || '').trim().replace(/\/+$/, '')

export function providerSelection(settings) {
  // Draft-only overrides allow editing a preset's URL or disconnecting a
  // provider while its saved key still exists until the form is submitted.
  if (settings.provider_preset === 'custom') return 'custom'
  if (settings.provider_preset === 'local') return 'local'
  const preset = PROVIDER_PRESETS.find(item => item.baseUrl === normalizeProviderUrl(settings.api_base_url))
  if (preset) return preset.id
  return settings.api_base_url || settings.model_name || settings.gemini_api_key || settings.gemini_configured ? 'custom' : 'local'
}
