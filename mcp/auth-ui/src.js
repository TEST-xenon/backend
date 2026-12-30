import { createClient } from '@supabase/supabase-js'
import './style.css'

const status = document.querySelector('#status')
const login = document.querySelector('#login')
const consent = document.querySelector('#consent')
const github = document.querySelector('#github')
const google = document.querySelector('#google')
const approve = document.querySelector('#approve')
const deny = document.querySelector('#deny')
const pendingKey = 'encrypp-mcp-authorization-id'

function showError(message) {
  status.textContent = message
  login.hidden = true
  consent.hidden = true
}

function validAuthorizationId(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 256 && !/[\u0000-\u001f]/.test(value)
}

async function main() {
  const configResponse = await fetch('/oauth/config', { cache: 'no-store' })
  if (!configResponse.ok) throw new Error('Authentication is not configured yet.')
  const config = await configResponse.json()
  const supabase = createClient(config.project_url, config.publishable_key, {
    auth: { flowType: 'pkce', detectSessionInUrl: false, persistSession: true, autoRefreshToken: true },
  })

  if (window.location.pathname === '/auth/callback') {
    const code = new URLSearchParams(window.location.search).get('code')
    const authorizationId = sessionStorage.getItem(pendingKey)
    if (!code || !validAuthorizationId(authorizationId)) throw new Error('The sign-in request expired. Return to your AI client and connect again.')
    const { error } = await supabase.auth.exchangeCodeForSession(code)
    if (error) throw new Error('Sign-in could not be completed.')
    window.location.replace(`/oauth/consent?authorization_id=${encodeURIComponent(authorizationId)}`)
    return
  }

  const authorizationId = new URLSearchParams(window.location.search).get('authorization_id')
  if (!validAuthorizationId(authorizationId)) throw new Error('Missing or invalid authorization request.')
  const { data: userData, error: userError } = await supabase.auth.getUser()
  if (userError || !userData.user) {
    status.textContent = ''
    login.hidden = false
    for (const [button, provider] of [[github, 'github'], [google, 'google']]) button.addEventListener('click', async () => {
      github.disabled = true
      google.disabled = true
      sessionStorage.setItem(pendingKey, authorizationId)
      const { error } = await supabase.auth.signInWithOAuth({
        provider,
        options: { redirectTo: `${window.location.origin}/auth/callback` },
      })
      if (error) {
        github.disabled = false
        google.disabled = false
        showError('Sign-in could not be started.')
      }
    })
    return
  }

  const { data: details, error: detailsError } = await supabase.auth.oauth.getAuthorizationDetails(authorizationId)
  if (detailsError || !details) throw new Error('The authorization request could not be loaded.')
  if (!('authorization_id' in details)) {
    if (!details.redirect_url) throw new Error('The authorization response is incomplete.')
    sessionStorage.removeItem(pendingKey)
    window.location.replace(details.redirect_url)
    return
  }
  document.querySelector('#client').textContent = details.client?.name || 'An AI client'
  document.querySelector('#scopes').textContent = details.scope || 'None specified'
  document.querySelector('#redirect').textContent = details.redirect_uri || 'Not supplied'
  status.textContent = ''
  consent.hidden = false

  async function decide(allowed) {
    approve.disabled = true
    deny.disabled = true
    status.textContent = allowed ? 'Approving…' : 'Denying…'
    const { data, error } = allowed
      ? await supabase.auth.oauth.approveAuthorization(authorizationId)
      : await supabase.auth.oauth.denyAuthorization(authorizationId)
    if (error || !data?.redirect_url) {
      approve.disabled = false
      deny.disabled = false
      showError('The authorization decision could not be completed. Please retry from your AI client.')
      return
    }
    sessionStorage.removeItem(pendingKey)
    window.location.assign(data.redirect_url)
  }
  approve.addEventListener('click', () => decide(true))
  deny.addEventListener('click', () => decide(false))
}

main().catch(() => showError('Authentication is unavailable. Please retry from your AI client.'))
