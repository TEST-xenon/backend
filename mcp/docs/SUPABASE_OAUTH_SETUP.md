# Supabase OAuth setup for Encrypp hosted MCP

`https://encrypp.com/api/mcp` is Encrypp's current hosted MCP protocol endpoint
during migration toward `https://mcp.encrypp.com/mcp` (see `CLOUDFLARE_ROUTING.md`),
while `https://encrypp.com/mcp` serves the human-readable Connect MCP page.
The consent UI stays at `https://encrypp.com/oauth/consent`. The linked Supabase
organization URL is an administration URL, **not** an OAuth issuer or project
URL. The project must be selected inside the organization before configuration.

## Project values

1. Open the Supabase organization, select the project that will own Encrypp
   users, and copy **Project URL** from Project Settings > API.
2. Copy the project's **publishable key** (`sb_publishable_...`) from Project
   Settings > API Keys. Never put a secret or service-role key in
   `SUPABASE_PUBLISHABLE_KEY`: it is returned to browsers by `/oauth/config`.
3. Under Authentication > JWT Signing Keys, use an asymmetric signing key
   (ES256 or RS256). The hosted API verifies access tokens through the project's
   `https://<project-ref>.supabase.co/auth/v1/.well-known/jwks.json` endpoint.

The production environment needs:

```dotenv
# Pre-hook current setting (default):
MCP_HTTP_PATH=/api/mcp
MCP_ALLOWED_HOST=encrypp.com
MCP_COMPAT_HOSTS=
MCP_RESOURCE_URL=https://encrypp.com/api/mcp
MCP_COMPAT_RESOURCE_URL=
MCP_AUTH_MODE=supabase
SUPABASE_PROJECT_URL=https://<project-ref>.supabase.co
SUPABASE_PUBLISHABLE_KEY=sb_publishable_<project-key>
SUPABASE_AUDIENCE=authenticated
SUPABASE_TRANSITION_AUDIENCES=
```

Target post-migration setting (once `mcp.encrypp.com` DNS/Tunnel and the
custom access-token hook below are live):

```dotenv
MCP_HTTP_PATH=/mcp
MCP_ALLOWED_HOST=mcp.encrypp.com
MCP_COMPAT_HOSTS=encrypp.com
MCP_RESOURCE_URL=https://mcp.encrypp.com/mcp
MCP_COMPAT_RESOURCE_URL=https://encrypp.com/api/mcp
MCP_AUTH_MODE=supabase
SUPABASE_PROJECT_URL=https://<project-ref>.supabase.co
SUPABASE_PUBLISHABLE_KEY=sb_publishable_<project-key>
SUPABASE_AUDIENCE=https://mcp.encrypp.com/mcp
```

## Encrypp-MCP-Specific Token Audience (Custom Access Token Hook)

By default, Supabase sets `"aud": "authenticated"` on both normal web logins
and OAuth 2.1 tokens. To reject website/other-app tokens from MCP without
breaking active clients before the issuer is configured, apply
`db/supabase_custom_access_token_hook.sql` in this exact order:

1. Keep `SUPABASE_AUDIENCE=authenticated` until the hook is enabled in Supabase.
2. Run `db/supabase_custom_access_token_hook.sql` in the Supabase SQL Editor
   and enable `public.encrypp_mcp_access_token_hook` under **Authentication > Hooks > Customize Access Token (JWT)**.
   The hook sets `aud = "https://mcp.encrypp.com/mcp"` only when `claims.client_id`
   is present (OAuth 2.1 AI clients), leaving regular web tokens at `"authenticated"`.
3. Deploy `mcp_api` + `worker` with `SUPABASE_AUDIENCE=https://mcp.encrypp.com/mcp`
   and `SUPABASE_TRANSITION_AUDIENCES=authenticated` while existing short-lived
   OAuth tokens expire.
4. Confirm freshly issued OAuth tokens carry `"aud": "https://mcp.encrypp.com/mcp"`.
5. Remove `SUPABASE_TRANSITION_AUDIENCES` so non-MCP / website tokens are rejected.

The project URL must be an origin with no path. Encrypp derives the exact
issuer `https://<project-ref>.supabase.co/auth/v1` and JWKS URL from it.

## Enable MCP login and consent

1. In Supabase Authentication > URL Configuration, set **Site URL** to
   `https://encrypp.com` and add `https://encrypp.com/auth/callback` to
   **Redirect URLs**.
2. In Authentication > OAuth Server, enable OAuth 2.1 Server and set
   **Authorization Path** to `/oauth/consent`.
3. The API image builds the consent UI from `auth-ui/` and serves its page at
   `/oauth/consent` and `/auth/callback`. The page shows the requesting client,
   return address, OAuth identity scopes, and Encrypp MCP capabilities. It
   requires explicit Allow or Deny.
   If `encrypp.com` also serves a website, serve the static Connect MCP page at
   `/mcp/` and route `/api/mcp`, `/oauth/consent`, `/oauth/config`,
   `/auth/callback`, `/auth-ui/*`, `/research/*`, and the MCP discovery URLs
   (`/.well-known/oauth-protected-resource/api/mcp` and fallback `/mcp`)
   to this API through the site's reverse proxy. Keep the same HTTPS origin.
4. After the consent UI is reachable, enable Dynamic Client Registration if the
   target AI client requires it. This permits clients to register without
   credentials, so monitor registrations and grants. Set `MCP_DESKTOP_CLIENT_IDS` to the comma-separated IDs of
   approved desktop OAuth clients before enabling local-folder tools.

Supabase OAuth currently supports only standard identity scopes. Encrypp does
not advertise or request `mcp:read`/`mcp:scan` from Supabase. It verifies the
signed OAuth user token, then enforces account ownership, resource limits,
desktop-client allowlisting, and GitHub repository authorization in the hosted API.
An ordinary Supabase login token without an OAuth `client_id` is rejected.

## Social sign-in (Google and GitHub)

Both providers share the same Supabase **Callback URL**, shown in each
provider's Supabase configuration page:

```text
https://<project-ref>.supabase.co/auth/v1/callback
```

Keep provider client secrets in Supabase only—never in the MCP API or scanner
containers. Ensure **Site URL** is `https://encrypp.com` and **Redirect URLs**
includes `https://encrypp.com/auth/callback` (configured in
[Enable MCP login and consent](#enable-mcp-login-and-consent)).

### GitHub sign-in

1. In Supabase Authentication > Sign In / Providers > GitHub, copy the displayed
   **Callback URL** (`https://<project-ref>.supabase.co/auth/v1/callback`).
2. In GitHub Developer Settings > OAuth Apps, register an **OAuth App** for
   Encrypp sign-in:
   - **Homepage URL**: `https://encrypp.com`
   - **Authorization callback URL**: `https://<project-ref>.supabase.co/auth/v1/callback`
3. Paste the GitHub OAuth App **Client ID** and **Client Secret** into
   Supabase's GitHub provider configuration and enable it.

### Google sign-in

1. In Supabase Authentication > Sign In / Providers > Google, copy the displayed
   **Callback URL** (`https://<project-ref>.supabase.co/auth/v1/callback`).
2. In Google Cloud Console > APIs & Services > Credentials, create an **OAuth
   client ID** of type **Web application**:
   - **Authorized JavaScript origins**: `https://encrypp.com`
   - **Authorized redirect URIs**: `https://<project-ref>.supabase.co/auth/v1/callback`
3. Paste the Google **Client ID** and **Client Secret** into Supabase's Google
   provider configuration and enable it.
4. Configure the OAuth consent screen in Google Cloud Console for the domain
   `encrypp.com` and publish it before inviting external users.

The bundled `auth-ui/` presents both Google and GitHub sign-in buttons.

### Separate from GitHub App repository authorization

Google and GitHub OAuth sign-in only authenticate a user to Supabase and return
to `https://encrypp.com/auth/callback`. They are **separate** from the
read-only **GitHub App** configured in the next setup phase, which uses
`https://encrypp.com/github/callback` to authorize access to individual
repositories and fetch code with installation credentials. Social sign-in alone
grants no private-repo scan access.

## First-login account creation

After the hosted API verifies a Supabase OAuth user token, it creates an active
Encrypp account and binds the exact Supabase issuer and subject on first login.
Repeated or concurrent logins resolve to the same account. This grants free
MCP access only; it does not authorize any GitHub repository or activate
billing. A suspended account remains denied.

For an existing account being migrated from an earlier installation, an
operator can bind the Supabase identity manually instead of creating a new
account. Using the MCP database owner, substitute the existing account UUID,
project ref, and Supabase user UUID:

```sql
INSERT INTO mcp.identities(account_id, provider, issuer, subject)
VALUES ('<existing-account-uuid>', 'oauth',
        'https://<project-ref>.supabase.co/auth/v1', '<user-uuid>');
```

The unique `(issuer, subject)` constraint prevents binding one Supabase user to
multiple Encrypp accounts.

## Verification

- `https://mcp.encrypp.com/.well-known/oauth-protected-resource/mcp` (and
  compatibility `https://encrypp.com/.well-known/oauth-protected-resource/api/mcp`)
  advertise the Supabase issuer and the matching Encrypp resource URL, listing
  only standard identity scopes (`openid`, `email`, `profile`).
- `https://<project-ref>.supabase.co/.well-known/oauth-authorization-server/auth/v1`
  provides OAuth discovery.
- A valid Supabase OAuth access token creates or finds an active account and can
  call free MCP tools. A normal Supabase session token, another project's token,
  a suspended account, or an anonymous token is rejected.
- A hosted GitHub scan is denied without repository authorization, even when
  the caller is signed in. Standard MCP scans require no paid entitlement.

References: [Supabase OAuth Server](https://supabase.com/docs/guides/auth/oauth-server),
[MCP authentication](https://supabase.com/docs/guides/auth/oauth-server/mcp-authentication),
[GitHub sign-in](https://supabase.com/docs/guides/auth/social-sign-in/auth-github),
[Google sign-in](https://supabase.com/docs/guides/auth/social-sign-in/auth-google).
