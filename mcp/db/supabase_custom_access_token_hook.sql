-- Supabase Custom Access Token Hook for Encrypp Hosted MCP.
--
-- Purpose:
--   Stamp OAuth 2.1 access tokens issued to MCP AI clients (`claims.client_id`
--   present) with Encrypp MCP's dedicated audience (`https://mcp.encrypp.com/mcp`),
--   while leaving normal website/app session tokens with Supabase's default
--   `authenticated` audience so web tokens cannot be replayed against MCP.
--
-- Migration sequence (do NOT set SUPABASE_AUDIENCE=https://mcp.encrypp.com/mcp
-- strictly in production before enabling this hook in Supabase):
--   1. Apply this function in Supabase SQL Editor and verify grants.
--   2. In Supabase Dashboard -> Authentication -> Hooks -> Customize Access Token,
--      select `public.encrypp_mcp_access_token_hook`.
--   3. During rollout, run mcp_api with:
--        SUPABASE_AUDIENCE=https://mcp.encrypp.com/mcp
--        SUPABASE_TRANSITION_AUDIENCES=authenticated
--   4. Issue a fresh test OAuth token and verify `"aud": "https://mcp.encrypp.com/mcp"`
--      and `"client_id": "..."`, while web login JWTs keep `"aud": "authenticated"`.
--   5. Unset `SUPABASE_TRANSITION_AUDIENCES` so mcp_api strictly accepts only
--      `https://mcp.encrypp.com/mcp` and rejects website tokens.

create or replace function public.encrypp_mcp_access_token_hook(event jsonb)
returns jsonb
language plpgsql
stable
as $$
declare
  claims jsonb;
  oauth_client_id text;
begin
  claims := coalesce(event->'claims', '{}'::jsonb);
  oauth_client_id := nullif(btrim(coalesce(claims->>'client_id', '')), '');

  -- Only Supabase OAuth 2.1 client tokens carry `client_id`.
  -- Website session JWTs omit `client_id` and retain `aud = 'authenticated'`.
  if oauth_client_id is not null then
    claims := jsonb_set(claims, '{aud}', '"https://mcp.encrypp.com/mcp"'::jsonb, true);
  end if;

  return jsonb_set(event, '{claims}', claims, true);
end;
$$;

grant usage on schema public to supabase_auth_admin;
grant execute on function public.encrypp_mcp_access_token_hook(jsonb) to supabase_auth_admin;
revoke execute on function public.encrypp_mcp_access_token_hook(jsonb) from authenticated, anon, public;
