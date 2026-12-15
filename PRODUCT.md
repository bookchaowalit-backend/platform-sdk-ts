# Product

<!-- impeccable:product-schema 1 -->

## Platform

library

## Users

- Developers of the owner's SaaS apps and services (TypeScript on Node 22.18+, Cloudflare Workers
  or Next.js) that need the shared AI gateway and platform-identity.
- The first planned user is finance-suite-web (its `IdentityClient` is to move here); the
  `ServiceTokenClient` code was moved from productivity-tracking-web and platform-mcp-remote-worker.

## Product Purpose

Give each app one small, tested client for the central systems that already exist, instead of
every app writing its own token checks and HTTP calls. It is not a new service: it only talks to
the AI gateway (`platform-ai-gateway-api`) and platform-identity.

Success: an app verifies identity tokens, gets service tokens and calls the AI gateway through this
package, with the safety rules below applied the same way everywhere.

## Positioning

A runtime-dependency-free TypeScript package (`@empire/platform-sdk`, `private` in npm) built on
WebCrypto and `fetch`, so the same code runs in Node and Cloudflare Workers. The repository is
public, so apps install it straight from GitHub at a commit or tag; npm builds `dist/` (JS and
types) on install.

## Operating Context

- Not deployed and not published to an npm registry: apps run
  `npm install github:bookchaowalit-backend/platform-sdk-ts#<commit or tag>`.
- Calls `https://api.bookchaowalit.com` (AI gateway) and the platform-identity API; URLs must be
  https except localhost, and redirects are never followed so tokens cannot leak elsewhere.
- No Sentry or other runtime of its own: errors are thrown to the calling app, which reports them.
- Which apps use it in production today [ต้องยืนยัน].

## Capabilities and Constraints

- `AiGateway`: `POST /api/ai/generate` and `GET /api/ai/status`; the gateway picks the model,
  fallbacks, budget and rate limits. 429, 5xx and network failures are marked `retryable`; the SDK
  does not retry by itself.
- `IdentityVerifier`, `requireScopes`, `bearerToken`: verify RS256 tokens in the app with keys from
  JWKS (cached 10 minutes). Only RS256 (`none` and `HS*` are rejected); `iss`, `aud`, `sub`, `ws`
  (UUIDs), `exp`, `iat` and `jti` are required, with 60 seconds of clock skew. An unknown key
  reloads JWKS at most once a minute; if identity is down the old keys are kept, and if keys were
  never loaded the answer is 503, not 401.
- `IdentityClient`: my workspaces (`/v1/me/workspaces`), signup (`/v1/signup`), accepting an
  invite, exchanging a Google id_token for a token (`/v1/token`), and calling other endpoints with
  a token; errors are `IdentityError` with `status` and `body`. `exchangeGoogleIdToken` is a
  shortcut that maps errors to `AuthError` / `AuthUnavailableError`.
- `ServiceTokenClient`: service tokens with `client_credentials` + `private_key_jwt` (the service
  signs an assertion with its RSA key), cached per audience until close to expiry,
  `invalidate()` after a 401; errors do not keep identity's response body.
- `Logger`: JSON logs buffered in the app (up to 5,000 entries by default, oldest dropped first)
  and sent in batches to a sink the app provides, so a log outage does not stop the app.
- Out of scope today: calling `POST /v1/authz/decide`, and customer login inside SaaS apps (waits
  for the platform-identity move and the workspace/member system).

## Measures

- Tests (`npm test`) and typecheck pass in CI on every pull request.
- Number of apps that use the package instead of their own copies [ต้องยืนยัน: not tracked today].
