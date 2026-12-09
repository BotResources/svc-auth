# svc-auth

> [!IMPORTANT]
> **This repository is maintained for BotResources and its authorized clients.**
> It is published under Apache-2.0 and made available read-only for visibility and
> reuse. The Apache-2.0 license governs your rights to use, modify, and fork the code;
> the rest of this notice describes our operational stance, not a legal
> restriction.
>
> **We do not accept external pull requests, issues, or support requests.**
> Issues and Discussions are disabled. PRs from accounts that are not on the
> internal contributor allowlist will be closed without review. Forks are
> permitted by Apache-2.0 and we do not (and cannot) prevent them; we simply do not
> monitor, support, or accept contributions from forks outside the BR
> commercial relationship.
>
> - Clients with a commercial relationship: contact your BR account manager.
> - Security reports: see [SECURITY.md](SECURITY.md) (private email channel).
> - This is not a community-supported project. No support is provided through
>   GitHub.

Portable, self-contained REST authentication gatekeeper. Zero infrastructure dependencies beyond NATS (no database).

Proves identity ("the human behind this request controls this email") via multi-provider OIDC, signs internal JWTs, and validates bearer tokens. Does **not** manage users, permissions, or sessions -- that's the consuming project's responsibility.

## Endpoints

| Method | Path             | Description                                      |
|--------|------------------|--------------------------------------------------|
| POST   | `/auth/token`    | Exchange OIDC id_token for internal JWT (cookies) |
| POST   | `/auth/refresh`  | Rotate refresh token, get new access token        |
| GET    | `/auth/check`    | nginx `auth_request` -- validate JWT cookie, or resolve a sealed bearer (`401` if unresolved) |
| POST   | `/auth/logout`   | Revoke refresh token family, clear cookies        |
| GET    | `/livez`         | Liveness -- always 200                             |
| GET    | `/readyz`        | Readiness -- 200 once NATS KV buckets are reachable |
| GET    | `/metrics`       | Prometheus exposition (anonymized labels)         |

## Quick start

```bash
cp .env.example .env
# Edit .env with your JWT_SECRET and OIDC provider config
docker compose up --build
```

There is **no verification bypass**: every id_token must verify against a configured provider, in every environment. For local development, run the pilotable test IdP from [br-e2e-harness](https://github.com/BotResources/br-e2e-harness) (`ghcr.io/botresources/br-oidc-test-idp`) and declare it like any provider — see `.env.example`. The e2e suite (`scripts/e2e/run.sh`) needs no external stack: it spawns its own `nats-server` and in-process OIDC IdPs (requires `nats-server` on `PATH`).

## Configuration

All configuration is via environment variables. See [`.env.example`](.env.example) for the full list.

OIDC providers are auto-detected at startup by scanning for `OIDC_*_DISCOVERY_URL` env vars. Each provider needs a matching `OIDC_{NAME}_CLIENT_ID`. Multiple providers can coexist (e.g. Entra + Google).

## Architecture

- **NATS KV via the `br-util-nats-fabric` Fabric** (no database, no direct
  `async_nats`): refresh tokens and revoked families in the `EPHEMERAL_AUTH`
  bucket (compare-and-swap rotation; `refresh.` / `revoked.` key prefixes), and
  sealed bearer resolution from the `PUBLISHED_LANGUAGE` bucket
- **Multi-provider OIDC** with auto-discovery, per-provider JWKS cache, refresh on unknown `kid` (cooldown-gated, `JWKS_REFRESH_COOLDOWN_SECONDS`)
- **Token rotation** with family-based revocation (reuse detection)
- **HttpOnly cookies** with `__Host-` prefix in production
- **Silent refresh** on expired access tokens via `auth_check`
- **Bearer resolution** against the AEAD-sealed `br-auth-contract` wire in the
  `PUBLISHED_LANGUAGE` bucket (`identity/bearer_tokens/` prefix, ChaCha20-Poly1305,
  key from `BEARER_SEAL_KEY`). A resolved bearer returns `200` with the resolved
  actor exposed via `X-Auth-User-Id` / `X-Auth-Service-Account-Id` and
  `X-Auth-Token-Id`; an unresolved bearer fails closed with `401`. svc-auth does
  not build a Passport — it exposes the resolved actor only.
- **Observability from `br-rust-common`** — structured JSON logging, the `/livez`
  liveness route and the `/metrics` Prometheus endpoint via `br-util-observability`;
  the `/readyz` readiness gate (flipped UP once the NATS KV buckets are reachable
  at startup) via `br-util-axum-readiness`

### Why it is the way it is

| Thing | Why it is the way it is |
|---|---|
| `JWT verify` leeway = 5s (`CLOCK_SKEW_LEEWAY_SECS`) | `jsonwebtoken`'s default leeway is 60s, which silently extends every token's lifetime by a minute. 5s tolerates real clock skew without materially widening the validity window. |
| `JWKS_REFRESH_COOLDOWN_SECONDS` floored at 1s (`JWKS_REFRESH_COOLDOWN_FLOOR_SECS`) | An unknown `kid` triggers a JWKS re-fetch. A cooldown of 0 would let a stream of invalid tokens (each with a bogus `kid`) hammer the IdP's JWKS endpoint — a self-inflicted DoS amplifier. The floor keeps storm protection always on. |
| `Environment::parse` rejects unknown values | Auth fails closed: an unrecognised `ENVIRONMENT` (a typo, or a new env nobody wired up) must abort at boot, never silently degrade to the most-permissive `Local` mode. |
| Routing id_tokens on the **unverified** `iss` (`decode_jwt_payload_unverified`) | The issuer is only used to *select* the provider; the signature, issuer, and audience are then verified against that provider's JWKS and config. Picking the wrong provider on a forged `iss` cannot succeed — verification still fails. |
| Refresh rotation stores the new token **before** marking the old one used | If the order were reversed, a crash between the two writes would invalidate the old token with no replacement persisted — silently logging the user out. Store-then-mark keeps a valid token reachable at every point. A non-CAS error from `mark_used` (e.g. transient KV failure) fails the whole rotation closed (no cookies set on either path); the orphaned new token is never handed to the client, the old token stays `unused`, so the client safely retries against a still-replayable old token. |
| Both rotation paths (`/auth/refresh` and silent `/auth/check`) go through the single `rotation::rotate` primitive | Reuse — whether a `used_at` replay or a concurrent CAS conflict — revokes the whole token family in exactly one place, so the two HTTP handlers cannot diverge on the security invariant; they differ only in response shape (401 error JSON vs cookie-clear). On a CAS conflict the new token has already been written, but it carries the now-revoked `family_id`, so it is inert. A failed `revoke_family` is logged (never silently dropped) so a stuck revocation is observable. |
| `mark_used` takes the KV `revision` (CAS) | Two concurrent refreshes of the same token must not both succeed: the compare-and-swap on the revision makes the second writer fail — a lost-update guard on rotation (distinct from the `used_at` replay check, which is the actual reuse-detection). Both the CAS conflict and the `used_at` replay revoke the family. |
| `/auth/token` and `/auth/refresh` return only metadata; the access/refresh tokens go in `Set-Cookie` | Credentials are never placed in a response body that a client (or a log) could read back — they ride HttpOnly cookies only. |
| The registry gate (`scripts/registry-gate.sh`) has no pass-by-default path | A missing `BR_REGISTRY_KEY`, a network failure, or a registry not exposing the query all fail the release. A release law that a missing secret (or a registry rollback) can silently switch off is not a law. |
| The registry service id is a committed UUID (`registry.toml`), doubly declared in `scripts/service-meta.sh` | A service has no other stable handle: by-name lookup would silently retarget releases on a rename, and the by-name entry point is closed to machine keys anyway. The cross-check between the two committed copies stops a pasted-into-the-wrong-repo id from writing onto another service's patch. Versions below the service are addressed by the Cargo.toml numbers — no patch id is ever committed. |
| Registry transport is `curl` only, payloads through files, keys never in argv | Cloudflare 403s other user agents on `botresources.ai`; file-borne payloads dodge the 128 KiB per-argument kernel limit; the bearer key reaches only the HTTP header, never argv or the log. |
| `registry-docs.sh` poses BOTH documents as empty strings, still `procedural: true` | svc-auth serves no GraphQL and owns no database, and an empty document is a legitimate photo of that reality. Posing them (rather than skipping) is what counts toward the registry's automatic `isImplemented` flip. |
| `registry-docs.sh` carries no SDL/DB extraction machinery, and fails loudly if `service-meta.sh` ever declares a surface | The be-botresources.ai reference extracts the SDL from the built binary (`env -i <binary> schema`) and recomposes the DB schema on an ephemeral pinned Postgres. svc-auth has neither surface, so that machinery is dead weight here — but a declared surface with no extraction path must refuse, never pose a false empty document. Port the reference paths before flipping the declaration. |
| The gate's third `image-ref` argument turns `patch_already_implemented` into a pass | Its presence declares the caller to be the CD run about to publish that ref, making a re-triggered run (tag push failure recovery) an idempotent no-op. Without it — a human, or PR-time CI — the refusal stands: a published version is immutable. |
| `deny.toml` waives RUSTSEC-2026-0620 and RUSTSEC-2026-0543 by ID, and `ci.yml` ignores 0620 | 0620: `curve25519-dalek` 4.1.3 comes through `br-util-nats-fabric` → async-nats → nkeys → ed25519-dalek 2.2 (needs ^4; fix 5.1.0 unreachable), and only its AVX-512 backend is affected (needs the `simd` cfg + nightly, neither set here). 0543: `chrono` is unmaintained with no fixed release (`cargo audit` only warns, so `ci.yml` needs no ignore). Retire each when a fixed version is reachable; review by 2027-02-17. |
| The `registry-implement` flip probe is advisory and inverted | Reading `isImplemented` back needs an org-gated read a machine key is refused, so the job re-asks the machine-admitted eligibility question: a `patch_already_implemented` refusal IS the success signal. By then the image is on GHCR, so a red job would report a failed release that in fact succeeded — only the image-record write fails hard. |

## Kubernetes deployment

A minimal Helm chart is published to `oci://ghcr.io/botresources/charts/br-svc-auth` alongside each image release. See [`charts/br-svc-auth/`](charts/br-svc-auth/) for the chart source and [`charts/br-svc-auth/values-local.yaml`](charts/br-svc-auth/values-local.yaml) for a K3d example.

```bash
kubectl create secret generic br-svc-auth-jwt \
  --from-literal=secret="$(openssl rand -base64 48)"

helm install auth \
  oci://ghcr.io/botresources/charts/br-svc-auth \
  --version 0.1.0 \
  -f my-values.yaml
```

## Development

### Git hooks

Enable the repo's hooks (fmt + clippy + secret scan pre-commit, conventional-commit lint on commit-msg):

```bash
git config core.hooksPath .githooks
```

### Publishing

Bump `version` in `Cargo.toml`, add a matching `## {version}` entry in `CHANGELOG.md`, push to `main`. CI auto-tags `v{version}` and CD publishes the multi-arch image to `ghcr.io/botresources/br-svc-auth:{version}`.

Releases are gated on the production Services registry: the bumped version must exist there as a **sealed, not-implemented** PatchVersion (create and seal it before bumping the crate). CI validates the target at PR time, CD re-validates before the build and again immediately before the push, poses the patch's two procedural documents (both empty — no GraphQL, no database), and records the published image ref after the push so the patch flips to implemented. The pieces live in `scripts/registry-{gate,docs,implement}.sh` + `scripts/service-meta.sh`, with the service's registry UUID committed in `registry.toml`.

Manual publish / dry-run:

```bash
./scripts/publish.sh --local-image  # runnable docker image for host arch
./scripts/publish.sh --dry-run      # binary only, no docker, no push
./scripts/publish.sh --check-only   # fmt + clippy + tests + audit only
./scripts/publish.sh                # full publish (requires tag + GHCR_TOKEN)
```

`--local-image` produces `ghcr.io/botresources/br-svc-auth:{version}-local` — cross-compiled for the host arch, packaged into the runtime image. Works on any branch, no checks, for fast iteration.

## License

Apache-2.0 — see [LICENSE](LICENSE).
