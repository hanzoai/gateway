# LLM.md — Hanzo Gateway

Go module: `github.com/hanzoai/gateway/v2` (canonical repo: `git.hanzo.ai/hanzoai/gateway`).

## Builds & Local Commands

Two build sets share one module:

| Build | Command | Contents | Ships? |
|---|---|---|---|
| **legacy** (`BUILD_TAGS ?= legacy`) | `make build` / `go build -tags legacy ./cmd/gateway` | Full HTTP edge (`internal/lura` + `legacy_engine.go`, `run`/`check`/`audit` CLI) | **Yes** (`Dockerfile` default) |
| **default** (untagged) | `go build ./cmd/gateway` | HIP-0110 ZAP→ZAP relay + `Mount()` (`zap-proto.io/zip`, zero `internal/lura`) | In-process via `gateway.Mount` |

Always mirror CI (`CGO_ENABLED=0`, `GOWORK=off` when outside a workspace):

```bash
make build      # CGO_ENABLED=0 legacy edge binary (./gateway)
make run        # ./gateway run -c configs/example/gateway.json (zero required env)
make vet        # go vet ./... && go vet -tags legacy ./...
make test       # legacy unit + ./tests fixture harness + untagged ./...
make validate   # ./gateway check on configs/example and configs/lux
```

`VERSION := 2.13.0` in `Makefile` is asserted by `tests/fixtures/specs/*.json`
(`User-Agent: hanzoai/gateway Version 2.13.0`) and stamped into
`github.com/hanzoai/gateway/v2/internal/lura/core.KrakendVersion`.

`./gateway run` and `./gateway check` resolve config in order: `-c`,
`GATEWAY_CONFIG`, `./gateway.json`, `configs/example/gateway.json`,
`/etc/gateway/gateway.json`.

## In-Process Mount (`MountDeps`)

- `Mount(app, MountDeps)` takes `MountDeps{Logger, Brand, Domain}` (`mount.go`) — never import `hanzoai/cloud`.
- Keep `Mount` as a global middleware installation on the host `*zip.App`; do not convert it to a child `App()`, or sibling subsystems on the host lose the trust boundary (`TestMount_GatesAreOnTheChainMountInstalls`).

## Identity Trust Boundary & Auth

- **One validator (`authpolicy.go` → `authGate.admit`)**: verifies JWT signature, strict `iss` (`AUTH_ISSUER`, default `https://hanzo.id`), and ANY-of `aud` allowlist (`hanzoai/authz/edge.DefaultAudiences` + `token.AudiencesFromEnv()`, overridable via `GATEWAY_ALLOWED_AUDIENCES`).
- **Strip-list ⊇ write-list**: `stripIdentityHeaders` (`auth_middleware.go`) unconditionally strips all identity headers (`X-User-Id`, `X-Org-Id`, `X-Roles`, `X-User-Permissions`, `X-User-Email`, `X-Phone-Number`, `X-User-IsAdmin`, `X-Project-Id`, `X-IAM-*`, `X-HANZO-*`) on every request before any bypass path runs. Enforced by `TestStripList_CoversAllWrittenHeaders` and `TestStripIdentityHeaders_AllVariants`.
- **SuperAdmin**: one predicate everywhere — `authz.Claims.Sudo` (`orgs[0] == "admin"`, `authz.AdminOrg`), never `owner` and never `isAdmin`. Enforced by `sudo_test.go` and `cmd/admin-api/sudo_test.go`.
- **Endpoint policy completeness**: every endpoint in `gateway.json` must explicitly declare `"auth/public": true` or `"auth/public": false` (checked in `NewCmdExecutor` before binding any listener). `auth/validator` and `auth/signer` are forbidden by `cmd/gateway/schema/schema.json` and absent from `aliases` in `cmd/gateway/main_legacy.go`.
- **Host passthrough**: `api.hanzo.ai` / `api.cloud.hanzo.ai` (`apiCloudHosts` in `routes.go`) reverse-proxy `/*` directly to cloud after `NewAuthMiddleware` runs; cloud owns the `/v1/*` mount table.
- **Billing**: OFF by default (`BILLING_ENABLED=false`; cloud owns per-token balance gating). When enabled, requires `AUTH_BILLING_URL` and `COMMERCE_SERVICE_TOKEN`; `/v1/commerce` is hard-excluded.

## Security & Protocol Invariants

- **TLS / PQ**: `zap_listener.go`, `internal/lura/transport/http/server/server.go`, and `internal/plugin/jose/jwk.go` enforce strict PQ TLS 1.3 (`MinVersion == MaxVersion == tls.VersionTLS13`, `tls.MLKEM1024` / `tls.X25519MLKEM768`, no classical `X25519` fallback).
- **ZAP listen topology** (`zaplisten_test.go`, `zaphttp_listener.go`): PQ TLS terminator binds public `:9999` (`zapPublicPort`); Pure Native Binary ZAP (`0x82`/`0x83`, `lux.network/zap`) server binds loopback only (`127.0.0.1:9998`, `GATEWAY_ZAP_LISTEN`). Self-dial and non-loopback internal targets are refused at startup.
- **Paths are `/v1/`, never `/api/`**: `apiprefix_test.go` enforces zero first-party `/api/` string literals across all Go files and `hanzo.team` routes.
- **KMS routes loader (`router_kms.go`)**: uses `/v1/kms/auth/login` + `/v1/kms/secrets/{path}?env=` when `GATEWAY_ROUTES_KMS_PATH` and `GATEWAY_KMS_ENDPOINT` + credentials are set; falls back to `GATEWAY_ROUTES_FILE` / `./routes.yaml`.
- **Dockerfiles**: use BuildKit secret `id=GIT_AUTH_TOKEN` (not `gh_token`) and `GOEXPERIMENT=jsonv2`. Container images carry no route table; mount `/etc/gateway/gateway.json`.

## Upstream Lura Boundary

- All `internal/lura` and `internal/plugin/*` imports stay behind `//go:build legacy`. Never import them in untagged files.
- Keep these four load-bearing literals intact (behaviour, not branding): `core.KrakendVersion`/`core.KrakendUserAgent` (overwritten at runtime by `rebrand.go`), `KRAKEND_` koanf env prefix, `X-KRAKEND`/`X-Krakend-Completed` (explicitly stripped in `rebrand.go`), and `github.com/devopsfaith/krakend*` keys in `main_legacy.go`'s `aliases` map.
- Never re-add `krakend-usage` (phone-home) or gRPC telemetry exporters.

## Upstream Backend Kinds

- `default`: HTTP passthrough.
- `zap` (`github.com/hanzoai/gateway/zap`): binary ZAP RPC transport.
- `base-network` (`github.com/hanzoai/gateway/base-network`): shard-aware routing over base network services.
- `base_ha` (`github.com/hanzoai/gateway/base_ha`): polls `/_ha/leader`, pins writes and 5s read-your-writes to the elected writer, fail-closed `503` on expired lease + stale poll.
