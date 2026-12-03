# Security Policy

## Reporting a vulnerability

Report vulnerabilities privately through either channel:

- **Email (PGP-encrypted):** Send details to [security@hanzo.ai](mailto:security@hanzo.ai) encrypted with our official OpenPGP key at [`https://hanzo.ai/.well-known/pgp-key.txt`](https://hanzo.ai/.well-known/pgp-key.txt) (Key ID `CD997C8ABC55F93B`, fingerprint `F6FC 5F62 44E9 2310 E219 2239 CD99 7C8A BC55 F93B`, also published via RFC 9116 at [`https://hanzo.ai/.well-known/security.txt`](https://hanzo.ai/.well-known/security.txt)).
- **GitHub Security Advisories:** Submit a private report directly at [`https://github.com/hanzoai/gateway/security/advisories/new`](https://github.com/hanzoai/gateway/security/advisories/new).

We respond within 48 hours. Critical issues receive same-day acknowledgment.

## Scope

This policy covers code in this repository. For the broader Hanzo platform threat model, see [hanzoai/HIPs](https://github.com/hanzoai/HIPs).

## Sandbox boundary

`gateway` is the only Hanzo service that writes identity headers from JWTs — every client-supplied `X-User-*`, `X-Org-Id`, and `X-Roles` header is stripped unconditionally before processing. JWT validation runs against the Hanzo IAM JWKS endpoint, and rate limiting / circuit breakers isolate failures so a misbehaving client or downstream cannot affect other tenants.

For runtime sandbox guarantees, see HIP-0105 (in-process extension runtimes).
