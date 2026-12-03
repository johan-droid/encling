# Encling API Reference

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /health` | none | Control-plane & healthy node counts |
| `GET /v1/auth/{provider}/start` | none | Begin Google/GitHub PKCE sign-in |
| `GET /v1/auth/{provider}/callback` | state | Finish provider sign-in, validate invite |
| `POST /v1/auth/token` | PKCE verifier | Exchange one-time code for JWT + refresh token |
| `POST /v1/auth/refresh` | refresh token | Rotate refresh token (reuse revokes family; rejects suspended users) |
| `POST /v1/auth/logout` | access JWT | Revoke refresh token family |
| `GET /v1/devices` | access JWT | List devices owned by the authenticated user |
| `POST /v1/devices` | access JWT | Register device public key (max 3/user) |
| `DELETE /v1/devices/:id` | access JWT | Remove user-owned device and its leases |
| `GET /v1/nodes` | access JWT | List regions, load, health (`last_seen <= 60s`) |
| `POST /v1/sessions` | access JWT | Check monthly quota, assign `/32` lease, return tunnel config |
| `POST /v1/agent/sync` | Ed25519 node sig | Idempotent usage delta reporting + active peer list |
| `POST /v1/admin/nodes` | `ENROLL_ADMIN_TOKEN` | Enroll or update a WireGuard exit node |
| `POST /v1/admin/nodes/:id/rotate-key` | `ENROLL_ADMIN_TOKEN` | Rotate node WireGuard or Ed25519 agent key |
| `DELETE /v1/admin/nodes/:id` | `ENROLL_ADMIN_TOKEN` | Remove node and cascade-delete leases/nonces/usage events |
| `GET /v1/admin/nodes/:id/health` | `ENROLL_ADMIN_TOKEN` | Inspect node health, `seq`, active leases, monthly egress |
| `POST /v1/admin/users/:id/status` | `ENROLL_ADMIN_TOKEN` | Set user `active` or `suspended`, log `audit_log`, revoke refresh tokens on suspend |

## Error Codes
- `400 bad_request`
- `401 token_expired` / `invalid_refresh` / `unauthorized`
- `403 invite_required` / `quota_exceeded` / `account_suspended`
- `404` (`Device not found` / `Node not found` / `User not found`)
- `409 device_limit`
- `429 rate_limited` (with `Retry-After`)
- `503 no_capacity` / `not_configured`
