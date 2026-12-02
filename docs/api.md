# Encling API Reference

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /v1/auth/{provider}/start` | none | Begin Google/GitHub PKCE sign-in |
| `GET /v1/auth/{provider}/callback` | state | Finish provider sign-in, validate invite |
| `POST /v1/auth/token` | PKCE verifier | Exchange one-time code for JWT + refresh token |
| `POST /v1/auth/refresh` | refresh token | Rotate refresh token (reuse revokes family) |
| `POST /v1/auth/logout` | access JWT | Revoke refresh token family |
| `POST /v1/devices` | access JWT | Register device public key (max 3/user) |
| `DELETE /v1/devices/:id` | access JWT | Remove user-owned device and its leases |
| `GET /v1/nodes` | access JWT | List regions, load, health |
| `POST /v1/sessions` | access JWT | Check monthly quota, assign `/32` lease, return config |
| `POST /v1/agent/sync` | Ed25519 node sig | Report load/usage delta, receive active peer list |

## Error Codes
- `400 bad_request`
- `401 token_expired` / `invalid_refresh`
- `403 invite_required` / `quota_exceeded`
- `409 device_limit`
- `429 rate_limited` (with `Retry-After`)
- `503 no_capacity`
