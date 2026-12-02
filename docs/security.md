# Encling Security Controls

| Threat | Mitigation |
|---|---|
| Stolen refresh token | Hashed in D1, rotated on every use, reuse revokes entire `family` |
| Fake node | Ed25519 signed `POST /v1/agent/sync`, ±60s timestamp window, nonce table |
| Leaked database | Only hashed refresh tokens & public keys stored; zero private keys |
| DNS or IPv6 leak | Local Unbound DNS (`10.8.0.1`), `::/0` captured and dropped in v1 |
| Exit IP abuse | Invite-only beta, 20 GB/month quota, TCP port 25 blocked, client-to-client dropped |
| Desktop privilege escalation | Unprivileged Tauri UI communicates via length-prefixed JSON; helper rejects `PostUp`/`PreUp` and never invokes a shell |
