# Encling Privacy & Data Handling

Write the public privacy policy strictly from this real data flow. Never advertise "no logs" unless it is true and lawful in all served jurisdictions.

| Data | Kept | Retention |
|---|---|---|
| Email & OAuth provider ID | Yes | Account lifetime (or longer if required by law) |
| Monthly byte total (`usage_month`) | Yes | Set by legal review |
| Connection time & source IP | Only as law requires | e.g. CERT-In 180 days if serving India |
| Visited sites, DNS queries, packet content | **No** | None (`unbound` has `log-queries: no`) |
