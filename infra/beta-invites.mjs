#!/usr/bin/env node
import { randomBytes } from "node:crypto";

const count = Number(process.argv[2] ?? "20");
const daysValid = Number(process.argv[3] ?? "30");
const expiresAt = Math.floor(Date.now() / 1000) + daysValid * 86400;

for (let i = 0; i < count; i++) {
  const code = `ENCL-${randomBytes(4).toString("hex").toUpperCase()}`;
  console.log(
    `INSERT INTO invites (code, used_by, expires_at) VALUES ('${code}', NULL, ${expiresAt});`
  );
}
