#!/usr/bin/env node
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
} from "node:crypto";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const jwtPriv = privateKey.export({ type: "pkcs8", format: "pem" });
const jwtPub = publicKey.export({ type: "spki", format: "pem" });

const agentSeed = randomBytes(32);

// Derive raw Ed25519 public key from 32-byte seed using PKCS8 DER prefix.
const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
const agentKeyObj = createPrivateKey({
  key: Buffer.concat([pkcs8Prefix, agentSeed]),
  format: "der",
  type: "pkcs8",
});
const agentPubDer = createPublicKey(agentKeyObj).export({ format: "der", type: "spki" });
const agentPubRaw = agentPubDer.subarray(agentPubDer.length - 32);

console.log("=== JWT_PRIVATE_KEY (wrangler secret put JWT_PRIVATE_KEY) ===");
console.log(jwtPriv.trim());
console.log("\n=== JWT_PUBLIC_KEY (wrangler secret put JWT_PUBLIC_KEY) ===");
console.log(jwtPub.trim());
console.log("\n=== /etc/encling/agent.key (mode 0600 on node) ===");
console.log(agentSeed.toString("base64"));
console.log("\n=== nodes.agent_key (for D1 nodes table) ===");
console.log(agentPubRaw.toString("base64"));
