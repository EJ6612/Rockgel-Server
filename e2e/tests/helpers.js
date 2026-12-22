// SPDX-License-Identifier: AGPL-3.0-or-later
// Sets up accounts the way the app does (docs/cloud-api.md), straight against the server.
"use strict";
const crypto = require("crypto");
const { UPSTREAM } = require("./config");

const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
const sha256 = (data) => crypto.createHash("sha256").update(data).digest();

// A login key, or the recovery login key, as in "Keys made from the password".
function loginKey(username, secret, recovery) {
  const lower = username.toLowerCase();
  const salt = sha256((recovery ? "rockgel/account/recovery/v1/" : "rockgel/account/v1/") + lower);
  const input = recovery ? secret.replace(/[\s-]/g, "").toUpperCase() : secret.normalize("NFC");
  const master = crypto.pbkdf2Sync(input, salt, 600000, 32, "sha256");
  return Buffer.from(crypto.hkdfSync("sha256", master, Buffer.alloc(32),
    recovery ? "rockgel/account/recovery-login" : "rockgel/account/login", 32));
}

// api calls the server with a device key; it returns the status and the parsed body.
async function api(method, path, key, body, headers = {}) {
  const opts = { method, headers: { ...headers } };
  if (key) opts.headers.Authorization = "Bearer " + key;
  if (body instanceof Uint8Array) {
    opts.body = body;
    opts.headers["Content-Type"] = "application/octet-stream";
  } else if (body !== undefined) {
    opts.body = JSON.stringify(body);
    opts.headers["Content-Type"] = "application/json";
  }
  const res = await fetch(UPSTREAM + path, opts);
  const text = await res.text();
  // A team cloud comes back as bytes; only JSON answers are parsed.
  const json = (res.headers.get("Content-Type") || "").startsWith("application/json");
  return { status: res.status, body: text && json ? JSON.parse(text) : {} };
}

function solvePow(challenge, bits) {
  const c = Buffer.from(challenge, "base64url");
  const counter = Buffer.alloc(8);
  for (let i = 0n; ; i++) {
    counter.writeBigUInt64BE(i);
    const h = sha256(Buffer.concat([Buffer.from("rockgel/account/pow"), c, counter]));
    let ok = true;
    for (let b = 0; b < bits && ok; b++) ok = (h[b >> 3] & (0x80 >> (b & 7))) === 0;
    if (ok) return b64(counter);
  }
}

const PASSWORD = "purple tulips at noon";
const RECOVERY = "ABCD-2345-EFGH-6789-JKLM-2345";

// createAccount makes an account with one device, "Test phone", and returns its details. The wrapped keys
// and keyring are random bytes: the portal never opens them.
async function createAccount(prefix) {
  const username = (prefix + crypto.randomBytes(4).toString("hex")).slice(0, 30);
  const deviceKey = crypto.randomBytes(32);
  const ch = await api("GET", "/v2/accounts/challenge");
  if (ch.status !== 200) throw new Error("challenge: " + ch.status);
  const res = await api("POST", "/v2/accounts", null, {
    username,
    challenge: ch.body.challenge,
    counter: solvePow(ch.body.challenge, ch.body.bits),
    loginKeyHash: b64(sha256(loginKey(username, PASSWORD, false))),
    recoveryKeyHash: b64(sha256(loginKey(username, RECOVERY, true))),
    wrappedByPassword: b64(crypto.randomBytes(61)),
    wrappedByRecovery: b64(crypto.randomBytes(61)),
    keyring: b64(crypto.randomBytes(200)),
    device: { id: b64(crypto.randomBytes(16)), keyHash: b64(sha256(deviceKey)), name: "Test phone", platform: "android" },
  });
  if (res.status !== 201) throw new Error("create account: " + res.status + " " + JSON.stringify(res.body));
  return { id: res.body.accountId, username, password: PASSWORD, recoveryCode: RECOVERY, key: b64(deviceKey) };
}

module.exports = { api, createAccount, b64 };
