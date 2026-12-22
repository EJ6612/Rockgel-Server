// SPDX-License-Identifier: AGPL-3.0-or-later
// Starts the Rockgel server for the browser checks, with HTTPS in front of it.
//
// The portal's session cookie is Secure, and WebKit drops a Secure cookie on plain http://localhost (Chromium
// and Firefox keep it), so the browsers talk to an HTTPS proxy on 127.0.0.1:18443 with a throwaway
// certificate for localhost and 127.0.0.1. The two names are two origins, which the Cross-Origin-Opener-
// Policy check uses. The server itself listens on 127.0.0.1:18080, where the tests set up accounts.
//
// Needs Go, openssl and a PostgreSQL database for the server to use (ROCKGEL_E2E_DATABASE_URL). The server's
// log goes to e2e/server.log.
"use strict";
const { spawn, execFileSync } = require("child_process");
const fs = require("fs");
const http = require("http");
const https = require("https");
const os = require("os");
const path = require("path");
const { UPSTREAM_PORT, PORTAL_PORT } = require("./tests/config");

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rockgel-e2e-"));
execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
  "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
  "-keyout", path.join(dir, "key.pem"), "-out", path.join(dir, "cert.pem")], { stdio: "ignore" });

const log = fs.openSync(path.join(__dirname, "server.log"), "w");
const server = spawn("go", ["run", "./cmd/rockgel-server"], {
  cwd: path.join(__dirname, ".."),
  stdio: ["ignore", log, log],
  env: {
    ...process.env,
    ROCKGEL_DATABASE_URL: process.env.ROCKGEL_E2E_DATABASE_URL ||
      "postgres://rockgel:rockgel@localhost:5432/rockgel_e2e?sslmode=disable",
    ROCKGEL_ADDR: "127.0.0.1:" + UPSTREAM_PORT,
    ROCKGEL_POW_BITS: "8",
    // Signing in goes through keyed login hashes, as on a real server. The file is kept between local
    // runs, since a database that has used a pepper needs the same one again.
    ROCKGEL_LOGIN_PEPPER_FILE: path.join(__dirname, "login-pepper"),
    ROCKGEL_ACCOUNTS_PER_IP_HOUR: "100000",
    ROCKGEL_SIGN_INS_PER_IP_MINUTE: "100000",
    // Failed sign-ins keep the default limit: they count by username, and each test has its own.
  },
});
server.on("exit", (code) => {
  console.error("rockgel-server stopped (" + code + "); see e2e/server.log");
  process.exit(1);
});

const proxy = https.createServer(
  { key: fs.readFileSync(path.join(dir, "key.pem")), cert: fs.readFileSync(path.join(dir, "cert.pem")) },
  (req, res) => {
    const up = http.request(
      // A new connection for each request (agent: false), so a connection the server has closed is never reused.
      { host: "127.0.0.1", port: UPSTREAM_PORT, method: req.method, path: req.url, headers: req.headers, agent: false },
      (upRes) => {
        res.writeHead(upRes.statusCode, upRes.headers);
        upRes.pipe(res);
      });
    up.on("error", (e) => {
      if (e.code !== "ECONNREFUSED") console.error("proxy: " + req.method + " " + req.url + ": " + e.message); // refused: still starting
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  });
proxy.listen(PORTAL_PORT, "127.0.0.1");

function stop() {
  server.removeAllListeners("exit");
  server.kill("SIGTERM");
  fs.rmSync(dir, { recursive: true, force: true });
  process.exit(0);
}
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
