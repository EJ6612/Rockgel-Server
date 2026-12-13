// SPDX-License-Identifier: AGPL-3.0-or-later
// Where the server under test listens (server.js).
module.exports = {
  UPSTREAM_PORT: 18080, // the Rockgel server, plain HTTP: the tests set up accounts here
  PORTAL_PORT: 18443, // HTTPS in front of it, for the browsers
  UPSTREAM: "http://127.0.0.1:18080",
  PORTAL: "https://127.0.0.1:18443",
  OTHER_ORIGIN: "https://localhost:18443", // the same server under another origin
};
