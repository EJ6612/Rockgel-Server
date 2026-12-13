// SPDX-License-Identifier: AGPL-3.0-or-later
"use strict";
// The invite's secret is in the address after the "#", which browsers never send to a server (R11.6d).
// This script reads it here and hands it to the app; it sends nothing anywhere (the page's CSP forbids it).
(function () {
  var show = function (id) { document.getElementById(id).hidden = false; };
  var m = /^#v2\.(partner|coordinator|viewer|vendor)\.([A-Za-z0-9_-]{43})$/.exec(location.hash);
  if (!m) {
    show("bad");
    return;
  }
  // The server's address is this page's, without the final /join (docs/sync-protocol.md, "The invite").
  var server = location.origin + location.pathname.replace(/\/join\/?$/, "");
  document.getElementById("open").href =
    "rockgel://join/v2?server=" + encodeURIComponent(server) + "&r=" + m[1] + "&s=" + m[2];
  // The role isn't secret: it lets the page say whether an account is needed (R12.1a).
  var names = { partner: "a partner", coordinator: "the Day-of Coordinator", viewer: "a viewer", vendor: "a vendor" };
  document.getElementById("role").textContent = names[m[1]];
  show(m[1] === "viewer" ? "no-account" : "account");
  var copy = document.getElementById("copy");
  if (navigator.clipboard) {
    copy.addEventListener("click", function () {
      navigator.clipboard.writeText(location.href).then(
        function () { copy.textContent = "Copied"; },
        function () { copy.textContent = "Couldn't copy: copy the address bar instead"; }
      );
    });
  } else {
    copy.hidden = true;
  }
  show("ok");
})();
