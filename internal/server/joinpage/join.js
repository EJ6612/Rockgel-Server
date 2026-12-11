"use strict";
// The invite's secret is in the address after the "#", which browsers never send to a server (R11.6d).
// This script reads it here and hands it to the app; it sends nothing anywhere (the page's CSP forbids it).
(function () {
  var show = function (id) { document.getElementById(id).hidden = false; };
  var m = /^#v1\.([A-Za-z0-9_-]{43})$/.exec(location.hash);
  if (!m) {
    show("bad");
    return;
  }
  // The server's address is this page's, without the final /join (docs/sync-protocol.md, "The invite").
  var server = location.origin + location.pathname.replace(/\/join\/?$/, "");
  document.getElementById("open").href =
    "rockgel://join/v1?server=" + encodeURIComponent(server) + "&s=" + m[1];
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
