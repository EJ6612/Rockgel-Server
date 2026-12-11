// SPDX-License-Identifier: AGPL-3.0-or-later
// The web portal (SRS R12.8). The password is turned into the login key here, with the browser's own Web
// Crypto, exactly as the app does (docs/cloud-api.md, "Keys made from the password"), so the password never
// reaches the server. Everything is built with DOM calls, never from HTML strings, so nothing the server
// returns can run as code.
"use strict";
(function () {
  var main = document.getElementById("main");
  var enc = new TextEncoder();

  // ---- Small helpers -------------------------------------------------------------------------------

  function el(tag, attrs) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") e.textContent = attrs[k];
      else if (k === "class") e.className = attrs[k];
      else e.setAttribute(k, attrs[k]);
    });
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c == null) continue;
      e.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return e;
  }

  function show() {
    main.textContent = "";
    for (var i = 0; i < arguments.length; i++) if (arguments[i]) main.appendChild(arguments[i]);
  }

  function b64url(bytes) {
    var s = "";
    new Uint8Array(bytes).forEach(function (b) { s += String.fromCharCode(b); });
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function api(method, path, body) {
    var opts = { method: method, headers: { "Rockgel-Portal": "1" }, credentials: "same-origin" };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (res) {
      if (res.status === 204) return { status: 204, body: {} };
      return res.json().then(
        function (j) { return { status: res.status, body: j }; },
        function () { return { status: res.status, body: {} }; }
      );
    });
  }

  function failure(res) {
    return (res.body && res.body.error) || "Something went wrong (" + res.status + "). Try again.";
  }

  function day(text) {
    // A date alone ("2027-04-01") is a day, not midnight UTC: show it as that day wherever the browser is.
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
    var d = m ? new Date(+m[1], m[2] - 1, +m[3]) : new Date(text);
    return isNaN(d) ? text : d.toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
  }

  function time(text) {
    var d = new Date(text);
    return isNaN(d) ? text : d.toLocaleString();
  }

  function size(bytes) {
    if (bytes < 1024) return bytes + " bytes";
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / 1048576).toFixed(1) + " MB";
  }

  // ---- Keys from the password (docs/cloud-api.md) ---------------------------------------------------

  function sha256(text) { return crypto.subtle.digest("SHA-256", enc.encode(text)); }

  function hkdf(master, label) {
    return crypto.subtle.importKey("raw", master, "HKDF", false, ["deriveBits"]).then(function (k) {
      return crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(label) }, k, 256);
    });
  }

  // loginKey derives the login key from the password, or with recovery set, the recovery login key from the
  // recovery code.
  function loginKey(username, secret, recovery) {
    var lower = username.toLowerCase();
    var saltText = recovery ? "rockgel/account/recovery/v1/" + lower : "rockgel/account/v1/" + lower;
    var input = recovery ? secret.replace(/[\s-]/g, "").toUpperCase() : secret.normalize("NFC");
    return Promise.all([
      sha256(saltText),
      crypto.subtle.importKey("raw", enc.encode(input), "PBKDF2", false, ["deriveBits"])
    ]).then(function (r) {
      return crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: r[0], iterations: 600000 }, r[1], 256);
    }).then(function (master) {
      return hkdf(master, recovery ? "rockgel/account/recovery-login" : "rockgel/account/login");
    }).then(b64url);
  }

  // ---- Signing in -----------------------------------------------------------------------------------

  function signInPage(message) {
    var recovery = false;
    var user = el("input", { type: "text", id: "username", autocomplete: "username", autocapitalize: "none", spellcheck: "false", required: "" });
    var secret = el("input", { type: "password", id: "secret", autocomplete: "current-password", required: "" });
    var secretLabel = el("label", { for: "secret", text: "Password" });
    var status = el("p", { class: "error", role: "alert" });
    if (message) status.textContent = message;
    var submit = el("button", { type: "submit", text: "Sign in" });
    var toggle = el("button", { type: "button", class: "link", text: "Use recovery code instead" });
    toggle.addEventListener("click", function () {
      recovery = !recovery;
      secretLabel.textContent = recovery ? "Recovery code" : "Password";
      secret.type = recovery ? "text" : "password";
      secret.autocomplete = recovery ? "off" : "current-password";
      toggle.textContent = recovery ? "Use password instead" : "Use recovery code instead";
    });
    var form = el("form", {},
      el("label", { for: "username", text: "Username" }), user, secretLabel, secret,
      el("div", {}, submit), el("p", {}, toggle), status);
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      submit.disabled = true;
      status.className = "note";
      status.textContent = "Checking… this takes a few seconds.";
      loginKey(user.value.trim(), secret.value, recovery).then(function (key) {
        var body = { username: user.value.trim() };
        body[recovery ? "recoveryLoginKey" : "loginKey"] = key;
        return api("POST", "/account/session", body);
      }).then(function (res) {
        if (res.status === 201) return start();
        if (res.status === 202) return waitPage(res.body);
        submit.disabled = false;
        status.className = "error";
        status.textContent = failure(res);
      }).catch(function () {
        submit.disabled = false;
        status.className = "error";
        status.textContent = "This browser couldn't do the sign-in. Try an up-to-date browser.";
      });
    });
    show(el("h1", { text: "Sign in to your Rockgel account" }),
      el("p", {}, "See your account, your devices and your wedding team, and delete what the server holds. ",
        "Your password is processed in this browser and never sent."),
      form,
      el("p", { class: "note", text: "No account? Accounts are created in the Rockgel app. Viewers don't need one." }));
    user.focus();
  }

  // waitPage shows the code while a signed-in device must approve (R12.5).
  function waitPage(pending) {
    var status = el("p", { class: "note", text: "Waiting for approval…" });
    show(el("h1", { text: "Approve this sign-in in the app" }),
      el("p", { text: "Open Rockgel on one of your signed-in devices. Approve only if it shows this code:" }),
      el("p", { class: "code", text: pending.code }), status,
      el("p", { class: "note", text: "The request ends after 10 minutes. With no signed-in device left, sign in with your recovery code instead." }));
    var timer = setInterval(function () {
      api("GET", "/account/session/" + encodeURIComponent(pending.approval)).then(function (res) {
        if (res.status === 202) return;
        clearInterval(timer);
        if (res.status === 201) start();
        else signInPage(res.status === 410 ? "The sign-in was declined or has expired." : failure(res));
      });
    }, 3000);
  }

  // ---- Asking for the password again before a change ------------------------------------------------

  // confirmWithPassword adds a password field under parent; on confirm it derives the login key and calls
  // act(key), which returns a promise of an API response.
  function confirmWithPassword(parent, username, label, danger, act, done) {
    var old = parent.querySelector(".confirm");
    if (old) old.remove();
    var pw = el("input", { type: "password", autocomplete: "current-password" });
    var status = el("p", { class: "error", role: "alert" });
    var ok = el("button", { type: "submit", class: danger ? "danger" : "", text: label });
    var cancel = el("button", { type: "button", class: "secondary", text: "Cancel" });
    var form = el("form", { class: "confirm" }, el("label", { text: "Enter your password to confirm" }), pw,
      el("div", {}, ok, cancel), status);
    cancel.addEventListener("click", function () { form.remove(); });
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      ok.disabled = true;
      status.className = "note";
      status.textContent = "Checking…";
      loginKey(username, pw.value, false).then(act).then(function (res) {
        if (res.status === 204) return done();
        if (res.status === 401 && res.body.error === "not signed in") return signInPage("Your session ended. Sign in again.");
        ok.disabled = false;
        status.className = "error";
        status.textContent = failure(res);
      });
    });
    parent.appendChild(form);
    pw.focus();
  }

  // ---- Pages ----------------------------------------------------------------------------------------

  function accountPage(acct) {
    var devices = el("table", {}, el("tr", {}, el("th", { text: "Device" }), el("th", { text: "Signed in" }),
      el("th", { text: "Last used" }), el("th", {})));
    var deviceBox = el("div", {});
    acct.devices.forEach(function (d) {
      var btn = el("button", { type: "button", class: "secondary", text: "Sign out" });
      btn.addEventListener("click", function () {
        confirmWithPassword(deviceBox, acct.username, "Sign out " + d.name, true, function (key) {
          return api("DELETE", "/account/api/devices/" + encodeURIComponent(d.id), { currentLoginKey: key });
        }, start);
      });
      devices.appendChild(el("tr", {},
        el("td", {}, d.name, el("br"), el("span", { class: "note", text: d.platform === "ios" ? "iPhone or iPad" : d.platform === "android" ? "Android" : "Other" })),
        el("td", { text: day(d.signedInAt) }), el("td", { text: day(d.lastUsed) }), el("td", {}, btn)));
    });
    var signIns = el("table", {}, el("tr", {}, el("th", { text: "When" }), el("th", { text: "IP address" }), el("th", { text: "Device" })));
    acct.signIns.forEach(function (s) {
      signIns.appendChild(el("tr", {}, el("td", { text: time(s.at) }), el("td", { text: s.ip }), el("td", { text: s.via })));
    });
    show(el("h1", { text: acct.username }),
      el("table", {},
        el("tr", {}, el("th", { text: "Signed up" }), el("td", { text: day(acct.createdAt) })),
        el("tr", {}, el("th", { text: "Require approval in the app" }),
          el("td", { text: acct.requireApproval ? "On" : "Off (change it in the app, on Profile)" }))),
      el("h2", { text: "Devices" }),
      acct.devices.length ? devices : el("p", { text: "No device is signed in." }),
      el("p", { class: "note", text: "Signing a device out cuts it off at once. It keeps its copy of the plan, and your team moves to a new key so it gets no new changes." }),
      deviceBox,
      el("h2", { text: "Sign-ins in the last 30 days" }),
      acct.signIns.length ? signIns : el("p", { text: "None." }),
      el("p", { class: "note", text: "If you see a sign-in that wasn't you, change your password in the app and sign out any device you don't know." }));
  }

  function teamsPage(acct, data) {
    var parts = [el("h1", { text: "Your wedding teams" }),
      el("p", { class: "note", text: "This is what the server itself knows. Couples' names, the wedding date and the plan are encrypted on your devices, so they never appear here." })];
    if (!data.teams.length && !data.vendorShares.length) {
      parts.push(el("p", { text: "You're not in any team that syncs through this server." }));
    }
    data.teams.forEach(function (t, i) {
      var members = el("table", {}, el("tr", {}, el("th", { text: "Username" }), el("th", { text: "Role" })));
      t.members.forEach(function (m) { members.appendChild(el("tr", {}, el("td", { text: m.username }), el("td", { text: m.role }))); });
      parts.push(el("div", { class: "box" },
        el("h2", { text: "Team " + (i + 1) + " (you're a " + t.yourRole + ")" }), members,
        el("p", { text: "Viewers: " + t.viewers }),
        el("p", { text: "Vendors: " + (t.vendors.length ? t.vendors.join(", ") : "none") }),
        el("p", { text: "Last activity: " + day(t.lastUsed) + " · Data waiting on the server: " + size(t.bytes) })));
    });
    data.vendorShares.forEach(function (v) {
      parts.push(el("div", { class: "box" },
        el("h2", { text: "Shared with you as a vendor" }),
        el("p", { text: "By: " + v.sharedBy.join(", ") }),
        el("p", { text: "Last activity: " + day(v.lastUsed) + " · Data waiting on the server: " + size(v.bytes) })));
    });
    show.apply(null, parts);
  }

  function deletePage(acct, data) {
    var isPartner = data.teams.some(function (t) { return t.yourRole === "partner"; });
    function section(title, text, label, path, after) {
      var box = el("div", { class: "box" });
      var btn = el("button", { type: "button", class: "danger", text: label });
      btn.addEventListener("click", function () {
        confirmWithPassword(box, acct.username, label, true, function (key) {
          return api("DELETE", path, { currentLoginKey: key });
        }, after);
      });
      box.appendChild(el("h2", { text: title }));
      text.forEach(function (t) { box.appendChild(el("p", { text: t })); });
      box.appendChild(btn);
      return box;
    }
    function deleted(what) {
      return function () { show(el("h1", { text: "Deleted" }), el("p", { class: "ok", text: what })); };
    }
    show(el("h1", { text: "Delete your data" }),
      el("p", { text: "Each of these happens at once and can't be undone. The server keeps no backup copies." }),
      section("Delete my cloud backups",
        ["Deletes every cloud backup of your account. Your plan on your devices isn't touched."],
        "Delete my backups", "/account/api/backups", deleted("Your cloud backups were deleted.")),
      isPartner ? section("Delete my team's data on the server",
        ["Deletes your team's mailboxes and messages from the server. Online sync stops for the whole team, including the other partner, the Day-of Coordinator, viewers and vendors.",
          "Everyone keeps the plan on their devices, and a partner can start a new team from it."],
        "Delete the team's data", "/account/api/teams", deleted("Your team's data was deleted from the server.")) : null,
      section("Delete my account",
        ["Deletes, at once and with no way back: your username, keys, keyring, devices, sign-in history, cloud backups, personal inbox and your access to every team. If you're your team's last partner, the team's data on the server goes too.",
          "It can't reach copies on devices: your plan, with your name and changes, stays on the other members' devices, and on yours until you delete it in the app."],
        "Delete my account", "/account/api/account", function () {
          document.getElementById("nav").hidden = true;
          show(el("h1", { text: "Your account was deleted" }), el("p", { class: "ok", text: "Everything the server held for it is gone." }));
        }));
  }

  // ---- Start ----------------------------------------------------------------------------------------

  function start() {
    var path = location.pathname.replace(/\/$/, "");
    api("GET", "/account/api/account").then(function (res) {
      if (res.status === 401) {
        document.getElementById("nav").hidden = true;
        return signInPage();
      }
      if (res.status !== 200) return show(el("p", { class: "error", text: failure(res) }));
      var acct = res.body;
      var nav = document.getElementById("nav");
      nav.hidden = false;
      Array.prototype.forEach.call(nav.querySelectorAll("a"), function (a) {
        if (a.getAttribute("href") === path) a.setAttribute("aria-current", "page");
        else a.removeAttribute("aria-current");
      });
      if (path === "/account") return accountPage(acct);
      return api("GET", "/account/api/teams").then(function (t) {
        if (t.status !== 200) return show(el("p", { class: "error", text: failure(t) }));
        if (path === "/account/teams") teamsPage(acct, t.body);
        else deletePage(acct, t.body);
      });
    }).catch(function () {
      show(el("p", { class: "error", text: "Couldn't reach the server. Check your connection and reload." }));
    });
  }

  document.getElementById("signout").addEventListener("click", function () {
    api("DELETE", "/account/session").then(function () {
      document.getElementById("nav").hidden = true;
      signInPage();
    });
  });
  if (!window.crypto || !crypto.subtle) {
    show(el("p", { class: "error", text: "This page needs a secure (https) connection and an up-to-date browser." }));
    return;
  }
  start();
})();
