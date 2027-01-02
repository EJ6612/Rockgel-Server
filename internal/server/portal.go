// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/ej6612/rockgel-server/docs"
	"github.com/jackc/pgx/v5"
)

// The web portal (SRS R12.8; docs/cloud-api.md, Web portal): a small website, built into every server, where
// someone with an account looks up their account and teams and deletes data. It can't create accounts and
// can't read plans. Its pages load nothing from any other host. The password is turned into the login key
// in the browser, by portal.js with the browser's own Web Crypto, so it never reaches the server.

const (
	sessionCookie = "__Host-rockgel_session"
	portalHeader  = "Rockgel-Portal" // every portal request that changes something carries it (a form can't)
)

//go:embed portal/page.html portal/portal.css portal/portal.js
var portalFiles embed.FS

// portal holds the rendered pages, made once when the server starts.
type portal struct {
	app     []byte // /account, /account/teams and /account/delete: one page, filled in by portal.js
	privacy []byte
	terms   []byte
	css     []byte
	js      []byte
}

func newPortal(cfg Config, log *slog.Logger) *portal {
	read := func(name string) []byte {
		b, err := portalFiles.ReadFile("portal/" + name)
		if err != nil {
			panic(err) // embedded at build time
		}
		return b
	}
	text := func(file, builtIn, what string) string {
		if file == "" {
			return builtIn
		}
		b, err := os.ReadFile(file)
		if err != nil {
			log.Error("can't read the "+what+"; using the built-in one", "file", file)
			return builtIn
		}
		return string(b)
	}
	page := template.Must(template.New("page").Parse(string(read("page.html"))))
	render := func(title string, body template.HTML, app bool) []byte {
		var out bytes.Buffer
		if err := page.Execute(&out, map[string]any{
			"Title": title, "Body": body, "App": app, "AppLinks": cfg.AppLinks, "SourceURL": cfg.SourceURL,
		}); err != nil {
			panic(err)
		}
		return out.Bytes()
	}
	return &portal{
		app:     render("Your Rockgel account", "", true),
		privacy: render("Privacy policy", renderMarkdown(text(cfg.PrivacyFile, docs.Privacy, "privacy policy")), false),
		terms:   render("Terms of use", renderMarkdown(text(cfg.TermsFile, docs.Terms, "terms of use")), false),
		css:     read("portal.css"),
		js:      read("portal.js"),
	}
}

func (s *Server) portalRoutes(serverRoute func(string, handler)) {
	// Every portal answer gets the portal's headers, errors included; handlers that answer with something
	// other than JSON set them again with their own type.
	route := func(pattern string, h handler) {
		serverRoute(pattern, func(w http.ResponseWriter, r *http.Request) error {
			portalHeaders(w, "application/json")
			return h(w, r)
		})
	}
	page := func(body func() []byte) handler {
		return func(w http.ResponseWriter, r *http.Request) error {
			portalHeaders(w, "text/html; charset=utf-8")
			_, _ = w.Write(body())
			return nil
		}
	}
	asset := func(ctype string, body func() []byte) handler {
		return func(w http.ResponseWriter, r *http.Request) error {
			portalHeaders(w, ctype)
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write(body())
			return nil
		}
	}
	app := page(func() []byte { return s.portal.app })
	route("GET /account", app)
	route("GET /account/teams", app)
	route("GET /account/delete", app)
	route("GET /privacy", page(func() []byte { return s.portal.privacy }))
	route("GET /terms", page(func() []byte { return s.portal.terms }))
	route("GET /account/assets/portal.css", asset("text/css; charset=utf-8", func() []byte { return s.portal.css }))
	route("GET /account/assets/portal.js", asset("text/javascript; charset=utf-8", func() []byte { return s.portal.js }))

	route("POST /account/session", s.portalSignIn)
	route("GET /account/session/{approval}", s.portalWait)
	route("DELETE /account/session", s.portalSignOut)
	route("GET /account/api/account", s.portalAccount)
	route("GET /account/api/teams", s.portalTeams)
	route("DELETE /account/api/devices/{id}", s.portalSignOutDevice)
	route("DELETE /account/api/teams", s.portalDeleteTeams)
	route("DELETE /account/api/account", s.portalDeleteAccount)
}

// portalCSP: the pages load nothing from any other host and can't be framed (R12.8e). Trusted Types are
// required and no policy may be made, so a script can't be injected through innerHTML, eval and the like:
// portal.js builds pages with createElement and textContent only, and never needs one. Browsers without
// Trusted Types ignore the last two directives. img-src data: is for the icon, which is in the page itself.
const portalCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'self'; " +
	"form-action 'self'; base-uri 'none'; frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'; trusted-types 'none'"

// portalPermissions turns off the browser features the portal never uses, for it and anything it could
// load. Only features every browser that reads the header knows, so none logs a warning.
const portalPermissions = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), " +
	"microphone=(), payment=(), usb=()"

// portalHeaders go on every portal page, asset and call.
//   - Cross-Origin-Opener-Policy: a page on another site that opens the portal, or that the portal links
//     to, gets no handle on its window.
//   - Cross-Origin-Resource-Policy: other sites can't load the portal's pages, script or answers.
func portalHeaders(w http.ResponseWriter, ctype string) {
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Content-Security-Policy", portalCSP)
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", portalPermissions)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Cache-Control", "no-store")
}

// clearSiteData asks the browser to forget what it kept from the portal: its cache and any storage. The
// session cookie is removed separately (setSessionCookie), so this also works where the header isn't known.
func clearSiteData(w http.ResponseWriter) {
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
}

// portalJSON answers a portal API call.
func portalJSON(w http.ResponseWriter, status int, v any) {
	portalHeaders(w, "application/json")
	writeJSON(w, status, v)
}

// requirePortalHeader refuses requests a page on another site could make: they can't add the header.
func requirePortalHeader(r *http.Request) error {
	if r.Header.Get(portalHeader) != "1" {
		return errForbidden("missing " + portalHeader + " header")
	}
	return nil
}

func setSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// startSession makes a portal session for the account, sets its cookie and records the sign-in.
func (s *Server) startSession(ctx context.Context, tx pgx.Tx, w http.ResponseWriter, accountID []byte, ip string) error {
	token := randomBytes(32)
	now := s.now()
	if _, err := exec(ctx, tx, "INSERT INTO portal_sessions (token_hash, account_id, created_at, last_used_at) VALUES ($1, $2, $3, $3)",
		sum256(token), accountID, now); err != nil {
		return err
	}
	if err := s.recordSignIn(ctx, tx, accountID, ip, "web portal"); err != nil {
		return err
	}
	setSessionCookie(w, encode(token), int(PortalMaxAge/time.Second))
	return nil
}

// portalSignIn: the page sends the login key it derived from the password, or the recovery login key.
// 201 with the session cookie; 202 with a code while a signed-in device must approve (R12.5).
func (s *Server) portalSignIn(w http.ResponseWriter, r *http.Request) error {
	if err := requirePortalHeader(r); err != nil {
		return err
	}
	ip := s.clientIP(r)
	if err := s.ipSignIns.check("signin:" + s.limitAddress(r)); err != nil {
		return err
	}
	var req signInRequest
	if err := readJSON(w, r, &req); err != nil {
		return err
	}
	var pending *approvalPending
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		a, recovery, err := s.checkSignIn(ctx, tx, r, req.Username, req.LoginKey, req.RecoveryLoginKey)
		if err != nil {
			return err
		}
		pending = nil
		if a.requireApproval && !recovery {
			p, err := s.newApproval(ctx, tx, a, "portal", ip, nil)
			pending = &p
			return err
		}
		return s.startSession(ctx, tx, w, a.id, ip)
	})
	if err != nil {
		return err
	}
	if pending != nil {
		portalJSON(w, http.StatusAccepted, pending)
		return nil
	}
	portalJSON(w, http.StatusCreated, struct{}{})
	return nil
}

// portalWait: the page asks whether its sign-in was approved. 202 while waiting; 201 with the cookie.
func (s *Server) portalWait(w http.ResponseWriter, r *http.Request) error {
	done := false
	err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		id, accountID, approved, _, ip, err := s.approvalByToken(ctx, tx, r, "portal")
		if err != nil || !approved {
			return err
		}
		if _, err := exec(ctx, tx, "DELETE FROM approvals WHERE id = $1", id); err != nil {
			return err
		}
		done = true
		return s.startSession(ctx, tx, w, accountID, ip)
	})
	if err != nil {
		return err
	}
	if !done {
		portalJSON(w, http.StatusAccepted, pendingBody{"waiting"})
		return nil
	}
	portalJSON(w, http.StatusCreated, struct{}{})
	return nil
}

// session checks the cookie and returns the token's hash and its account, marking the session used. A
// missing, unknown or expired session gives 401, and the page shows the sign-in form.
func (s *Server) session(ctx context.Context, tx pgx.Tx, r *http.Request) ([]byte, *account, error) {
	expired := apiErr(http.StatusUnauthorized, "not signed in")
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, nil, expired
	}
	if err := s.limiter.check("portal:" + encode(sum256([]byte(ck.Value)))); err != nil {
		return nil, nil, err
	}
	token, ok := decode(ck.Value, 32)
	if !ok {
		return nil, nil, expired
	}
	hash := sum256(token)
	var accountID []byte
	var created, used time.Time
	err = tx.QueryRow(ctx, "SELECT account_id, created_at, last_used_at FROM portal_sessions WHERE token_hash = $1", hash).
		Scan(&accountID, &created, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, expired
	}
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	if !used.Add(PortalIdle).After(now) || !created.Add(PortalMaxAge).After(now) {
		_, err := exec(ctx, tx, "DELETE FROM portal_sessions WHERE token_hash = $1", hash)
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, expired
	}
	if _, err := exec(ctx, tx, "UPDATE portal_sessions SET last_used_at = $1 WHERE token_hash = $2", now, hash); err != nil {
		return nil, nil, err
	}
	if _, err := exec(ctx, tx, "UPDATE accounts SET last_used_on = $1 WHERE id = $2 AND last_used_on <> $1", s.today(), accountID); err != nil {
		return nil, nil, err
	}
	a, err := accountByID(ctx, tx, accountID)
	return hash, a, err
}

// portalCall runs fn for a signed-in portal session, in one transaction. Calls that change something must
// carry the portal header, and take the password again ({"currentLoginKey"}).
func (s *Server) portalCall(w http.ResponseWriter, r *http.Request, change bool, fn func(ctx context.Context, tx pgx.Tx, a *account) error) error {
	var p proof
	if change {
		if err := requirePortalHeader(r); err != nil {
			return err
		}
		if err := readJSON(w, r, &p); err != nil {
			return err
		}
	}
	return s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		session, a, err := s.session(ctx, tx, r)
		if err != nil {
			return err
		}
		if change {
			if err := s.checkProof(a, session, p, false); err != nil {
				return err
			}
		}
		return fn(ctx, tx, a)
	})
}

func (s *Server) portalSignOut(w http.ResponseWriter, r *http.Request) error {
	if err := requirePortalHeader(r); err != nil {
		return err
	}
	if ck, err := r.Cookie(sessionCookie); err == nil {
		if token, ok := decode(ck.Value, 32); ok {
			if _, err := s.pool.Exec(r.Context(), "DELETE FROM portal_sessions WHERE token_hash = $1", sum256(token)); err != nil {
				return err
			}
		}
	}
	setSessionCookie(w, "", -1)
	portalHeaders(w, "application/json")
	clearSiteData(w)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) portalAccount(w http.ResponseWriter, r *http.Request) error {
	var body accountBody
	err := s.portalCall(w, r, false, func(ctx context.Context, tx pgx.Tx, a *account) (err error) {
		body, err = s.accountDetails(ctx, tx, a, nil)
		return err
	})
	if err != nil {
		return err
	}
	portalJSON(w, http.StatusOK, body)
	return nil
}

// Team status, from the server's own records only (R12.8b).
type teamMember struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}
type teamStatus struct {
	YourRole string       `json:"yourRole"`
	Members  []teamMember `json:"members"`
	Viewers  int          `json:"viewers"`
	Vendors  []string     `json:"vendors"`
	LastUsed string       `json:"lastUsed"`
	Bytes    int64        `json:"bytes"`
	// The days of the team cloud's backups, newest first (R11.7e, R12.8b).
	CloudBackups []string `json:"cloudBackups"`
}
type vendorShare struct {
	SharedBy []string `json:"sharedBy"`
	LastUsed string   `json:"lastUsed"`
	Bytes    int64    `json:"bytes"`
}
type teamsBody struct {
	Teams        []teamStatus  `json:"teams"`
	VendorShares []vendorShare `json:"vendorShares"`
}

// groupRole names a role on a group mailbox as the team knows it (R11.1).
func groupRole(role string) string {
	switch role {
	case roleOwner:
		return "partner"
	case roleWriter:
		return "coordinator"
	}
	return "viewer"
}

func (s *Server) portalTeams(w http.ResponseWriter, r *http.Request) error {
	body := teamsBody{Teams: []teamStatus{}, VendorShares: []vendorShare{}}
	err := s.portalCall(w, r, false, func(ctx context.Context, tx pgx.Tx, a *account) error {
		var err error
		body, err = teams(ctx, tx, a.id)
		return err
	})
	if err != nil {
		return err
	}
	portalJSON(w, http.StatusOK, body)
	return nil
}

func teams(ctx context.Context, tx pgx.Tx, accountID []byte) (teamsBody, error) {
	body := teamsBody{Teams: []teamStatus{}, VendorShares: []vendorShare{}}
	type box struct {
		id   []byte
		role string
		used time.Time
	}
	collect := func(kind string, roles ...string) ([]box, error) {
		rows, err := tx.Query(ctx, `
			SELECT m.id, g.role, m.last_used_on FROM mailbox_grants g JOIN mailboxes m ON m.id = g.mailbox_id
			WHERE g.account_id = $1 AND m.kind = $2 AND g.role = ANY($3) ORDER BY m.created_at`, accountID, kind, roles)
		if err != nil {
			return nil, err
		}
		var out []box
		for rows.Next() {
			var b box
			if err := rows.Scan(&b.id, &b.role, &b.used); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, b)
		}
		rows.Close()
		return out, rows.Err()
	}
	groups, err := collect(mailboxGroup, roleOwner, roleWriter, roleReader)
	if err != nil {
		return body, err
	}
	for _, g := range groups {
		members, err := mailboxMembers(ctx, tx, g.id)
		if err != nil {
			return body, err
		}
		t := teamStatus{YourRole: groupRole(g.role), Members: []teamMember{}, Vendors: []string{}, LastUsed: g.used.Format("2006-01-02")}
		for _, m := range members.Accounts {
			t.Members = append(t.Members, teamMember{m.Username, groupRole(m.Role)})
		}
		for _, k := range members.Keys {
			if k.Role == roleReader {
				t.Viewers++
			}
		}
		// The team's vendor mailboxes are owned by its partners and coordinator and nobody else; their readers
		// are the vendor accounts the team shares with. Only those this account owns too are shown: anyone can
		// make a group and grant a role on it to an account they know of, so being in a group with someone
		// mustn't show what that person shares elsewhere.
		rows, err := tx.Query(ctx, `
			SELECT v.id FROM mailboxes v JOIN mailbox_grants mine ON mine.mailbox_id = v.id
			WHERE v.kind = 'vendor' AND mine.account_id = $2 AND mine.role = 'owner' AND NOT EXISTS (
				SELECT 1 FROM mailbox_grants o WHERE o.mailbox_id = v.id AND o.role = 'owner' AND NOT EXISTS (
					SELECT 1 FROM mailbox_grants t
					WHERE t.mailbox_id = $1 AND t.account_id = o.account_id AND t.role IN ('owner', 'writer')))`, g.id, accountID)
		if err != nil {
			return body, err
		}
		vendorBoxes, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return body, err
		}
		rows, err = tx.Query(ctx, `
			SELECT DISTINCT a.username FROM mailbox_grants g JOIN accounts a ON a.id = g.account_id
			WHERE g.mailbox_id = ANY($1) AND g.role = 'reader' ORDER BY a.username`, vendorBoxes)
		if err != nil {
			return body, err
		}
		if t.Vendors, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return body, err
		}
		// The space it takes: messages waiting, and the team cloud with its backups (data they share once).
		if err := tx.QueryRow(ctx, `
			SELECT (SELECT coalesce(sum(octet_length(body)), 0) FROM messages WHERE mailbox_id = ANY($1))
			     + (SELECT coalesce(sum(size_bytes), 0) FROM (
			            SELECT data_oid, size_bytes FROM team_clouds WHERE mailbox_id = $2
			            UNION SELECT data_oid, size_bytes FROM team_cloud_backups WHERE mailbox_id = $2) d)`,
			append(vendorBoxes, g.id), g.id).Scan(&t.Bytes); err != nil {
			return body, err
		}
		backups, err := cloudBackups(ctx, tx, g.id)
		if err != nil {
			return body, err
		}
		t.CloudBackups = []string{}
		for _, b := range backups {
			t.CloudBackups = append(t.CloudBackups, b.Day)
		}
		body.Teams = append(body.Teams, t)
	}
	shares, err := collect(mailboxVendor, roleReader)
	if err != nil {
		return body, err
	}
	for _, v := range shares {
		share := vendorShare{LastUsed: v.used.Format("2006-01-02")}
		rows, err := tx.Query(ctx, `
			SELECT a.username FROM mailbox_grants g JOIN accounts a ON a.id = g.account_id
			WHERE g.mailbox_id = $1 AND g.role = 'owner' ORDER BY a.username_lower`, v.id)
		if err != nil {
			return body, err
		}
		if share.SharedBy, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return body, err
		}
		if err := tx.QueryRow(ctx, "SELECT coalesce(sum(octet_length(body)), 0) FROM messages WHERE mailbox_id = $1", v.id).
			Scan(&share.Bytes); err != nil {
			return body, err
		}
		body.VendorShares = append(body.VendorShares, share)
	}
	return body, nil
}

func (s *Server) portalSignOutDevice(w http.ResponseWriter, r *http.Request) error {
	return noContent(w, s.portalCall(w, r, true, func(ctx context.Context, tx pgx.Tx, a *account) error {
		return s.signOutByID(ctx, tx, a, r.PathValue("id"))
	}))
}

// portalDeleteTeams deletes the team's data on the server (R12.7e): every group mailbox the account owns as
// a partner, with its team cloud and backups, and the vendor mailboxes it owns, with their messages. Online sync stops for the whole team;
// every device keeps its plan.
func (s *Server) portalDeleteTeams(w http.ResponseWriter, r *http.Request) error {
	return noContent(w, s.portalCall(w, r, true, func(ctx context.Context, tx pgx.Tx, a *account) error {
		n, err := exec(ctx, tx, `
			DELETE FROM mailboxes m WHERE m.kind IN ('group', 'vendor') AND EXISTS (
				SELECT 1 FROM mailbox_grants g WHERE g.mailbox_id = m.id AND g.account_id = $1 AND g.role = 'owner')
			AND EXISTS (
				SELECT 1 FROM mailbox_grants g JOIN mailboxes p ON p.id = g.mailbox_id
				WHERE g.account_id = $1 AND g.role = 'owner' AND p.kind = 'group')`, a.id)
		if err != nil {
			return err
		}
		if n == 0 {
			return errForbidden("only a partner can delete a team's data")
		}
		_, err = forgetOrphanKeys(ctx, tx)
		return err
	}))
}

func (s *Server) portalDeleteAccount(w http.ResponseWriter, r *http.Request) error {
	err := s.portalCall(w, r, true, func(ctx context.Context, tx pgx.Tx, a *account) error {
		return s.deleteAccount(ctx, tx, a.id)
	})
	if err != nil {
		return err
	}
	setSessionCookie(w, "", -1)
	portalHeaders(w, "application/json")
	clearSiteData(w)
	w.WriteHeader(http.StatusNoContent)
	return nil
}
