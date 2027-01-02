// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Accounts (SRS R12; docs/cloud-api.md, Accounts). The password and the recovery code never reach the server:
// devices send keys derived from them, and the server stores only SHA-256 of those. The keyring, which holds
// the account's team secrets, is encrypted with a key the server never has.

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9_]{3,30}$`)

// maxWrappedBytes bounds a wrapped account key: a version byte, a nonce, 32 bytes and a tag, with room to spare.
const maxWrappedBytes = 256

// keyringAnswer is what an answer holding a keyring may take, with its base64url and JSON forms (Server.hold).
const keyringAnswer = 2 * MaxKeyringBytes

// Request and response bodies (docs/cloud-api.md).
type deviceBody struct {
	ID       string `json:"id"`
	KeyHash  string `json:"keyHash"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
}
type createAccountRequest struct {
	Username          string     `json:"username"`
	Challenge         string     `json:"challenge"`
	Counter           string     `json:"counter"`
	LoginKeyHash      string     `json:"loginKeyHash"`
	RecoveryKeyHash   string     `json:"recoveryKeyHash"`
	WrappedByPassword string     `json:"wrappedByPassword"`
	WrappedByRecovery string     `json:"wrappedByRecovery"`
	Keyring           string     `json:"keyring"`
	Device            deviceBody `json:"device"`
}
type accountCreated struct {
	AccountID      string `json:"accountId"`
	KeyringVersion int64  `json:"keyringVersion"`
}
type challengeBody struct {
	Challenge string `json:"challenge"`
	Bits      int    `json:"bits"`
	ExpiresAt string `json:"expiresAt"`
}
type signInRequest struct {
	Username         string     `json:"username"`
	LoginKey         string     `json:"loginKey"`
	RecoveryLoginKey string     `json:"recoveryLoginKey"`
	Device           deviceBody `json:"device"`
}
type signedIn struct {
	AccountID         string `json:"accountId"`
	WrappedByPassword string `json:"wrappedByPassword,omitempty"`
	WrappedByRecovery string `json:"wrappedByRecovery,omitempty"`
	Keyring           string `json:"keyring"`
	KeyringVersion    int64  `json:"keyringVersion"`
}
type approvalPending struct {
	Approval  string `json:"approval"`
	Code      string `json:"code"`
	ExpiresAt string `json:"expiresAt"`
}
type deviceInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Platform   string `json:"platform"`
	SignedInAt string `json:"signedInAt"`
	LastUsed   string `json:"lastUsed"`
	Current    bool   `json:"current"`
}
type signInInfo struct {
	At  string `json:"at"`
	IP  string `json:"ip"`
	Via string `json:"via"`
}
type accountBody struct {
	AccountID       string       `json:"accountId"`
	Username        string       `json:"username"`
	CreatedAt       string       `json:"createdAt"`
	RequireApproval bool         `json:"requireApproval"`
	Devices         []deviceInfo `json:"devices"`
	SignIns         []signInInfo `json:"signIns"`
}
type keyringBody struct {
	Keyring        string `json:"keyring"`
	KeyringVersion int64  `json:"keyringVersion"`
}
type keyringPut struct {
	Keyring     string `json:"keyring"`
	BaseVersion int64  `json:"baseVersion"`
}
type keyringConflict struct {
	Error          string `json:"error"`
	KeyringVersion int64  `json:"keyringVersion"`
}

// proof is the password, or the recovery code, given again to confirm a change (R12.6, R12.7a).
type proof struct {
	CurrentLoginKey  string `json:"currentLoginKey"`
	RecoveryLoginKey string `json:"recoveryLoginKey"`
}
type passwordPut struct {
	proof
	NewLoginKeyHash   string `json:"newLoginKeyHash"`
	WrappedByPassword string `json:"wrappedByPassword"`
}
type recoveryPut struct {
	proof
	RecoveryKeyHash   string `json:"recoveryKeyHash"`
	WrappedByRecovery string `json:"wrappedByRecovery"`
}
type settingsPut struct {
	proof
	RequireApproval *bool `json:"requireApproval"`
}
type renameDevice struct {
	Name string `json:"name"`
}
type approvalInfo struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Code      string `json:"code"`
	ExpiresAt string `json:"expiresAt"`
}
type approvalList struct {
	Approvals []approvalInfo `json:"approvals"`
}
type approvalAnswer struct {
	Approve *bool `json:"approve"`
}

// account is one row of the accounts table.
type account struct {
	id, loginHash, recoveryHash []byte
	username, lower             string
	wrappedPassword             []byte
	wrappedRecovery             []byte
	keyring                     []byte
	keyringVersion              int64
	requireApproval             bool
	createdOn                   time.Time
}

const accountColumns = `id, username, username_lower, login_hash, recovery_hash, wrapped_password, wrapped_recovery,
	keyring, keyring_version, require_approval, created_on`

func scanAccount(row pgx.Row) (*account, error) {
	var a account
	err := row.Scan(&a.id, &a.username, &a.lower, &a.loginHash, &a.recoveryHash, &a.wrappedPassword,
		&a.wrappedRecovery, &a.keyring, &a.keyringVersion, &a.requireApproval, &a.createdOn)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &a, err
}

func accountByName(ctx context.Context, tx pgx.Tx, lower string) (*account, error) {
	return scanAccount(tx.QueryRow(ctx, "SELECT "+accountColumns+" FROM accounts WHERE username_lower = $1 FOR UPDATE", lower))
}

func accountByID(ctx context.Context, tx pgx.Tx, id []byte) (*account, error) {
	a, err := scanAccount(tx.QueryRow(ctx, "SELECT "+accountColumns+" FROM accounts WHERE id = $1 FOR UPDATE", id))
	if err == nil && a == nil {
		return nil, errUnauthorized() // deleted while the request was on its way
	}
	return a, err
}

// device is a device signing in, from a request.
type device struct {
	id, keyHash    []byte
	name, platform string
}

func parseDevice(d deviceBody) (device, error) {
	id, ok := decode(d.ID, 16)
	if !ok {
		return device{}, errBadRequest("device id must be 16 bytes, base64url")
	}
	keyHash, ok := decode(d.KeyHash, 32)
	if !ok {
		return device{}, errBadRequest("device keyHash must be 32 bytes, base64url")
	}
	name, err := deviceName(d.Name)
	if err != nil {
		return device{}, err
	}
	switch d.Platform {
	case "android", "ios", "other":
	default:
		return device{}, errBadRequest("platform must be android, ios or other")
	}
	return device{id, keyHash, name, d.Platform}, nil
}

// deviceName checks a device's name: 1 to 40 characters, no control characters.
func deviceName(text string) (string, error) {
	name := strings.TrimSpace(text)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxDeviceName ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", errBadRequest(fmt.Sprintf("device name must be 1 to %d characters", MaxDeviceName))
	}
	return name, nil
}

func decodeBlob(text string, limit int, what string) ([]byte, error) {
	if text == "" || len(text) > limit*4/3+4 {
		return nil, errBadRequest(what + " is missing or too large")
	}
	b, err := decodeAny(text)
	if err != nil || len(b) == 0 || len(b) > limit {
		return nil, errBadRequest(what + " is missing or too large")
	}
	return b, nil
}

func decodeHash(text, what string) ([]byte, error) {
	b, ok := decode(text, 32)
	if !ok {
		return nil, errBadRequest(what + " must be 32 bytes, base64url")
	}
	return b, nil
}

// challenges holds the proof-of-work challenges handed out and not yet used, in memory only.
type challenges struct {
	mu   sync.Mutex
	open map[string]time.Time
}

func (c *challenges) issue(now time.Time) (string, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open == nil {
		c.open = map[string]time.Time{}
	}
	if len(c.open) >= maxOpenChallenges {
		for k, exp := range c.open {
			if !exp.After(now) {
				delete(c.open, k)
			}
		}
		if len(c.open) >= maxOpenChallenges {
			return "", time.Time{}, apiErr(http.StatusServiceUnavailable, "too many accounts are being created; try again later")
		}
	}
	text := encode(randomBytes(16))
	exp := now.Add(ChallengeTTL)
	c.open[text] = exp
	return text, exp, nil
}

// use removes the challenge and says whether it was open and unexpired: each works once (R12.2c).
func (c *challenges) use(text string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.open[text]
	delete(c.open, text)
	return ok && exp.After(now)
}

// powOK checks the proof of work: SHA-256("rockgel/account/pow" || challenge || counter) starts with bits
// zero bits.
func powOK(challenge, counter []byte, bits int) bool {
	h := sha256.New()
	h.Write([]byte("rockgel/account/pow"))
	h.Write(challenge)
	h.Write(counter)
	sum := h.Sum(nil)
	for i := 0; i < bits; i++ {
		if sum[i/8]&(0x80>>(i%8)) != 0 {
			return false
		}
	}
	return true
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// sixDigits is a random 6-digit code for an approval (R12.5b).
func sixDigits() string {
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(randomBytes(8))%1_000_000)
}

// challenge hands out a proof-of-work challenge for creating an account.
func (s *Server) challenge(w http.ResponseWriter, r *http.Request) error {
	if err := s.ipSignIns.check("challenge:" + s.limitAddress(r)); err != nil {
		return err
	}
	text, exp, err := s.challenges.issue(s.now())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, challengeBody{text, s.powBits, exp.UTC().Format(time.RFC3339Nano)})
	return nil
}

// createAccount makes an account and signs in its first device (R12.2). Only the app can do the proof of
// work, and each IP address can make a few accounts an hour, so accounts can't be made in bulk (R12.2c).
func (s *Server) createAccount(w http.ResponseWriter, r *http.Request) error {
	ip := s.clientIP(r)
	undo, err := s.ipAccounts.take(s.limitAddress(r))
	if err != nil {
		return err
	}
	created := false
	defer func() {
		if !created {
			undo() // only accounts actually made count
		}
	}()
	size, err := claimedSize(r, MaxKeyringBytes*2)
	if err != nil {
		return err
	}
	release, err := s.hold(w, r, payer{ip: s.limitAddress(r)}, size)
	if err != nil {
		return err
	}
	defer release()
	var req createAccountRequest
	if err := readJSONLimit(w, r, &req, MaxKeyringBytes*2); err != nil {
		return err
	}
	if !usernamePattern.MatchString(req.Username) {
		return errBadRequest("a username is 3 to 30 letters, digits or underscores")
	}
	loginHash, err := decodeHash(req.LoginKeyHash, "loginKeyHash")
	if err != nil {
		return err
	}
	recoveryHash, err := decodeHash(req.RecoveryKeyHash, "recoveryKeyHash")
	if err != nil {
		return err
	}
	wrappedP, err := decodeBlob(req.WrappedByPassword, maxWrappedBytes, "wrappedByPassword")
	if err != nil {
		return err
	}
	wrappedR, err := decodeBlob(req.WrappedByRecovery, maxWrappedBytes, "wrappedByRecovery")
	if err != nil {
		return err
	}
	keyring, err := decodeBlob(req.Keyring, MaxKeyringBytes, "keyring")
	if err != nil {
		return err
	}
	dev, err := parseDevice(req.Device)
	if err != nil {
		return err
	}
	challenge, ok1 := decode(req.Challenge, 16)
	counter, ok2 := decode(req.Counter, 8)
	if !ok1 || !ok2 || !s.challenges.use(req.Challenge, s.now()) || !powOK(challenge, counter, s.powBits) {
		return errForbidden("the proof of work is missing, used, expired or wrong")
	}
	id := randomBytes(16)
	room, err := s.reserveStorage(r.Context(), payer{account: id}, int64(len(keyring)))
	if err != nil {
		return err
	}
	defer room.close()
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		n, err := exec(ctx, tx, `
			INSERT INTO accounts (id, username, username_lower, login_hash, recovery_hash, wrapped_password,
				wrapped_recovery, keyring, keyring_version, created_on, last_used_on)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $9)
			ON CONFLICT (username_lower) DO NOTHING`,
			id, req.Username, strings.ToLower(req.Username), keyedHash(s.pepper, loginHash), keyedHash(s.pepper, recoveryHash),
			wrappedP, wrappedR, keyring, s.today())
		if err != nil {
			return err
		}
		if n == 0 {
			return errConflict("that username is taken")
		}
		return s.addDevice(ctx, tx, id, dev, ip)
	})
	if err != nil {
		return err
	}
	created = true
	room.stored(int64(len(keyring)))
	writeJSON(w, http.StatusCreated, accountCreated{encode(id), 1})
	return nil
}

// addDevice signs a device into an account and adds the sign-in to the history (R12.4). The same device
// signing in again replaces its old key.
func (s *Server) addDevice(ctx context.Context, tx pgx.Tx, accountID []byte, d device, ip string) error {
	var owner []byte
	err := tx.QueryRow(ctx, "SELECT account_id FROM access_keys WHERE key_hash = $1", d.keyHash).Scan(&owner)
	switch {
	case err == nil:
		return errConflict("that device key is already in use")
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	if _, err := s.deleteDevices(ctx, tx, "account_id = $1 AND device_id = $2", accountID, d.id); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM access_keys WHERE account_id = $1", accountID).Scan(&count); err != nil {
		return err
	}
	if count >= MaxDevices {
		return errConflict(fmt.Sprintf("this account is signed in on %d devices; sign one out first", MaxDevices))
	}
	now := s.now()
	if _, err := exec(ctx, tx, `
		INSERT INTO access_keys (key_hash, kind, account_id, device_id, device_name, platform, signed_in_at, last_used_on)
		VALUES ($1, 'account', $2, $3, $4, $5, $6, $7)`,
		d.keyHash, accountID, d.id, d.name, d.platform, now, s.today()); err != nil {
		return err
	}
	return s.recordSignIn(ctx, tx, accountID, ip, d.name)
}

func (s *Server) recordSignIn(ctx context.Context, tx pgx.Tx, accountID []byte, ip, via string) error {
	_, err := exec(ctx, tx, "INSERT INTO sign_ins (account_id, at, ip, via) VALUES ($1, $2, $3, $4)", accountID, s.now(), ip, via)
	if err != nil {
		return err
	}
	_, err = exec(ctx, tx, "UPDATE accounts SET last_used_on = $1 WHERE id = $2", s.today(), accountID)
	return err
}

// deleteDevices signs out the devices matching where (an SQL condition on access_keys), deleting their keys,
// readers and invites at once (R12.4e), then deletes messages no remaining reader is waiting for.
func (s *Server) deleteDevices(ctx context.Context, tx pgx.Tx, where string, args ...any) (int64, error) {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT r.mailbox_id FROM mailbox_readers r JOIN access_keys k ON k.key_hash = r.device_key_hash
		WHERE `+where, args...)
	if err != nil {
		return 0, err
	}
	mailboxes, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return 0, err
	}
	n, err := exec(ctx, tx, "DELETE FROM access_keys WHERE kind = 'account' AND "+where, args...)
	if err != nil {
		return 0, err
	}
	return n, pruneMailboxes(ctx, tx, mailboxes)
}

// checkSignIn checks a username with its login key or recovery login key. A wrong key and an unknown
// username get the same 401.
//
// Usernames aren't secret, so wrong passwords must never keep an account's owner out (docs/cloud-api.md,
// Limits). They count by username and IP address, which blocks only where they come from. A higher limit for
// all addresses together stops guessing spread over many; past it, the password still works from the addresses
// in the account's sign-in history. The recovery code can't be guessed, so it has only a limit by address, of
// its own, and always lets the owner in.
func (s *Server) checkSignIn(ctx context.Context, tx pgx.Tx, r *http.Request, username, loginKey, recoveryKey string) (*account, bool, error) {
	wrong := apiErr(http.StatusUnauthorized, "wrong username or password")
	if !usernamePattern.MatchString(username) {
		return nil, false, wrong // no account can have it, so there is nothing to count, or to keep in memory
	}
	lower, address := strings.ToLower(username), s.limitAddress(r)
	recovery := loginKey == ""
	text, fails := loginKey, s.passwordFails
	if recovery {
		text, fails = recoveryKey, s.recoveryFails
	}
	// Counted before the check, and taken back unless it fails, so guesses sent together can't pass the limit.
	failed := false
	count := func(l *RateLimiter, credential string) (func(), error) {
		undo, err := l.take(credential)
		return func() {
			if err == nil && !failed {
				undo()
			}
		}, err
	}
	fail := func() (*account, bool, error) {
		failed = true
		return nil, false, wrong
	}
	done, err := count(fails, lower+" "+address)
	defer done()
	if err != nil {
		return nil, false, err
	}
	if !recovery {
		done, full := count(s.usernameFails, lower)
		defer done()
		if full != nil {
			known, err := s.signedInFrom(ctx, tx, lower, address)
			if err != nil {
				return nil, false, err
			}
			if !known {
				return nil, false, full
			}
		}
	}
	key, ok := decode(text, keyBytes)
	if !ok {
		return fail()
	}
	a, err := accountByName(ctx, tx, lower)
	if err != nil {
		return nil, false, err
	}
	if a == nil {
		return fail()
	}
	want := a.loginHash
	if recovery {
		want = a.recoveryHash
	}
	if subtle.ConstantTimeCompare(keyedHash(s.pepper, sum256(key)), want) != 1 {
		return fail()
	}
	return a, recovery, nil
}

// signedInFrom says whether the account's sign-in history has a sign-in from address (limitAddress).
func (s *Server) signedInFrom(ctx context.Context, tx pgx.Tx, lower, address string) (bool, error) {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT h.ip FROM sign_ins h JOIN accounts a ON a.id = h.account_id WHERE a.username_lower = $1`, lower)
	if err != nil {
		return false, err
	}
	ips, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return slices.ContainsFunc(ips, func(ip string) bool { return network(ip) == address }), err
}

// checkProof checks the password, or where allowed the recovery code, given again to confirm a change on
// a signed-in device (R12.6, R12.7a). Wrong answers count by device, or web portal session: by is the hash of
// its key. So neither strangers nor whoever has a stolen device can stop the owner from signing it out.
func (s *Server) checkProof(a *account, by []byte, p proof, recoveryAllowed bool) error {
	undo, err := s.confirmFails.take(string(by))
	if err != nil {
		return err
	}
	text, want := p.CurrentLoginKey, a.loginHash
	if text == "" && recoveryAllowed {
		text, want = p.RecoveryLoginKey, a.recoveryHash
	}
	key, ok := decode(text, keyBytes)
	if !ok || subtle.ConstantTimeCompare(keyedHash(s.pepper, sum256(key)), want) != 1 {
		return apiErr(http.StatusUnauthorized, "wrong password")
	}
	undo()
	return nil
}

func signedInBody(a *account, recovery bool) signedIn {
	b := signedIn{AccountID: encode(a.id), Keyring: encode(a.keyring), KeyringVersion: a.keyringVersion}
	if recovery {
		b.WrappedByRecovery = encode(a.wrappedRecovery)
	} else {
		b.WrappedByPassword = encode(a.wrappedPassword)
	}
	return b
}

// newApproval stores a sign-in that waits for a signed-in device's yes (R12.5b), and returns its token.
func (s *Server) newApproval(ctx context.Context, tx pgx.Tx, a *account, kind, ip string, d *device) (approvalPending, error) {
	token := randomBytes(32)
	code := sixDigits()
	exp := s.now().Add(ApprovalTTL)
	var devID, devKey []byte
	var devName, platform *string
	if d != nil {
		devID, devKey, devName, platform = d.id, d.keyHash, &d.name, &d.platform
	}
	_, err := exec(ctx, tx, `
		INSERT INTO approvals (id, token_hash, account_id, kind, code, ip, device_id, device_key_hash, device_name, platform, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		randomBytes(16), sum256(token), a.id, kind, code, ip, devID, devKey, devName, platform, exp)
	return approvalPending{encode(token), code, exp.UTC().Format(time.RFC3339Nano)}, err
}

// signIn signs a device into an account (R12.4): at once, or once a signed-in device approves (R12.5).
func (s *Server) signIn(w http.ResponseWriter, r *http.Request) error {
	ip := s.clientIP(r)
	if err := s.ipSignIns.check("signin:" + s.limitAddress(r)); err != nil {
		return err
	}
	var req signInRequest
	if err := readJSON(w, r, &req); err != nil {
		return err
	}
	dev, err := parseDevice(req.Device)
	if err != nil {
		return err
	}
	release, err := s.hold(w, r, signInPayer(s.limitAddress(r)), keyringAnswer)
	if err != nil {
		return err
	}
	defer release()
	var body any
	var status int
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		a, recovery, err := s.checkSignIn(ctx, tx, r, req.Username, req.LoginKey, req.RecoveryLoginKey)
		if err != nil {
			return err
		}
		if a.requireApproval && !recovery {
			status = http.StatusAccepted
			body, err = s.newApproval(ctx, tx, a, "device", ip, &dev)
			return err
		}
		status, body = http.StatusCreated, signedInBody(a, recovery)
		return s.addDevice(ctx, tx, a.id, dev, ip)
	})
	if err != nil {
		return err
	}
	writeJSON(w, status, body)
	return nil
}

// approvalByToken locks a live approval of kind by its token, or gives 410.
func (s *Server) approvalByToken(ctx context.Context, tx pgx.Tx, r *http.Request, kind string) (id, accountID []byte, approved bool, d device, ip string, err error) {
	text := r.PathValue("approval")
	if err = s.limiter.check("approval:" + encode(sum256([]byte(text)))); err != nil {
		return
	}
	token, ok := decode(text, 32)
	if !ok {
		err = apiErr(http.StatusGone, "this sign-in was declined or has expired")
		return
	}
	var name, platform *string
	var exp time.Time
	err = tx.QueryRow(ctx, `
		SELECT id, account_id, approved, device_id, device_key_hash, device_name, platform, ip, expires_at
		FROM approvals WHERE token_hash = $1 AND kind = $2 FOR UPDATE`, sum256(token), kind).
		Scan(&id, &accountID, &approved, &d.id, &d.keyHash, &name, &platform, &ip, &exp)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !exp.After(s.now()) {
		err = apiErr(http.StatusGone, "this sign-in was declined or has expired")
		return
	}
	if name != nil && platform != nil {
		d.name, d.platform = *name, *platform
	}
	return
}

// waitForApproval: the new device asks whether its sign-in was approved. 202 while waiting; 201 with the
// sign-in once approved; 410 if declined or expired.
func (s *Server) waitForApproval(w http.ResponseWriter, r *http.Request) error {
	// Most calls only learn that nobody has answered yet.
	waiting := false
	if err := s.inTx(r.Context(), func(tx pgx.Tx) error {
		_, _, approved, _, _, err := s.approvalByToken(r.Context(), tx, r, "device")
		waiting = !approved
		return err
	}); err != nil {
		return err
	}
	if waiting {
		writeJSON(w, http.StatusAccepted, pendingBody{"waiting"})
		return nil
	}
	release, err := s.hold(w, r, signInPayer(s.limitAddress(r)), keyringAnswer)
	if err != nil {
		return err
	}
	defer release()
	var body signedIn
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		id, accountID, _, d, ip, err := s.approvalByToken(ctx, tx, r, "device") // once approved, it stays so
		if err != nil {
			return err
		}
		a, err := accountByID(ctx, tx, accountID)
		if err != nil {
			return err
		}
		if err := s.addDevice(ctx, tx, a.id, d, ip); err != nil {
			return err
		}
		body = signedInBody(a, false)
		_, err = exec(ctx, tx, "DELETE FROM approvals WHERE id = $1", id)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, body)
	return nil
}

// accountCall is the shape of a request to /v2/account...: rate limit and key, then one transaction with
// the caller's account locked.
func (s *Server) accountCall(r *http.Request, fn func(ctx context.Context, tx pgx.Tx, c *caller, a *account) error) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	return s.accountTx(r, key, fn)
}

// accountTx is accountCall for a key already checked by authenticate.
func (s *Server) accountTx(r *http.Request, key []byte, fn func(ctx context.Context, tx pgx.Tx, c *caller, a *account) error) error {
	return s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		c, err := s.requireAccount(ctx, tx, key)
		if err != nil {
			return err
		}
		a, err := accountByID(ctx, tx, c.account)
		if err != nil {
			return err
		}
		return fn(ctx, tx, c, a)
	})
}

// accountPayer checks key as requireAccount does, in a short transaction of its own, and returns its account
// as the payer for what follows.
func (s *Server) accountPayer(r *http.Request, key []byte) (by payer, err error) {
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		c, err := s.requireAccount(r.Context(), tx, key)
		if err == nil {
			by.account = c.account
		}
		return err
	})
	return by, err
}

// signInPayer is the payer for a sign-in, whose account isn't known yet. It isn't a guest: people signing in
// have accounts, and mustn't have to wait for those who don't.
func signInPayer(ip string) payer { return payer{account: []byte("sign-in from " + ip)} }

func noContent(w http.ResponseWriter, err error) error {
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
	}
	return err
}

// signOutSelf: the device signs itself out (R12.4e). Its key, readers and invites go at once.
func (s *Server) signOutSelf(w http.ResponseWriter, r *http.Request) error {
	return noContent(w, s.accountCall(r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account) error {
		_, err := s.deleteDevices(ctx, tx, "key_hash = $1", c.keyHash)
		return err
	}))
}

// accountDetails lists the account, its devices and its sign-ins of the last 30 days (R12.4d). current marks
// the asking device; currentKey may be nil (the web portal).
func (s *Server) accountDetails(ctx context.Context, tx pgx.Tx, a *account, currentKey []byte) (accountBody, error) {
	body := accountBody{AccountID: encode(a.id), Username: a.username, CreatedAt: a.createdOn.Format("2006-01-02"),
		RequireApproval: a.requireApproval, Devices: []deviceInfo{}, SignIns: []signInInfo{}}
	rows, err := tx.Query(ctx, `
		SELECT key_hash, device_id, device_name, platform, signed_in_at, last_used_on
		FROM access_keys WHERE account_id = $1 ORDER BY signed_in_at`, a.id)
	if err != nil {
		return body, err
	}
	for rows.Next() {
		var key, id []byte
		var d deviceInfo
		var at, used time.Time
		if err := rows.Scan(&key, &id, &d.Name, &d.Platform, &at, &used); err != nil {
			rows.Close()
			return body, err
		}
		d.ID, d.SignedInAt, d.LastUsed = encode(id), at.UTC().Format(time.RFC3339), used.Format("2006-01-02")
		d.Current = currentKey != nil && subtle.ConstantTimeCompare(key, currentKey) == 1
		body.Devices = append(body.Devices, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return body, err
	}
	rows, err = tx.Query(ctx, "SELECT at, ip, via FROM sign_ins WHERE account_id = $1 AND at > $2 ORDER BY at DESC",
		a.id, s.now().Add(-SignInHistory))
	if err != nil {
		return body, err
	}
	defer rows.Close()
	for rows.Next() {
		var si signInInfo
		var at time.Time
		if err := rows.Scan(&at, &si.IP, &si.Via); err != nil {
			return body, err
		}
		si.At = at.UTC().Format(time.RFC3339)
		body.SignIns = append(body.SignIns, si)
	}
	return body, rows.Err()
}

func (s *Server) getAccount(w http.ResponseWriter, r *http.Request) error {
	var body accountBody
	err := s.accountCall(r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account) (err error) {
		body, err = s.accountDetails(ctx, tx, a, c.keyHash)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, body)
	return nil
}

func (s *Server) getKeyring(w http.ResponseWriter, r *http.Request) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	by, err := s.accountPayer(r, key)
	if err != nil {
		return err
	}
	release, err := s.hold(w, r, by, keyringAnswer)
	if err != nil {
		return err
	}
	defer release()
	var body keyringBody
	err = s.accountTx(r, key, func(ctx context.Context, tx pgx.Tx, c *caller, a *account) error {
		body = keyringBody{encode(a.keyring), a.keyringVersion}
		return nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, body)
	return nil
}

// putKeyring replaces the keyring if the device started from the current version; otherwise 409 with the
// current version, and the device reads it again, merges and retries.
func (s *Server) putKeyring(w http.ResponseWriter, r *http.Request) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	size, err := claimedSize(r, MaxKeyringBytes*2)
	if err != nil {
		return err
	}
	by, err := s.accountPayer(r, key) // checks the key before reading up to 512 KiB, as sendMessage does
	if err != nil {
		return err
	}
	release, err := s.hold(w, r, by, size)
	if err != nil {
		return err
	}
	defer release()
	var req keyringPut
	if err := readJSONLimit(w, r, &req, MaxKeyringBytes*2); err != nil {
		return err
	}
	keyring, err := decodeBlob(req.Keyring, MaxKeyringBytes, "keyring")
	if err != nil {
		if len(req.Keyring) > MaxKeyringBytes*4/3 {
			return errTooLarge()
		}
		return err
	}
	var version int64
	conflict := false
	err = s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		c, err := s.requireAccount(ctx, tx, key)
		if err != nil {
			return err
		}
		a, err := accountByID(ctx, tx, c.account)
		if err != nil {
			return err
		}
		if a.keyringVersion != req.BaseVersion {
			conflict, version = true, a.keyringVersion
			return nil
		}
		version = a.keyringVersion + 1
		_, err = exec(ctx, tx, "UPDATE accounts SET keyring = $1, keyring_version = $2 WHERE id = $3", keyring, version, a.id)
		return err
	})
	if err != nil {
		return err
	}
	if conflict {
		writeJSON(w, http.StatusConflict, keyringConflict{"the keyring has changed; read it again", version})
		return nil
	}
	writeJSON(w, http.StatusOK, map[string]int64{"keyringVersion": version})
	return nil
}

// accountChange reads a JSON body, then runs fn as an accountCall.
func accountChange[T any](s *Server, w http.ResponseWriter, r *http.Request, fn func(ctx context.Context, tx pgx.Tx, c *caller, a *account, req *T) error) error {
	key, err := s.authenticate(r)
	if err != nil {
		return err
	}
	var req T
	if err := readJSON(w, r, &req); err != nil {
		return err
	}
	return noContent(w, s.inTx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		c, err := s.requireAccount(ctx, tx, key)
		if err != nil {
			return err
		}
		a, err := accountByID(ctx, tx, c.account)
		if err != nil {
			return err
		}
		return fn(ctx, tx, c, a, &req)
	}))
}

// putPassword changes the password: the current password or the recovery code is needed even on a
// signed-in device (R12.6). The account key is wrapped again, so the other devices stay signed in.
func (s *Server) putPassword(w http.ResponseWriter, r *http.Request) error {
	return accountChange(s, w, r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account, req *passwordPut) error {
		newHash, err := decodeHash(req.NewLoginKeyHash, "newLoginKeyHash")
		if err != nil {
			return err
		}
		wrapped, err := decodeBlob(req.WrappedByPassword, maxWrappedBytes, "wrappedByPassword")
		if err != nil {
			return err
		}
		if err := s.checkProof(a, c.keyHash, req.proof, true); err != nil {
			return err
		}
		_, err = exec(ctx, tx, "UPDATE accounts SET login_hash = $1, wrapped_password = $2 WHERE id = $3", keyedHash(s.pepper, newHash), wrapped, a.id)
		return err
	})
}

// putRecovery replaces the recovery code (R12.6), with the current password.
func (s *Server) putRecovery(w http.ResponseWriter, r *http.Request) error {
	return accountChange(s, w, r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account, req *recoveryPut) error {
		newHash, err := decodeHash(req.RecoveryKeyHash, "recoveryKeyHash")
		if err != nil {
			return err
		}
		wrapped, err := decodeBlob(req.WrappedByRecovery, maxWrappedBytes, "wrappedByRecovery")
		if err != nil {
			return err
		}
		if err := s.checkProof(a, c.keyHash, req.proof, false); err != nil {
			return err
		}
		_, err = exec(ctx, tx, "UPDATE accounts SET recovery_hash = $1, wrapped_recovery = $2 WHERE id = $3", keyedHash(s.pepper, newHash), wrapped, a.id)
		return err
	})
}

// putSettings turns "Require approval in the app" on or off (R12.5). Turning it off needs the password.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) error {
	return accountChange(s, w, r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account, req *settingsPut) error {
		if req.RequireApproval == nil {
			return errBadRequest("requireApproval is missing")
		}
		if !*req.RequireApproval && a.requireApproval {
			if err := s.checkProof(a, c.keyHash, req.proof, false); err != nil {
				return err
			}
		}
		_, err := exec(ctx, tx, "UPDATE accounts SET require_approval = $1 WHERE id = $2", *req.RequireApproval, a.id)
		return err
	})
}

func (s *Server) renameSelf(w http.ResponseWriter, r *http.Request) error {
	return accountChange(s, w, r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account, req *renameDevice) error {
		name, err := deviceName(req.Name)
		if err != nil {
			return err
		}
		_, err = exec(ctx, tx, "UPDATE access_keys SET device_name = $1 WHERE key_hash = $2", name, c.keyHash)
		return err
	})
}

// signOutDevice signs out another device of the account, with the password (R12.4e).
func (s *Server) signOutDevice(w http.ResponseWriter, r *http.Request) error {
	return accountChange(s, w, r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account, req *proof) error {
		if err := s.checkProof(a, c.keyHash, *req, false); err != nil {
			return err
		}
		return s.signOutByID(ctx, tx, a, r.PathValue("id"))
	})
}

// signOutByID signs out one of the account's devices. The caller has checked the password.
func (s *Server) signOutByID(ctx context.Context, tx pgx.Tx, a *account, idText string) error {
	id, ok := decode(idText, 16)
	if !ok {
		return errNotFound("no such device")
	}
	n, err := s.deleteDevices(ctx, tx, "account_id = $1 AND device_id = $2", a.id, id)
	if err == nil && n == 0 {
		return errNotFound("no such device")
	}
	return err
}

// deleteAccountCall deletes the account at once, with the password (R12.7).
func (s *Server) deleteAccountCall(w http.ResponseWriter, r *http.Request) error {
	return accountChange(s, w, r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account, req *proof) error {
		if err := s.checkProof(a, c.keyHash, *req, false); err != nil {
			return err
		}
		return s.deleteAccount(ctx, tx, a.id)
	})
}

// deleteAccount deletes, at once and with no way back, the account with its keyring, devices, sign-in
// history, approvals, portal sessions, invites and grants; then every mailbox it leaves with no
// owner, such as its inbox, with their messages (and a group mailbox's team cloud and backups); then plain keys left
// with no mailbox (R12.7b). The account is locked first, so it can't get another mailbox meanwhile, then its
// mailboxes: when two owners delete their accounts at the same moment, the second sees that the first has gone.
func (s *Server) deleteAccount(ctx context.Context, tx pgx.Tx, id []byte) error {
	if _, err := exec(ctx, tx, "SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE", id); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `
		SELECT mailbox_id FROM mailbox_grants WHERE account_id = $1
		UNION
		SELECT id FROM mailboxes WHERE created_by = $1 -- it may no longer own them, but deleting it changes them
		UNION
		SELECT r.mailbox_id FROM mailbox_readers r JOIN access_keys k ON k.key_hash = r.device_key_hash WHERE k.account_id = $1`, id)
	if err != nil {
		return err
	}
	touched, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return err
	}
	if err := lockMailboxes(ctx, tx, touched); err != nil {
		return err
	}
	if _, err := exec(ctx, tx, "DELETE FROM accounts WHERE id = $1", id); err != nil {
		return err
	}
	if _, err := exec(ctx, tx, `
		DELETE FROM mailboxes m WHERE m.id = ANY($1)
		  AND NOT EXISTS (SELECT 1 FROM mailbox_grants g WHERE g.mailbox_id = m.id AND g.role = 'owner')`, touched); err != nil {
		return err
	}
	if _, err := forgetOrphanKeys(ctx, tx); err != nil {
		return err
	}
	return pruneMailboxes(ctx, tx, touched)
}

// listApprovals lists the sign-ins waiting for this account's approval (R12.5b).
func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) error {
	list := approvalList{Approvals: []approvalInfo{}}
	err := s.accountCall(r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account) error {
		rows, err := tx.Query(ctx, `
			SELECT id, kind, coalesce(device_name, 'web portal'), ip, code, expires_at FROM approvals
			WHERE account_id = $1 AND NOT approved AND expires_at > $2 ORDER BY expires_at`, a.id, s.now())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id []byte
			var ai approvalInfo
			var exp time.Time
			if err := rows.Scan(&id, &ai.Kind, &ai.Name, &ai.IP, &ai.Code, &exp); err != nil {
				return err
			}
			ai.ID, ai.ExpiresAt = encode(id), exp.UTC().Format(time.RFC3339Nano)
			list.Approvals = append(list.Approvals, ai)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, list)
	return nil
}

// answerApproval approves or declines a waiting sign-in. A declined one is deleted at once.
func (s *Server) answerApproval(w http.ResponseWriter, r *http.Request) error {
	return accountChange(s, w, r, func(ctx context.Context, tx pgx.Tx, c *caller, a *account, req *approvalAnswer) error {
		if req.Approve == nil {
			return errBadRequest("approve is missing")
		}
		gone := apiErr(http.StatusGone, "this sign-in has expired")
		id, ok := decode(r.PathValue("id"), 16)
		if !ok {
			return gone
		}
		var n int64
		var err error
		if *req.Approve {
			n, err = exec(ctx, tx, "UPDATE approvals SET approved = true WHERE id = $1 AND account_id = $2 AND expires_at > $3",
				id, a.id, s.now())
		} else {
			n, err = exec(ctx, tx, "DELETE FROM approvals WHERE id = $1 AND account_id = $2 AND expires_at > $3", id, a.id, s.now())
		}
		if err == nil && n == 0 {
			return gone
		}
		return err
	})
}
