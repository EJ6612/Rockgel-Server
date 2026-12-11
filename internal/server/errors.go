// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import "net/http"

// apiError answers a request with a status and a short message that never repeats request data. Handlers
// return one; Server.wrap writes it as {"error": "..."} (docs/cloud-api.md).
type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func apiErr(status int, msg string) error { return &apiError{status, msg} }

func errUnauthorized() error         { return apiErr(http.StatusUnauthorized, "missing or unknown access key") }
func errForbidden(msg string) error  { return apiErr(http.StatusForbidden, msg) }
func errNotFound(msg string) error   { return apiErr(http.StatusNotFound, msg) }
func errConflict(msg string) error   { return apiErr(http.StatusConflict, msg) }
func errBadRequest(msg string) error { return apiErr(http.StatusBadRequest, msg) }
func errGone() error {
	return apiErr(http.StatusGone, "this invite has been used, cancelled or has expired")
}
func errTooLarge() error { return apiErr(http.StatusRequestEntityTooLarge, "body too large") }
