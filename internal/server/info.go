// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
	"net/http"
)

// infoBody is the answer to GET /v2/info (docs/cloud-api.md).
type infoBody struct {
	Service           string `json:"service"`
	APIVersion        int    `json:"apiVersion"`
	ServerVersion     string `json:"serverVersion"`
	MaxCloudBytes     int    `json:"maxCloudBytes"`
	MaxMessageBytes   int    `json:"maxMessageBytes"`
	CloudBackupsKept  int    `json:"cloudBackupsKept"`
	RequestsPerMinute int    `json:"requestsPerMinute"`
	Source            string `json:"source"`
	Portal            string `json:"portal"`
	PrivacyPolicy     string `json:"privacyPolicy"`
	TermsOfUse        string `json:"termsOfUse"`
}

// origin is the server's own address as the request reached it. The server is always behind HTTPS
// (deploy/Caddyfile), which passes the Host header on unchanged.
func origin(r *http.Request) string { return "https://" + r.Host }

// info lets the apps check that an address runs a compatible Rockgel server before saving it (R11.11b).
func (s *Server) info(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, infoBody{
		Service: "rockgel-server", APIVersion: APIVersion, ServerVersion: Version,
		MaxCloudBytes: MaxCloudBytes, MaxMessageBytes: MaxMessageBytes, CloudBackupsKept: CloudBackupsKept,
		RequestsPerMinute: RequestsPerMinute, Source: s.sourceURL,
		Portal: origin(r) + "/account", PrivacyPolicy: origin(r) + "/privacy", TermsOfUse: origin(r) + "/terms",
	})
	return nil
}

// root answers a browser opening the server's address, with where to find the source (AGPL section 13).
func (s *Server) root(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "Rockgel server. API: /v2/info. Accounts: /account. Privacy policy: /privacy. Terms of use: /terms. Source: %s\n", s.sourceURL)
	return nil
}
