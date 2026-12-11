// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
	"net/http"
)

// infoBody is the answer to GET /v1/info (docs/cloud-api.md).
type infoBody struct {
	Service           string `json:"service"`
	APIVersion        int    `json:"apiVersion"`
	ServerVersion     string `json:"serverVersion"`
	MaxBackupBytes    int    `json:"maxBackupBytes"`
	MaxMessageBytes   int    `json:"maxMessageBytes"`
	BackupsKept       int    `json:"backupsKept"`
	RequestsPerMinute int    `json:"requestsPerMinute"`
	Source            string `json:"source"`
}

// info lets the apps check that an address runs a compatible Rockgel server before saving it (R11.11b).
func (s *Server) info(w http.ResponseWriter, r *http.Request) error {
	writeJSON(w, http.StatusOK, infoBody{
		Service: "rockgel-server", APIVersion: APIVersion, ServerVersion: Version,
		MaxBackupBytes: MaxBackupBytes, MaxMessageBytes: MaxMessageBytes, BackupsKept: BackupsKept,
		RequestsPerMinute: RequestsPerMinute, Source: s.sourceURL,
	})
	return nil
}

// root answers a browser opening the server's address, with where to find the source (AGPL section 13).
func (s *Server) root(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "Rockgel server. API: /v1/info. Source: %s\n", s.sourceURL)
	return nil
}
