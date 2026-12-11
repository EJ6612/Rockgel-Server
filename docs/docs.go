// SPDX-License-Identifier: AGPL-3.0-or-later

// Package docs holds the server's own documents. The privacy policy and terms of use are built into the
// server, which serves them at /privacy and /terms (SRS R11.10c, R11.10d, R12.8d) unless whoever runs it
// points ROCKGEL_PRIVACY_FILE and ROCKGEL_TERMS_FILE at their own.
package docs

import _ "embed"

//go:embed privacy-server.md
var Privacy string

//go:embed terms-of-use.md
var Terms string
