#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sends each request in SRS Table 4.7 to a running Rockgel server and checks the answers (T-R11b step 8).
# The check is a small Go program (cmd/api-check), because creating an account needs a proof of work that
# would take far too long in a shell. It needs Go (https://go.dev/dl/).
#
#   scripts/api-check.sh https://rockgel.example.org
#   scripts/api-check.sh -cacert caddy-root.crt https://192.168.1.20   # local test server
# Run it at most once an hour from one address: it checks the limit of 5 new accounts an hour.
set -euo pipefail
cd "$(dirname "$0")/.."
exec go run ./cmd/api-check "$@"
