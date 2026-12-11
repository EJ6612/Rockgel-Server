# SPDX-License-Identifier: AGPL-3.0-or-later
# Builds the Rockgel server. Used by docker-compose.yml; tests run separately (see README).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY docs ./docs
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /rockgel-server ./cmd/rockgel-server

# The image holds the one static program and nothing else: no shell, no package manager.
FROM scratch
COPY --from=build /rockgel-server /rockgel-server
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/rockgel-server"]
CMD ["serve"]
