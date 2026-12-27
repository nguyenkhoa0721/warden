.PHONY: proto build test lint lab web check

VERSION ?= dev
LDFLAGS := -s -w -X warden/internal/version.Version=$(VERSION)
LAB ?= warden-lab

proto:
	PATH="$(CURDIR)/bin:$$PATH" bin/buf lint
	PATH="$(CURDIR)/bin:$$PATH" bin/buf generate

web:
	cd web && bun install --frozen-lockfile && bun run build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ ./cmd/...

test:
	go test ./...

lint:
	test -z "$$(gofmt -l cmd internal)"
	go vet ./...
	GOOS=linux go vet ./...
	cd web && bun run check

lab:
	test/lab/run.sh $(LAB)

check: lint test
