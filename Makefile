.PHONY: demo test live live-wg live-oidc hard all up release
GO ?= go

demo:            ## run the acceptance scenarios with fake clocks (one command)
	$(GO) run ./cmd/pacp demo

test:            ## unit, integration and acceptance tests
	$(GO) test -count=1 ./...

live:            ## real processes + real clocks over HTTP
	./scripts/live-demo.sh

live-wg:         ## REAL enforcement: WireGuard + kernel nftables in a throwaway netns (root)
	./scripts/live-wg-demo.sh

live-oidc:       ## REAL Dex v2.46.1 + HTTPS controller: SSO sign-in, roles from groups, CSRF, logout
	./scripts/live-oidc.sh

hard:            ## hard tests with independent oracles (root for enforcement/chaos); see HARD_TESTS_REPORT.md
	$(GO) test -tags hard -count=1 -v ./tests/hard/attacks ./tests/hard/load
	./tests/hard/oidc/run.sh
	./tests/hard/enforcement/run.sh
	./tests/hard/chaos/run.sh

all: test demo live live-wg live-oidc

up:              ## one command: HTTPS controller + simulated agent, opens the console signed in
	$(GO) run ./cmd/pacp up

release:         ## prebuilt binaries in dist/ (no Go needed to run them) + Windows zip + SHA256SUMS
	./scripts/release.sh
