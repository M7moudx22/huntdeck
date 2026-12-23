VERSION ?= dev
LDFLAGS := -s -w -X github.com/mdpsec/huntdeck/internal/version.Version=$(VERSION)
TOOLBIN := $(CURDIR)/bin/tools
GOLANGCI_LINT_VERSION := v2.16.0
GOVULNCHECK_VERSION := v1.11.0
GOLANGCI_LINT ?= $(TOOLBIN)/golangci-lint
GOVULNCHECK ?= $(TOOLBIN)/govulncheck
# e.g. DOCKER_BUILD_FLAGS=--network=host on hosts without a docker0 bridge
DOCKER_BUILD_FLAGS ?=

.PHONY: build test lint vuln check tools worker-test browser-test secrets docker release-image run fmt tidy clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/huntdeck ./cmd/huntdeck

test:
	go test -race -timeout 30m ./...

lint:
	go vet ./...
	$(GOLANGCI_LINT) run

vuln:
	$(GOVULNCHECK) ./...

# Pinned tools are local to the checkout, never installed system-wide.
tools:
	GOBIN=$(TOOLBIN) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	GOBIN=$(TOOLBIN) go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

worker-test:
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p 'test_*.py'

browser-test:
	HUNTDECK_BROWSER_TESTS=1 go test -race -timeout 5m ./internal/web -run '^TestBrowserWorkflowRegression$$' -count=1

secrets:
	python3 scripts/check-secrets.py

# Every check a change must pass, locally and in the fork's CI.
check: lint test worker-test secrets vuln

docker:
	docker build $(DOCKER_BUILD_FLAGS) --build-arg VERSION=$(VERSION) -t huntdeck:dev .

# The release image, with an SBOM and provenance attached, pushed to IMAGE
# as VERSION and latest. Run from a clean checkout of the tag being
# released; needs `docker login ghcr.io`. linux/amd64 by default: arm64
# (PLATFORMS=linux/amd64,linux/arm64) uses Chromium instead of Google
# Chrome for the login browser, and building it on an amd64 host needs
# arm64 emulation once per host:
#   docker run --privileged --rm tonistiigi/binfmt --install arm64
# e.g. BUILDER_FLAGS="--driver-opt network=host" on hosts without a docker0 bridge
BUILDER_FLAGS ?=
IMAGE ?= ghcr.io/m7moudx22/huntdeck
PLATFORMS ?= linux/amd64
release-image:
	@case "$(VERSION)" in v[0-9]*) ;; *) echo "VERSION=vX.Y.Z, the tag being released" >&2; exit 1;; esac
	@test -z "$$(git status --porcelain)" || { echo "commit or stash first: the image is built from the checkout" >&2; exit 1; }
	docker buildx inspect huntdeck-release >/dev/null 2>&1 || docker buildx create --name huntdeck-release --driver docker-container $(BUILDER_FLAGS)
	docker buildx build --builder huntdeck-release $(DOCKER_BUILD_FLAGS) --platform $(PLATFORMS) \
		--build-arg VERSION=$(VERSION) --sbom=true --provenance=mode=max \
		--label org.opencontainers.image.source=https://github.com/mdpsec/huntdeck \
		--label org.opencontainers.image.version=$(VERSION) \
		--label org.opencontainers.image.licenses=FSL-1.1-ALv2 \
		-t $(IMAGE):$(VERSION) -t $(IMAGE):latest --push .

run: build
	HUNTDECK_DATA_DIR=./data HUNTDECK_LISTEN=127.0.0.1:8080 ./bin/huntdeck serve

fmt:
	gofmt -w .

tidy:
	go mod tidy

clean:
	rm -rf bin
