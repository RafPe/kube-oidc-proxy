# Copyright Jetstack Ltd. See LICENSE for details.
BINDIR    ?= $(CURDIR)/bin
HACK_DIR  ?= hack
PATH      := $(BINDIR):$(PATH)
ARTIFACTS ?= artifacts
ARCH      ?= amd64

SHELL = /bin/bash -o pipefail

export GO111MODULE=on

help:  ## display this help
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

.PHONY: help build docker_build test depend verify all clean generate mocks eventdoc verify_eventdoc metricdoc verify_metricdoc e2e e2e-clean verify-e2e-shards metrics_demo_up metrics_demo_load metrics_demo_verify metrics_demo_down site site_dev site_test

# golangci-lint is installed via the upstream, GOOS/GOARCH-aware installer,
# pinned to a supported v2 release. Keep this in lockstep with the version the
# CI lint job pins (see .github/workflows/test.yaml) so local and CI agree.
GOLANGCILINT_VERSION := v2.16.0
# kubectl version used only as a download fallback when no system kubectl is on
# PATH (the e2e suite prefers the host's kubectl, see the $(BINDIR)/kubectl rule).
KUBECTL_VERSION ?= v1.38.0
KUBECTL_OS   := $(shell go env GOOS)
KUBECTL_ARCH := $(shell go env GOARCH)

$(BINDIR)/mockgen:
	mkdir -p $(BINDIR)
	go build -o $(BINDIR)/mockgen go.uber.org/mock/mockgen

# Provide a modern kubectl for the e2e helper. Prefer the host's kubectl (kept
# current by the developer / CI runner); fall back to a versioned download. The
# ancient pinned v1.18.0 that used to live here could not exec against modern
# API servers.
$(BINDIR)/kubectl:
	mkdir -p $(BINDIR)
	@if command -v kubectl >/dev/null 2>&1; then \
		echo "kubectl: linking system kubectl $$(command -v kubectl)"; \
		ln -sf "$$(command -v kubectl)" $(BINDIR)/kubectl; \
	else \
		echo "kubectl: downloading $(KUBECTL_VERSION) for $(KUBECTL_OS)/$(KUBECTL_ARCH)"; \
		curl --fail -sL -o $(BINDIR)/kubectl "https://dl.k8s.io/release/$(KUBECTL_VERSION)/bin/$(KUBECTL_OS)/$(KUBECTL_ARCH)/kubectl"; \
		chmod +x $(BINDIR)/kubectl; \
	fi

# Install golangci-lint using the upstream installer, pinned to the release
# tag. The installer picks the correct GOOS/GOARCH artifact, replacing the old
# amd64-only, hardcoded-hash download. The path contains the version, so a
# version bump installs a new binary instead of reusing an older one.
GOLANGCILINT := $(BINDIR)/golangci-lint-$(GOLANGCILINT_VERSION)/golangci-lint
$(GOLANGCILINT):
	mkdir -p $(dir $(GOLANGCILINT))
	curl --fail -sSfL \
		https://raw.githubusercontent.com/golangci/golangci-lint/$(GOLANGCILINT_VERSION)/install.sh \
		| sh -s -- -b $(dir $(GOLANGCILINT)) $(GOLANGCILINT_VERSION)

depend: $(BINDIR)/mockgen $(BINDIR)/kubectl $(GOLANGCILINT)

verify_boilerplate:
	$(HACK_DIR)/verify-boilerplate.sh

go_fmt:
	@set -e; \
	GO_FMT=$$(git ls-files *.go | xargs gofmt -d); \
	if [ -n "$${GO_FMT}" ] ; then \
		echo "Please run go fmt"; \
		echo "$$GO_FMT"; \
		exit 1; \
	fi

# Both build configurations: a build tag selects one of pkg/logging's two
# checkRequired implementations, so one pass can only ever see one of them.
# Untagged is what ships; -tags logcheck is what every test run compiles. The
# second pass also sets e2e, the tag that gates test/e2e/suite (so a plain
# go test ./... never provisions a kind cluster), to keep the suite vetted.
go_vet:
	go vet ./...
	go vet -tags logcheck,e2e ./...

go_lint: $(GOLANGCILINT) ## lint golang code for problems
	$(GOLANGCILINT) run --timeout 5m ./...

clean: ## clean up created files
	rm -rf \
		$(BINDIR) \
		$(CURDIR)/pkg/authn/authntest/authenticator.go \
		$(CURDIR)/test/tools/issuer/bin \
		$(CURDIR)/test/tools/fake-apiserver/bin \
		$(CURDIR)/test/tools/audit-webhook/bin

# generate first so pkg/authn/authntest/authenticator.go exists before
# go_vet ./... and go_lint compile the packages that reference it.
verify: generate verify_boilerplate verify_eventdoc verify_metricdoc go_fmt go_vet go_lint ## verify code and mod

generate: mocks eventdoc metricdoc ## generates mocks and assets files

# The mocks are not committed; every go:generate directive under pkg/ and cmd/
# says where its output goes, so CI runs this target rather than repeating the
# mockgen command lines. mockgen comes from $(BINDIR), which is first on PATH.
mocks: $(BINDIR)/mockgen ## generate the gomock mocks
	go generate $$(go list ./pkg/... ./cmd/...)

eventdoc: ## regenerate the event table in docs/logging.md
	go run ./hack/eventdoc

verify_eventdoc:
	go run ./hack/eventdoc -check

metricdoc: ## regenerate the metric table in docs/metrics.md
	go run ./hack/metricdoc

verify_metricdoc:
	go run ./hack/metricdoc -check

# -benchtime=1x runs every benchmark once, as a smoke test that it still
# compiles and completes. -bench needs its pattern explicitly, or it takes the
# first package path as the pattern and skips testing that package.
test: generate verify ## run all go tests
	mkdir -p $(ARTIFACTS)
	go test -race -tags logcheck -v -bench=. -benchtime=1x $$(go list ./pkg/... ./cmd/... ./hack/... ./internal/... ./test/tools/... ./test/util/... ./test/e2e/framework/... ./test/e2e/versions/...) | tee $(ARTIFACTS)/go-test.stdout

# Name of the kind cluster the e2e suite creates (must match the const in
# test/kind/kind.go). Used by e2e-clean for the failure/interrupt safety net.
E2E_CLUSTER_NAME := kube-oidc-proxy-e2e
E2E_TIMEOUT      ?= 30m

# Optional Ginkgo label filter, forwarded to the suite binary as
# --ginkgo.label-filter. CI uses it to split the suite across a matrix of
# shards (`make e2e GINKGO_LABEL_FILTER=shard-a`, see .github/workflows/e2e.yaml).
# Empty (the default) runs every case.
GINKGO_LABEL_FILTER ?=
ifneq ($(strip $(GINKGO_LABEL_FILTER)),)
# -args passes everything after it to the test binary, so it must come last.
E2E_GOTEST_ARGS := -args --ginkgo.label-filter='$(GINKGO_LABEL_FILTER)'
endif

# Prerequisites (local runs): go, docker (daemon running), kind, kubectl and
# helm on PATH. The suite builds and side-loads the proxy + test-tool images
# itself and creates/destroys its own kind cluster, so no pre-existing cluster
# is needed. helm renders the chart's ClusterRole, which is the RBAC the suite
# deploys the proxy with.
e2e: $(BINDIR)/kubectl ## run the e2e suite hermetically (creates + destroys its own kind cluster)
	@command -v helm >/dev/null 2>&1 || { \
		echo "e2e: 'helm' not found on PATH; the suite deploys the proxy with the RBAC rendered from chart/kube-oidc-proxy." >&2; \
		exit 1; \
	}
	mkdir -p $(ARTIFACTS)
	@echo "e2e: removing any stale cluster from a previous run"
	@$(MAKE) --no-print-directory e2e-clean
	trap '$(MAKE) --no-print-directory e2e-clean' EXIT INT TERM; \
	KUBE_OIDC_PROXY_ROOT_PATH="$$(pwd)" go test -tags e2e -timeout $(E2E_TIMEOUT) -v --count=1 ./test/e2e/suite/. $(E2E_GOTEST_ARGS) 2>&1 | tee $(ARTIFACTS)/e2e.log

e2e-clean: ## delete the e2e kind cluster if present (safe to run anytime)
	@command -v kind >/dev/null 2>&1 || { \
		echo "e2e-clean: 'kind' not found on PATH; install kind to create or clean the e2e cluster." >&2; \
		echo "Without it a leftover cluster cannot be removed and 'e2e' would fail with 'node(s) already exist'." >&2; \
		exit 1; \
	}
	@kind delete cluster --name $(E2E_CLUSTER_NAME) >/dev/null 2>&1 || true

verify-e2e-shards: ## check every e2e case container carries exactly one shard label
	./hack/verify-e2e-shards.sh

# Metrics demo: a kind cluster with kube-prometheus-stack, this chart's
# metrics and dashboards, a load generator that exercises every metric family,
# and the panel-data proof that produces docs/dashboards/*.png. Prerequisites
# and what each step leaves behind: hack/metrics-demo/README.md.
metrics_demo_up: ## create the kind metrics demo (kind cluster, Prometheus, Grafana, the chart)
	bash hack/metrics-demo/up.sh

metrics_demo_load: ## drive traffic through the demo proxy (--once, or --duration)
	bash hack/metrics-demo/load.sh $(METRICS_DEMO_LOAD_ARGS)

metrics_demo_verify: ## assert every dashboard panel has data and capture the screenshots
	bash hack/metrics-demo/verify.sh

metrics_demo_down: ## delete the metrics demo cluster and its generated state
	bash hack/metrics-demo/down.sh

build: generate ## build kube-oidc-proxy
	mkdir -p ./bin/amd64
	mkdir -p ./bin/arm64
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '-w $(shell hack/version-ldflags.sh)' -o ./bin/amd64/kube-oidc-proxy ./cmd/.
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '-w $(shell hack/version-ldflags.sh)' -o ./bin/arm64/kube-oidc-proxy ./cmd/.

docker_build: generate test build ## build docker image
	GOARCH=$(ARCH) GOOS=linux CGO_ENABLED=0 go build -ldflags '-w $(shell hack/version-ldflags.sh)' -o ./bin/kube-oidc-proxy  ./cmd/.
	docker build -t kube-oidc-proxy .

all: test build ## runs tests, build

image: all docker_build ## runs tests, build and docker build

dev_cluster_create: depend ## create dev cluster for development testing
	KUBE_OIDC_PROXY_ROOT_PATH="$$(pwd)" go run -v ./test/environment/dev create

dev_cluster_deploy: depend ## deploy into dev cluster
	KUBE_OIDC_PROXY_ROOT_PATH="$$(pwd)" go run -v ./test/environment/dev deploy

dev_cluster_destroy: depend ## destroy dev cluster
	KUBE_OIDC_PROXY_ROOT_PATH="$$(pwd)" go run -v ./test/environment/dev destroy

site: ## build the website (landing page + docs) into website/dist
	cd website && npm ci --no-audit --no-fund && npm run build

site_dev: ## serve the website locally with live reload on http://localhost:4321/kube-oidc-proxy/
	cd website && npm install --no-audit --no-fund && npm run dev

site_test: ## run the website's staging and sidebar unit tests
	cd website && npm test
