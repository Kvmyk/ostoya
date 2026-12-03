# Go targets run inside the Go container by default, so a host needs only
# Docker (and make). Inside a container, or with DOCKER=0, they use the local
# Go toolchain. Lab targets always use the Docker CLI of the current machine.

GO_IMAGE ?= golang:1.27

GOLANGCI_LINT_VERSION := v2.15.0
GOSEC_VERSION := v2.30.0
GOVULNCHECK_VERSION := v1.10.0

GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
GOSEC := go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
GOVULNCHECK := go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

DOCKER ?= $(if $(wildcard /.dockerenv),0,1)

ifeq ($(DOCKER),1)
RUN := MSYS_NO_PATHCONV=1 docker run --rm \
	-v "$(CURDIR):/src" \
	-v ostoya-gomod:/go/pkg/mod \
	-v ostoya-gocache:/root/.cache \
	-w /src $(GO_IMAGE)
else
RUN :=
endif

COMPOSE := docker compose -f lab/compose.yaml

.PHONY: lint golangci sec vuln test lab-up lab-down itest

lint: golangci sec

golangci:
	$(RUN) $(GOLANGCI_LINT) run ./...

sec:
	$(RUN) $(GOSEC) -tags integration ./...

vuln:
	$(RUN) $(GOVULNCHECK) -tags integration ./...

test:
	$(RUN) go test -race ./...

lab-up:
	$(COMPOSE) up -d --build --wait
	bash lab/smoke.sh

lab-down:
	$(COMPOSE) down -v

itest:
	bash lab/smoke.sh
	$(RUN) go test -race -tags integration ./...
