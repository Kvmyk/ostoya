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

.PHONY: lint golangci sec vuln test lab-up lab-down itest profile-keygen profile-sign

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

# Integration tests run in the itest service on the internal lab network,
# which has no internet access: modules are downloaded into the shared
# ostoya-gomod volume first (docs/adr/0005).
itest:
	bash lab/smoke.sh
	MSYS_NO_PATHCONV=1 docker run --rm -v "$(CURDIR):/src" -v ostoya-gomod:/go/pkg/mod -w /src $(GO_IMAGE) go mod download
	docker volume create ostoya-gocache >/dev/null
	$(COMPOSE) --profile itest run --rm itest
	$(COMPOSE) --profile itest run --rm itest bash /src/lab/helper-expiry.sh

# Maintainer tools for signed crypto profiles (docs/adr/0007, README "Signing
# crypto profiles"). The private key never enters the repository: make
# refuses a KEY inside it, the tool refuses key paths inside any git work
# tree, and in Docker only the key's directory is mounted (read-only for
# signing) and the container runs as the calling user, so the key file stays
# owned by them.
PROFILESIGN := go run ./tools/profilesign
KEY_DIR = $(patsubst %/,%,$(dir $(abspath $(KEY))))
PROFILE_RUN = MSYS_NO_PATHCONV=1 docker run --rm --user "$$(id -u):$$(id -g)" \
	-e HOME=/tmp -e GOCACHE=/tmp/go-build -v ostoya-gomod:/go/pkg/mod

define require_key_outside_repo
	@test -n "$(KEY)" || { echo "KEY is required" >&2; exit 2; }
	@case "$(abspath $(KEY))/" in "$(CURDIR)"/*) echo "refusing: KEY=$(KEY) is inside the repository; keep private keys outside it" >&2; exit 2;; esac
endef

define require_inside_repo
	@test -n "$($(1))" || { echo "$(1) is required" >&2; exit 2; }
	@case "$(abspath $($(1)))" in "$(CURDIR)"/*) ;; *) echo "$(1)=$($(1)) must be inside the repository" >&2; exit 2;; esac
endef

# make profile-keygen KEY=/path/outside/the/repo/profile-stable.key
profile-keygen:
	$(call require_key_outside_repo)
ifeq ($(DOCKER),1)
	$(PROFILE_RUN) -v "$(KEY_DIR):/keys" -v "$(CURDIR):/src:ro" -w /src $(GO_IMAGE) \
		$(PROFILESIGN) keygen -out "/keys/$(notdir $(KEY))"
else
	$(PROFILESIGN) keygen -out "$(abspath $(KEY))"
endif

# make profile-sign KEY=/outside/repo/profile-stable.key IN=policies/baseline-2026.json
#   OUT=policies/profiles/baseline.profile.json [ADD=1]
profile-sign:
	$(call require_key_outside_repo)
	$(call require_inside_repo,IN)
	$(call require_inside_repo,OUT)
ifeq ($(DOCKER),1)
	$(PROFILE_RUN) -v "$(KEY_DIR):/keys:ro" -v "$(CURDIR):/src" -w /src $(GO_IMAGE) \
		$(PROFILESIGN) sign -key "/keys/$(notdir $(KEY))" \
		-in "$(patsubst $(CURDIR)/%,%,$(abspath $(IN)))" -out "$(patsubst $(CURDIR)/%,%,$(abspath $(OUT)))" $(if $(ADD),-add)
else
	$(PROFILESIGN) sign -key "$(abspath $(KEY))" -in "$(abspath $(IN))" -out "$(abspath $(OUT))" $(if $(ADD),-add)
endif
