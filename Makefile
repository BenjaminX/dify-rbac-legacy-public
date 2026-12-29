PROJECT_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BINARY ?= rbac
GO ?= go
GOCACHE ?= /private/tmp/go-build-cache
CONF ?= ./configs
PROTO_DIR := $(PROJECT_ROOT)/pkg/apis
KRATOS_THIRD_PARTY := $(shell cd $(PROJECT_ROOT) && $(GO) list -f '{{.Dir}}' -m github.com/go-kratos/kratos/v2 2>/dev/null)/third_party

.PHONY: test
test:
	cd $(PROJECT_ROOT) && GOCACHE=$(GOCACHE) $(GO) test ./...

.PHONY: proto
proto:
	cd $(PROTO_DIR) && PATH="$$( $(GO) env GOPATH )/bin:$$PATH" protoc \
		--proto_path="$(PROTO_DIR)" \
		--proto_path="$(KRATOS_THIRD_PARTY)" \
		--go_out=paths=source_relative:. \
		--go-http_out=paths=source_relative:. \
		--go-grpc_out=paths=source_relative:. \
		--openapi_out=fq_schema_naming=true,default_response=false:. \
		--validate_out=paths=source_relative,lang=go:. \
		$$(find . -name '*.proto' | sed 's#^\./##' | sort)

.PHONY: ent
ent:
	cd $(PROJECT_ROOT) && GOCACHE=$(GOCACHE) $(GO) generate ./pkg/data/rbac

.PHONY: test-rbac
test-rbac:
	cd $(PROJECT_ROOT) && GOCACHE=$(GOCACHE) $(GO) test ./pkg/rbac/... ./cmd/rbac

.PHONY: test-mysql
test-mysql:
	@test -n "$(TEST_MYSQL_DSN)" || { echo "TEST_MYSQL_DSN must be set to run MySQL tests" >&2; exit 1; }
	cd $(PROJECT_ROOT) && GOCACHE=$(GOCACHE) $(GO) test -count=1 ./...

.PHONY: build
build:
	cd $(PROJECT_ROOT) && GOCACHE=$(GOCACHE) $(GO) build -o $(BINARY) ./cmd/rbac

.PHONY: run
run:
	cd $(PROJECT_ROOT) && GOCACHE=$(GOCACHE) $(GO) run ./cmd/rbac -conf $(CONF)

.PHONY: lint
lint:
	cd $(PROJECT_ROOT) && GOCACHE=$(GOCACHE) $(GO) vet ./pkg/rbac/... ./cmd/rbac

.PHONY: tidy
tidy:
	cd $(PROJECT_ROOT) && $(GO) mod tidy

REPO ?= langgenius
TAG ?= latest
ARCH ?= amd64
PUSH ?= false

.PHONY: docker-image
docker-image:
	cd $(PROJECT_ROOT) && docker build \
		--platform linux/$(ARCH) \
		-t $(REPO)/rbac:$(TAG) \
		$(if $(filter true,$(PUSH)),--push,) \
		-f Dockerfile .

.PHONY: clean
clean:
	rm -f $(PROJECT_ROOT)/$(BINARY)
