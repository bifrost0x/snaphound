VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= snaphound:local
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all web build test site image e2e

all: web build

web:
	cd web && npm ci --no-audit --no-fund && npm test && npm run build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o snaphound ./cmd/snaphound

test:
	test -z "$$(gofmt -l cmd internal hack test web/embed.go)"
	go vet ./...
	go vet -tags e2e ./test/...
	CGO_ENABLED=0 go test ./...

# The product site, into _site.
site:
	rm -rf _site
	cd hack/site && go vet ./... && go test ./... && go run . ../.. ../../_site

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

e2e:
	IMAGE=$(IMAGE) REMOTE=1 PBS=1 test/e2e/run.sh
