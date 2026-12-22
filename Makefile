.PHONY: test race vet build build-linux check-shell check-source clean

VERSION := $(shell tr -d '\n' < VERSION)
LDFLAGS := -s -w -X main.version=$(VERSION)

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/ovpn-mt ./cmd/ovpn-mt

build-linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ovpn-mt-linux-amd64 ./cmd/ovpn-mt
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/ovpn-mt-linux-arm64 ./cmd/ovpn-mt

check-shell:
	@for f in scripts/*.sh; do bash -n "$$f" || exit $$?; done

check-source:
	./scripts/audit-source.sh

clean:
	rm -rf bin dist coverage.out
