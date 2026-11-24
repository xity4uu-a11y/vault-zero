BINARY := vault-zero
VERSION := 1.0.0
LDFLAGS := -s -w -X main.Version=$(VERSION)
DIST_DIR := dist

.PHONY: all test vet build build-all ui-typecheck ui-build validate-plugins clean

all: vet test validate-plugins build-all ui-build

vet:
	CGO_ENABLED=0 go vet ./...

test:
	CGO_ENABLED=0 go test -v -count=1 ./...

build:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY) ./cmd/vault-zero

build-all:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-windows-amd64.exe ./cmd/vault-zero
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-amd64 ./cmd/vault-zero
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-darwin-arm64 ./cmd/vault-zero
	cd $(DIST_DIR) && sha256sum $(BINARY)-windows-amd64.exe $(BINARY)-linux-amd64 $(BINARY)-darwin-arm64 > SHA256SUMS.txt

ui-typecheck:
	npm --prefix ui run typecheck

ui-build:
	npm --prefix ui run build

validate-plugins:
	node scripts/validate-plugins.mjs

clean:
	rm -rf $(DIST_DIR) ui/dist
