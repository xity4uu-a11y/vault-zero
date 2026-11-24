# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG VERSION=1.0.0
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" \
    -o /out/vault-zero ./cmd/vault-zero

FROM scratch
LABEL org.opencontainers.image.title="vault-zero" \
      org.opencontainers.image.description="Zero-knowledge developer secret manager (Argon2id + AES-256-GCM)" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/vault-zero /usr/local/bin/vault-zero
COPY plugins/ /etc/vault-zero/plugins/

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/vault-zero"]
CMD ["--help"]
