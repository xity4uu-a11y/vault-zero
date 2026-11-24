<p align="center">
  <img src="assets/banner.svg" alt="Vault Zero — Zero-Knowledge Developer Secret Manager" width="100%">
</p>

# Stop paying $8/mo per user for basic developer secret management.

`vault-zero` is a zero-knowledge, local-first developer secret manager compiled into a single static Go binary (`CGO_ENABLED=0`) with an optional minimalist Tauri v2 + React 19 desktop vault UI.

Secrets live in authenticated `.vz` encrypted containers protected by **Argon2id + AES-256-GCM with full header AAD tamper binding**, decrypt strictly in RAM during `vault-zero run -- <cmd>`, and automatically scrub accidental secret leaks from child stdout/stderr — with **zero `.env` files on disk**, **zero cloud accounts**, and **$0/user/month forever**.

<p align="center">
  <img src="assets/demo-secret-vault.svg" alt="Vault Zero live workflow: Argon2id unlock, zero-disk subprocess injection, real-time stdout redaction" width="100%">
</p>

<!-- Optional raster fallback slot: assets/demo.gif -->

---

## Why This Exists

Modern engineering teams pay **$8 to $21 per developer per month** just to avoid committing `.env` files to Git. In return for that recurring seat tax, teams deal with:

- **Cloud sync delays and SSO lockouts** that break `npm run dev` when Wi-Fi drops or a third-party auth token expires.
- **Plaintext `.env` sprawl** scattered across developer laptops, backup drives, and container build contexts.
- **Enterprise ceremony** (hosted clusters, unseal shards, token leases, billing tiers) just to manage `dev`, `staging`, and `prod` environment variables.
- **Accidental log leaks** when a framework or debug statement prints `process.env` straight to stdout or CI logs.

`vault-zero` replaces that entire stack with a verifiable local cryptographic container, zero-disk subprocess environment injection, built-in rotation and entropy auditing, and schema-validated CLI integrations.

---

## SaaS Killed

| Capability | `vault-zero` (v1.0.0) | 1Password CLI | Doppler | Infisical Cloud | HashiCorp Vault Cloud |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Per-seat pricing** | **$0 / user / mo (MIT)** | $8–$19.95 / user / mo | $0–$21 / user / mo | $0–$18 / user / mo | Usage + cluster hourly billing |
| **Works 100% offline** | **Yes (zero cloud required)** | Partial (cache/sync dependent) | No (cloud primary) | No (cloud primary) | No (remote server required) |
| **Zero `.env` on disk (`run`)** | **Yes (RAM-only env injection)** | Yes (`op run`) | Yes (`doppler run`) | Yes (`infisical run`) | Requires agent/template |
| **Streaming stdout/stderr redaction** | **Built-in (`--redact-output`)** | Built-in (`--no-masking` off) | Limited | Limited | No |
| **Encryption primitive** | **Argon2id + AES-256-GCM + AAD** | PBKDF2 / SRP + AES-GCM | Cloud KMS / Envelope | Cloud KMS / AES-GCM | Transit / Shamir Seal |
| **Single static binary (`CGO_ENABLED=0`)** | **Yes (~5 MB Go binary)** | Closed-source binary | Go binary + cloud auth | Node/Go + cloud auth | Heavy server + CLI |
| **Offline entropy & 90-day rotation audit** | **Built-in (`vault-zero audit`)** | Paid tier dashboards | Paid tier alerts | Paid tier alerts | Enterprise policies |
| **Safe `.env.example` skeleton export** | **Built-in (values never exported)** | Manual | Manual | Manual | Manual |

---

## 1-Click Quick Start

### Option A: Initialize any repository with `npx create-vault-zero`

```bash
npx create-vault-zero
```

This creates `.vault-zero.json`, appends leak-prevention rules (`.env`, `.env.*`, `*.key`, `*.pem`, `*.vz.tmp*`) to `.gitignore`, and writes a key-only `.env.example` skeleton without touching existing entries. Preview safely first with:

```bash
npx create-vault-zero --dry-run
```

### Option B: Single static binary (Windows, Linux, macOS)

Build from source (`CGO_ENABLED=0`) or grab the prebuilt release binary:

```bash
# 1. Create an encrypted .vz vault (Argon2id 64 MiB + AES-256-GCM)
vault-zero init --vault project.vz --name billing-api

# 2. Store environment-scoped secrets (hidden prompt if value omitted)
vault-zero set DATABASE_URL "demo_postgres_dsn_local_placeholder" --env dev --tags db,core
vault-zero set WEBHOOK_SECRET --env prod --note "Rotate every 90 days"

# 3. Run your app with secrets injected strictly in RAM (ZERO .env files on disk)
vault-zero run --env dev --redact-output -- npm run dev

# 4. Run offline security hygiene audit (entropy, cross-env reuse, >90d rotation)
vault-zero audit --vault project.vz

# 5. Generate a safe, key-only .env.example template for Git
vault-zero export-template --env dev --out .env.example
```

### Migrating from a legacy `.env` file

```bash
# Import existing plaintext keys into encrypted dev environment
vault-zero import-env .env --env dev --vault project.vz

# Remove the plaintext .env file permanently
rm .env

# Run your app directly from the encrypted vault
vault-zero run --env dev --redact-output -- npm start
```

---

## Cryptographic Specification

`vault-zero` implements all cryptography directly with audited Go standard library and `golang.org/x/crypto` primitives — zero custom ciphers and zero CGO dependencies.

| Component | Implementation | Security Property |
| :--- | :--- | :--- |
| **Key Derivation (KDF)** | `golang.org/x/crypto/argon2.IDKey` (`time=3`, `memory=64 MiB`, `threads=4`, `keyLen=32`) | Memory-hard resistance against GPU/ASIC brute-force attacks |
| **Salt & Nonce** | 16-byte CSPRNG salt + 12-byte CSPRNG nonce (`crypto/rand`) regenerated on every save | Distinct keys and nonces across every vault write and master rotation |
| **Authenticated Cipher** | AES-256-GCM (`crypto/aes` + `crypto/cipher`) | Confidentiality + 128-bit GHASH authentication tag |
| **Header Tamper Binding (AAD)** | Canonical AAD: `vault-zero:v1:<version>:<format>:<kdf>:<cipher>:<time>:<memory>:<threads>:<salt_b64>` | Flipping ANY bit in version, KDF cost parameters, salt, nonce, or ciphertext immediately fails decryption |
| **Memory Hygiene** | `crypto.ZeroBytes(key)` executed in `defer` after every seal/open/lock | Minimizes derived key and passphrase residency in RAM |
| **Atomic Persistence** | Temp file in vault directory -> `chmod 0600` -> write -> `fsync()` -> close -> atomic `rename()` | Crash-safe writes with zero partial-write corruption |
| **Secret Generator** | Bitmask rejection sampling over `crypto/rand` (`random`, `hex`, `base64url`, 256-word `passphrase`, `custom`) | Strictly zero modulo bias across arbitrary charset sizes |
| **Streaming Redactor** | Sliding overlap tail buffer (`maxSecretLen - 1`) across stdout & stderr | Catches accidental secret leaks even when split across arbitrary write chunks |

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `vault-zero init [--vault project.vz] [--name app]` | Create a new Argon2id + AES-256-GCM `.vz` vault with `dev`, `staging`, `prod` scopes |
| `vault-zero set KEY [VALUE] [--env dev] [--note "..."] [--tags a,b]` | Store or update a secret, preserving version history and rotation timestamp |
| `vault-zero get KEY [--env dev] [--raw]` | Decrypt and display a single secret value |
| `vault-zero delete KEY [--env dev]` | Permanently remove a key from an environment |
| `vault-zero list [--env dev] [--reveal] [--json]` | List keys (masked by default) with version and rotation metadata |
| `vault-zero run [--env dev] [--redact-output] -- <cmd> [args...]` | Decrypt in RAM, inject env vars into child process, scrub output leaks, preserve exit code |
| `vault-zero gen [--mode random\|hex\|base64url\|passphrase\|custom] [--length 32] [--words 6]` | Generate uniform CSPRNG secrets with entropy calculation |
| `vault-zero import-env <file> [--env dev] [--overwrite]` | Parse and import `.env` files (`export`, quotes, escapes, inline comments) |
| `vault-zero export-template [--env dev] [--out .env.example]` | Export a key-only skeleton guaranteed to contain zero secret values |
| `vault-zero rotate-master [--vault project.vz]` | Re-encrypt vault with a new master passphrase, fresh salt, and fresh nonce |
| `vault-zero audit [--json]` | Score vault hygiene (`0-100`, Grade `A-F`) for weak entropy, cross-env reuse, and >90d staleness |
| `vault-zero serve [--addr 127.0.0.1:41900] [--auto-lock 300]` | Start loopback-only authenticated JSON API for the desktop UI |
| `vault-zero validate-plugins [--dir ./plugins]` | Validate all community CLI plugin manifests against `plugins/schema.json` |
| `vault-zero version` | Display version and cryptographic profile |

Passphrases are resolved cleanly in priority order:
1. `VAULT_ZERO_PASSPHRASE` environment variable (CI / automation)
2. `--passphrase-stdin` flag (piped secret managers / scripts)
3. Hidden interactive TTY prompt (`golang.org/x/term.ReadPassword`)

---

## Minimalist Desktop App (Tauri v2 + React 19)

`vault-zero` ships with an Apple-inspired minimalist Light/Dark Vault UI (`ui/`) wrapped in a lightweight Tauri v2 desktop shell (`src-tauri/`):

- **Dual-Mode Engine**: Bridges to the live loopback `vault-zero serve` Go daemon (`X-Vault-Token` per-session 256-bit Bearer auth + inactivity auto-lock) OR runs offline in WebCrypto AES-256-GCM Preview Mode directly in the browser.
- **Masked Secret Table**: `••••••••••••` default masking, click-to-reveal with automatic 10-second re-masking, environment switcher (`dev` / `staging` / `prod`), `.env` paste importer, and key-only `.env.example` exporter.
- **Secret Generator Drawer**: Real-time entropy meter in bits across Random, Hex, Base64URL, Passphrase, and Custom alphabets.
- **Security Audit Dashboard**: Offline `0-100` hygiene score, weak-entropy detection, cross-environment duplicate detection, and 90-day rotation SLA tracking.
- **Zero-Disk Run Builder**: Interactive CLI command composer with `--redact-output` toggle and RAM injection preview.

Run the UI locally:

```bash
# Terminal 1: Start the loopback Go daemon
vault-zero serve --vault project.vz --addr 127.0.0.1:41900

# Terminal 2: Launch the Vite + React 19 UI
cd ui && npm install && npm run dev
```

---

## Community CLI Integration Plugins

Schema-validated CLI integration manifests live in [`plugins/`](plugins/) and are checked by both `vault-zero validate-plugins` and `node scripts/validate-plugins.mjs`:

| Plugin ID | Category | Purpose |
| :--- | :--- | :--- |
| `dotenv-zero-disk-runner` | `runtime` | In-RAM env injection with automatic stdout/stderr leak redaction |
| `docker-compose-env-bridge` | `container` | Pass encrypted secrets to `docker compose up` with zero `.env` files on disk |
| `git-precommit-leak-guard` | `git-security` | Guard staged commits against plaintext `.env` tracking and sync `.env.example` |
| `rotation-90day-auditor` | `compliance` | CI-friendly JSON audit gate enforcing entropy and 90-day rotation policies |
| `kubernetes-sealed-export` | `orchestration` | Pipe secrets from RAM into `kubeseal` without writing plaintext Secret YAML |

---

## Building & Testing From Source

```bash
# Run Go static checks and full cryptographic + integration test suite
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -v -count=1 ./...

# Cross-compile static binaries for Windows, Linux, and macOS ARM64 + SHA256SUMS.txt
make build-all

# Validate community CLI plugins
node scripts/validate-plugins.mjs

# Typecheck and build the React 19 + TypeScript Vault UI
cd ui && npm install && npm run typecheck && npm run build
```

Docker multi-stage `scratch` image:

```bash
docker build -t vault-zero:1.0.0 .
docker run --rm vault-zero:1.0.0 version
```

---

## License

MIT License — see [LICENSE](LICENSE). Built and maintained by [xity4uu-a11y](https://github.com/xity4uu-a11y).
