# Contributing to vault-zero

Contributions are welcome — especially community CLI integration plugins, cross-platform runner improvements, and cryptographic audits.

## Adding a Community CLI Plugin

1. Create a new JSON manifest under `plugins/<your-plugin-id>.json` following `plugins/schema.json`.
2. Ensure the `id` is kebab-case and matches the filename stem exactly.
3. Restrict `permissions` strictly to the least-privilege allowlist defined in `plugins/schema.json`:
   - `read-secrets`
   - `read-metadata`
   - `inject-env`
   - `scan-staged`
   - `export-sealed`
   - `audit-report`
4. Validate with both the Node validator and Go CLI:

```bash
node scripts/validate-plugins.mjs
go run ./cmd/vault-zero validate-plugins --dir ./plugins
```

## Development & Verification Checklist

Before opening a pull request, confirm every check passes cleanly:

```bash
# 1. Go static analysis and tests (CGO_ENABLED=0)
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -v -count=1 ./...

# 2. Plugin schema validation
node scripts/validate-plugins.mjs

# 3. Launcher CLI smoke check
node bin/create-vault-zero.mjs --version
node bin/create-vault-zero.mjs --dry-run

# 4. React 19 + TypeScript UI typecheck & production build
cd ui && npm install && npm run typecheck && npm run build
```

## Security & Hygiene Guidelines

- **Never commit real credentials or real-looking tokens** in tests, docs, or sample fixtures. Use unmistakable synthetic placeholders (for example `demo_postgres_dsn_local_placeholder`).
- **Keep `CGO_ENABLED=0` clean** so release binaries remain static and reproducible across Windows, Linux, and macOS.
- **Cryptographic changes** (KDF parameters, AAD canonical encoding, envelope format, or rejection sampling) require unit tests covering tamper rejection and backward compatibility.
- **UI & documentation style**: Follow the Apple-inspired minimalist Light/Dark design system (1px hairline borders, Inter + JetBrains Mono typography, muted semantic status colors). Do not use emojis or neon gradients in source code, UI, SVGs, or docs.
