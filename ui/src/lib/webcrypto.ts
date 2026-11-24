import type {
  AuditFinding,
  AuditReport,
  GeneratedSecret,
  GenerateOptions,
  ImportReport,
  SecretEntry,
} from "./types";

const STORAGE_KEY = "vault-zero-webcrypto-envelope-v1";
const PBKDF2_ITERATIONS = 150_000;

const WORDLIST = [
  "acorn", "adobe", "agate", "alder", "alloy", "amber", "anchor", "anise",
  "anvil", "apron", "arbor", "arch", "ardor", "arena", "argon", "arrow",
  "aspen", "atlas", "attic", "audio", "augur", "azure", "badge", "baker",
  "balsa", "banjo", "barge", "baron", "basil", "basin", "batch", "bayou",
  "beach", "beech", "bench", "berry", "beryl", "bevel", "birch", "bison",
  "blade", "blank", "blaze", "bluff", "board", "boast", "bonus", "booth",
  "boron", "bound", "bower", "boxer", "brace", "braid", "brake", "brand",
  "brass", "brave", "bread", "briar", "brick", "bride", "brief", "brine",
  "cabin", "cable", "cacao", "cache", "cadet", "cairn", "camel", "canal",
  "candy", "canoe", "caper", "cargo", "carob", "carol", "carry", "carve",
  "cedar", "cello", "chafe", "chain", "chair", "chalk", "champ", "chant",
  "chard", "charm", "chart", "chase", "check", "cheek", "cheer", "chess",
  "civic", "clamp", "clang", "clasp", "clean", "clear", "cleft", "clerk",
  "cliff", "climb", "clink", "cloak", "clock", "clone", "close", "cloth",
  "coral", "corps", "couch", "court", "cover", "craft", "crane", "crate",
  "crave", "creek", "crest", "crisp", "crook", "cross", "crowd", "crown",
];

type PreviewEnvelope = {
  version: 1;
  format: "vault-zero-webcrypto";
  kdf: "pbkdf2-sha256";
  iterations: number;
  cipher: "aes-256-gcm";
  salt: string;
  nonce: string;
  ciphertext: string;
};

type PreviewPayload = {
  vault_name: string;
  environments: string[];
  secrets: Record<string, Record<string, SecretEntry>>;
};

function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

async function deriveAesKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function buildWebAAD(saltB64: string, iterations: number): ArrayBuffer {
  const encoded = new TextEncoder().encode(
    `vault-zero:webcrypto:v1:pbkdf2-sha256:${iterations}:aes-256-gcm:${saltB64}`
  );
  return toArrayBuffer(encoded);
}

async function sealPreview(payload: PreviewPayload, passphrase: string): Promise<PreviewEnvelope> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const saltB64 = toBase64(salt);
  const key = await deriveAesKey(passphrase, salt, PBKDF2_ITERATIONS);
  const aad = buildWebAAD(saltB64, PBKDF2_ITERATIONS);
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(nonce), additionalData: aad },
    key,
    plaintext
  );
  return {
    version: 1,
    format: "vault-zero-webcrypto",
    kdf: "pbkdf2-sha256",
    iterations: PBKDF2_ITERATIONS,
    cipher: "aes-256-gcm",
    salt: saltB64,
    nonce: toBase64(nonce),
    ciphertext: toBase64(new Uint8Array(encrypted)),
  };
}

async function openPreview(env: PreviewEnvelope, passphrase: string): Promise<PreviewPayload> {
  const salt = fromBase64(env.salt);
  const nonce = fromBase64(env.nonce);
  const ciphertext = fromBase64(env.ciphertext);
  const key = await deriveAesKey(passphrase, salt, env.iterations);
  const aad = buildWebAAD(env.salt, env.iterations);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(nonce), additionalData: aad },
    key,
    toArrayBuffer(ciphertext)
  );
  return JSON.parse(new TextDecoder().decode(decrypted)) as PreviewPayload;
}

function uniformInt(max: number): number {
  if (max <= 1) return 0;
  let bits = 0;
  while (1 << bits < max) bits++;
  const mask = (1 << bits) - 1;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    const val = buf[0] & mask;
    if (val < max) return val;
  }
}

export function generateSecretWebCrypto(opts: GenerateOptions): GeneratedSecret {
  if (opts.mode === "hex") {
    const bytes = Math.max(8, Math.min(256, opts.length || 32));
    const raw = crypto.getRandomValues(new Uint8Array(bytes));
    const value = Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join("");
    return { value, mode: "hex", entropy_bits: bytes * 8, charset_size: 16, length: value.length };
  }
  if (opts.mode === "base64url") {
    const bytes = Math.max(8, Math.min(256, opts.length || 32));
    const raw = crypto.getRandomValues(new Uint8Array(bytes));
    const value = toBase64(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    return { value, mode: "base64url", entropy_bits: bytes * 8, charset_size: 64, length: value.length };
  }
  if (opts.mode === "passphrase") {
    const words = Math.max(3, Math.min(20, opts.words || 6));
    const sep = opts.separator || "-";
    const picked: string[] = [];
    for (let i = 0; i < words; i++) {
      picked.push(WORDLIST[uniformInt(WORDLIST.length)]);
    }
    const value = picked.join(sep);
    const entropy = Math.round(words * Math.log2(WORDLIST.length) * 10) / 10;
    return { value, mode: "passphrase", entropy_bits: entropy, charset_size: WORDLIST.length, length: value.length };
  }

  let alphabet = "";
  if (opts.mode === "custom") {
    alphabet = Array.from(new Set((opts.charset || "ABCDEF0123456789").split(""))).join("");
  } else {
    if (opts.include_lower) alphabet += "abcdefghijklmnopqrstuvwxyz";
    if (opts.include_upper) alphabet += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (opts.include_digits) alphabet += "0123456789";
    if (opts.include_symbols) alphabet += "!@#$%^&*()-_=+[]{}|:,.?";
    if (!alphabet) alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  }

  const len = Math.max(8, Math.min(256, opts.length || 32));
  const chars = Array.from(alphabet);
  let value = "";
  for (let i = 0; i < len; i++) {
    value += chars[uniformInt(chars.length)];
  }
  const entropy = Math.round(len * Math.log2(chars.length) * 10) / 10;
  return { value, mode: opts.mode, entropy_bits: entropy, charset_size: chars.length, length: len };
}

export function estimateEntropyBits(value: string): number {
  const chars = Array.from(value);
  const n = chars.length;
  if (n === 0) return 0;

  const freq = new Map<string, number>();
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;

  for (const ch of chars) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
    if (ch >= "a" && ch <= "z") hasLower = true;
    else if (ch >= "A" && ch <= "Z") hasUpper = true;
    else if (ch >= "0" && ch <= "9") hasDigit = true;
    else hasSymbol = true;
  }
  if (freq.size <= 1) return 0;

  let shannonPerChar = 0;
  for (const count of freq.values()) {
    const p = count / n;
    shannonPerChar -= p * Math.log2(p);
  }
  const pool =
    (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDigit ? 10 : 0) + (hasSymbol ? 32 : 0) || 2;
  const effective = Math.min(n * Math.log2(pool), shannonPerChar * n * 1.35);
  return Math.round(effective * 10) / 10;
}

function buildDemoPayload(name: string): PreviewPayload {
  const now = new Date();
  const staleDate = new Date(now.getTime() - 108 * 24 * 60 * 60 * 1000).toISOString();
  const recentDate = new Date(now.getTime() - 12 * 24 * 60 * 60 * 1000).toISOString();
  const today = now.toISOString();

  return {
    vault_name: name || "project-preview",
    environments: ["dev", "staging", "prod"],
    secrets: {
      dev: {
        DATABASE_URL: {
          key: "DATABASE_URL",
          value: "demo_postgres_dsn_local_placeholder_5432",
          env: "dev",
          tags: ["database", "local"],
          note: "Local development PostgreSQL connection placeholder",
          created_at: recentDate,
          updated_at: recentDate,
          rotated_at: recentDate,
          version: 2,
        },
        REDIS_URL: {
          key: "REDIS_URL",
          value: "sample_redis_cache_endpoint_dev_6379",
          env: "dev",
          tags: ["cache"],
          note: "Local Redis cache DSN",
          created_at: today,
          updated_at: today,
          rotated_at: today,
          version: 1,
        },
        WEBHOOK_SIGNING_SECRET: {
          key: "WEBHOOK_SIGNING_SECRET",
          value: "example_webhook_token_01_shared_demo",
          env: "dev",
          tags: ["webhook"],
          note: "Webhook HMAC verifier placeholder",
          created_at: recentDate,
          updated_at: recentDate,
          rotated_at: recentDate,
          version: 1,
        },
      },
      staging: {
        DATABASE_URL: {
          key: "DATABASE_URL",
          value: "demo_postgres_dsn_staging_placeholder_9941",
          env: "staging",
          tags: ["database"],
          note: "Staging PostgreSQL cluster placeholder",
          created_at: recentDate,
          updated_at: recentDate,
          rotated_at: recentDate,
          version: 1,
        },
        WEBHOOK_SIGNING_SECRET: {
          key: "WEBHOOK_SIGNING_SECRET",
          value: "example_webhook_token_01_shared_demo",
          env: "staging",
          tags: ["webhook"],
          note: "Staging webhook verifier placeholder",
          created_at: recentDate,
          updated_at: recentDate,
          rotated_at: recentDate,
          version: 1,
        },
      },
      prod: {
        DATABASE_URL: {
          key: "DATABASE_URL",
          value: "demo_postgres_dsn_prod_isolated_placeholder_8812",
          env: "prod",
          tags: ["database", "critical"],
          note: "Production primary database placeholder",
          created_at: recentDate,
          updated_at: recentDate,
          rotated_at: recentDate,
          version: 4,
        },
        LEGACY_SIGNING_SALT: {
          key: "LEGACY_SIGNING_SALT",
          value: "example_legacy_signing_salt_overdue_90d_demo",
          env: "prod",
          tags: ["auth", "rotation-due"],
          note: "Scheduled for quarterly rotation",
          created_at: staleDate,
          updated_at: staleDate,
          rotated_at: staleDate,
          version: 1,
        },
      },
    },
  };
}

export class WebCryptoPreviewVault {
  private payload: PreviewPayload | null = null;
  private passphrase: string | null = null;

  hasStoredVault(): boolean {
    return Boolean(localStorage.getItem(STORAGE_KEY));
  }

  async init(name: string, passphrase: string, withSampleData = true): Promise<PreviewPayload> {
    if (!passphrase) throw new Error("Passphrase is required");
    const payload = withSampleData
      ? buildDemoPayload(name)
      : {
          vault_name: name || "project-preview",
          environments: ["dev", "staging", "prod"],
          secrets: { dev: {}, staging: {}, prod: {} },
        };
    const env = await sealPreview(payload, passphrase);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(env));
    this.payload = payload;
    this.passphrase = passphrase;
    return payload;
  }

  async unlock(passphrase: string): Promise<PreviewPayload> {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return this.init("project-preview", passphrase, true);
    }
    const env = JSON.parse(raw) as PreviewEnvelope;
    try {
      const payload = await openPreview(env, passphrase);
      this.payload = payload;
      this.passphrase = passphrase;
      return payload;
    } catch {
      throw new Error("Decryption failed: wrong passphrase or tampered WebCrypto envelope");
    }
  }

  lock(): void {
    this.payload = null;
    this.passphrase = null;
  }

  private async persist(): Promise<void> {
    if (!this.payload || !this.passphrase) throw new Error("Vault is locked");
    const env = await sealPreview(this.payload, this.passphrase);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(env));
  }

  list(env?: string): { vault_name: string; environments: string[]; secrets: SecretEntry[] } {
    if (!this.payload) throw new Error("Vault is locked");
    const out: SecretEntry[] = [];
    const targetEnvs = env ? [env] : [...this.payload.environments].sort();
    for (const e of targetEnvs) {
      const map = this.payload.secrets[e] || {};
      for (const k of Object.keys(map).sort()) {
        out.push({ ...map[k] });
      }
    }
    return {
      vault_name: this.payload.vault_name,
      environments: [...this.payload.environments],
      secrets: out,
    };
  }

  async set(env: string, key: string, value: string, note: string, tags: string[]): Promise<SecretEntry> {
    if (!this.payload) throw new Error("Vault is locked");
    if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(key)) {
      throw new Error(`Invalid secret key: ${key}`);
    }
    if (!this.payload.secrets[env]) {
      this.payload.secrets[env] = {};
      if (!this.payload.environments.includes(env)) {
        this.payload.environments.push(env);
      }
    }
    const now = new Date().toISOString();
    const existing = this.payload.secrets[env][key];
    const cleanTags = Array.from(new Set(tags.map((t) => t.trim().toLowerCase()).filter(Boolean))).sort();

    let next: SecretEntry;
    if (!existing) {
      next = {
        key,
        value,
        env,
        note: note.trim(),
        tags: cleanTags,
        created_at: now,
        updated_at: now,
        rotated_at: now,
        version: 1,
      };
    } else {
      const valueChanged = existing.value !== value;
      const history = existing.history ? [...existing.history] : [];
      if (valueChanged) {
        history.push({
          version: existing.version,
          value: existing.value,
          updated_at: existing.updated_at,
          note: existing.note,
        });
      }
      next = {
        ...existing,
        value,
        note: note.trim(),
        tags: cleanTags,
        updated_at: now,
        rotated_at: valueChanged ? now : existing.rotated_at,
        version: valueChanged ? existing.version + 1 : existing.version,
        history,
      };
    }
    this.payload.secrets[env][key] = next;
    await this.persist();
    return next;
  }

  async remove(env: string, key: string): Promise<void> {
    if (!this.payload) throw new Error("Vault is locked");
    if (this.payload.secrets[env]) {
      delete this.payload.secrets[env][key];
      await this.persist();
    }
  }

  async importDotEnv(env: string, content: string, overwrite: boolean): Promise<ImportReport> {
    if (!this.payload) throw new Error("Vault is locked");
    const lines = content.split(/\r?\n/);
    const report: ImportReport = { env, imported: 0, updated: 0, skipped: 0, keys: [] };

    for (const rawLine of lines) {
      let line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      if (line.startsWith("export ")) line = line.slice(7).trim();
      const idx = line.indexOf("=");
      if (idx <= 0) continue;
      const key = line.slice(0, idx).trim();
      let val = line.slice(idx + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      const exists = Boolean(this.payload.secrets[env]?.[key]);
      if (exists && !overwrite) {
        report.skipped++;
        continue;
      }
      await this.set(env, key, val, "imported from dotenv", ["imported"]);
      if (exists) report.updated++;
      else report.imported++;
      report.keys.push(key);
    }
    return report;
  }

  exportTemplate(env: string): string {
    const { vault_name, secrets } = this.list(env);
    const lines = [
      "# Generated by vault-zero export-template",
      `# Vault: ${vault_name} | Environment: ${env}`,
      "# Safe to commit: contains keys only, never secret values.",
      "",
    ];
    for (const s of secrets) {
      if (s.note) lines.push(`# ${s.note}`);
      lines.push(`${s.key}=`);
    }
    return lines.join("\n") + "\n";
  }

  audit(): AuditReport {
    if (!this.payload) throw new Error("Vault is locked");
    const entries = this.list().secrets;
    const now = Date.now();
    const findings: AuditFinding[] = [];
    const flagged = new Set<string>();
    const valueGroups = new Map<string, Array<{ env: string; key: string }>>();
    let weakCount = 0;
    let overdueCount = 0;
    let duplicateCount = 0;
    let totalEntropy = 0;
    let seq = 0;
    const nextId = () => `VZ-${String(++seq).padStart(3, "0")}`;

    for (const e of entries) {
      const ent = estimateEntropyBits(e.value);
      totalEntropy += ent;
      if (e.value.trim().length < 12 || ent < 40) {
        weakCount++;
        flagged.add(`${e.env}/${e.key}`);
        findings.push({
          id: nextId(),
          rule: "WEAK_ENTROPY",
          severity: e.env === "prod" ? "high" : "medium",
          env: e.env,
          key: e.key,
          message: `Estimated entropy is ${ent.toFixed(1)} bits (length ${e.value.length}).`,
          recommendation: "Generate a >= 128-bit credential using the Secret Generator drawer.",
        });
      }
      const ageDays = Math.floor((now - new Date(e.rotated_at).getTime()) / (24 * 60 * 60 * 1000));
      if (ageDays > 90) {
        overdueCount++;
        flagged.add(`${e.env}/${e.key}`);
        findings.push({
          id: nextId(),
          rule: "ROTATION_OVERDUE",
          severity: e.env === "prod" ? "high" : "medium",
          env: e.env,
          key: e.key,
          message: `Secret has not been rotated for ${ageDays} days (policy max: 90 days).`,
          recommendation: "Rotate the credential and update this entry.",
        });
      }
      const list = valueGroups.get(e.value) ?? [];
      list.push({ env: e.env, key: e.key });
      valueGroups.set(e.value, list);
    }

    for (const refs of valueGroups.values()) {
      if (refs.length <= 1) continue;
      duplicateCount += refs.length;
      const envs = new Set(refs.map((r) => r.env));
      const labels = refs.map((r) => `${r.env}/${r.key}`).sort();
      refs.forEach((r) => flagged.add(`${r.env}/${r.key}`));
      if (envs.size > 1) {
        findings.push({
          id: nextId(),
          rule: "DUPLICATE_CROSS_ENV",
          severity: envs.has("prod") ? "critical" : "high",
          env: refs[0].env,
          key: refs[0].key,
          message: `Identical secret value reused across environments: ${labels.join(", ")}.`,
          recommendation: "Provision isolated credentials per environment.",
        });
      }
    }

    let penalty = 0;
    for (const f of findings) {
      if (f.severity === "critical") penalty += 25;
      else if (f.severity === "high") penalty += 15;
      else if (f.severity === "medium") penalty += 8;
      else penalty += 3;
    }
    const score = Math.max(0, 100 - penalty);
    const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";

    return {
      vault_name: this.payload.vault_name,
      score,
      grade,
      total_secrets: entries.length,
      environments: this.payload.environments.length,
      findings,
      metrics: {
        healthy_secrets: Math.max(0, entries.length - flagged.size),
        weak_entropy_count: weakCount,
        duplicate_value_count: duplicateCount,
        overdue_rotation_count: overdueCount,
        average_entropy_bits: entries.length ? Math.round((totalEntropy / entries.length) * 10) / 10 : 0,
      },
      generated_at: new Date().toISOString(),
    };
  }
}
