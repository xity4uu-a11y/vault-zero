import { useCallback, useEffect, useState } from "react";
import type { VaultClient } from "../lib/api";
import type { GeneratedSecret, GenerateMode, GenerateOptions } from "../lib/types";
import { IconCheck, IconClose, IconCopy, IconRefresh } from "./Icons";

type Props = {
  open: boolean;
  client: VaultClient;
  onClose: () => void;
  onInsert?: ((value: string) => void) | null;
  onNotify: (msg: string) => void;
};

export function GeneratorDrawer({ open, client, onClose, onInsert, onNotify }: Props) {
  const [opts, setOpts] = useState<GenerateOptions>({
    mode: "random",
    length: 32,
    words: 6,
    separator: "-",
    charset: "ABCDEFGHJKLMNPQRSTUVWXYZ23456789",
    include_upper: true,
    include_lower: true,
    include_digits: true,
    include_symbols: true,
  });
  const [result, setResult] = useState<GeneratedSecret | null>(null);
  const [copied, setCopied] = useState(false);

  const regenerate = useCallback(
    async (nextOpts: GenerateOptions) => {
      try {
        const res = await client.generateSecret(nextOpts);
        setResult(res);
      } catch {
        // Ignore transient invalid custom charset while typing
      }
    },
    [client]
  );

  useEffect(() => {
    if (open) {
      regenerate(opts);
    }
  }, [open, opts, regenerate]);

  if (!open) return null;

  const entropy = result?.entropy_bits ?? 0;
  const strengthBadge =
    entropy >= 128 ? "badge-pass" : entropy >= 64 ? "badge-warn" : "badge-fail";
  const strengthLabel = entropy >= 128 ? "Strong" : entropy >= 64 ? "Moderate" : "Weak";
  const progressPct = Math.min(100, Math.round((entropy / 256) * 100));

  async function handleCopy() {
    if (!result) return;
    await navigator.clipboard.writeText(result.value);
    setCopied(true);
    onNotify("Copied generated secret to clipboard");
    window.setTimeout(() => setCopied(false), 1600);
  }

  return (
    <div className="overlay" role="dialog" aria-modal="true" aria-label="CSPRNG Secret Generator">
      <div className="drawer">
        <div className="drawer-header">
          <div>
            <strong>Secret Generator</strong>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
              Rejection-sampled CSPRNG (zero modulo bias)
            </div>
          </div>
          <button type="button" className="btn btn-ghost btn-icon" onClick={onClose}>
            <IconClose size={16} />
          </button>
        </div>

        <div className="drawer-body">
          <div className="code-block mono" style={{ marginBottom: 12, minHeight: 68 }}>
            {result?.value ?? ""}
          </div>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: 14,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span className={`badge ${strengthBadge}`}>{strengthLabel}</span>
              <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                {entropy.toFixed(1)} bits
              </span>
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button type="button" className="btn btn-sm" onClick={() => regenerate(opts)}>
                <IconRefresh size={13} />
                Roll
              </button>
              <button type="button" className="btn btn-primary btn-sm" onClick={handleCopy}>
                {copied ? <IconCheck size={13} /> : <IconCopy size={13} />}
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
          </div>

          <div className="progress-track" style={{ marginBottom: 20 }}>
            <div className="progress-fill" style={{ width: `${progressPct}%` }} />
          </div>

          {onInsert && result && (
            <button
              type="button"
              className="btn btn-primary full-width"
              style={{ marginBottom: 20 }}
              onClick={() => {
                onInsert(result.value);
                onClose();
              }}
            >
              Use Value in Secret Field
            </button>
          )}

          <div className="field">
            <label htmlFor="gen-mode">Format Mode</label>
            <select
              id="gen-mode"
              className="select"
              value={opts.mode}
              onChange={(e) => setOpts({ ...opts, mode: e.target.value as GenerateMode })}
            >
              <option value="random">Random Password (Multi-class)</option>
              <option value="hex">Hexadecimal Token</option>
              <option value="base64url">Base64URL Token</option>
              <option value="passphrase">Word Passphrase</option>
              <option value="custom">Custom Alphabet</option>
            </select>
          </div>

          {opts.mode === "passphrase" ? (
            <>
              <div className="field">
                <label htmlFor="gen-words">Word Count: {opts.words}</label>
                <input
                  id="gen-words"
                  type="range"
                  min={4}
                  max={12}
                  value={opts.words}
                  onChange={(e) => setOpts({ ...opts, words: Number(e.target.value) })}
                  style={{ width: "100%" }}
                />
              </div>
              <div className="field">
                <label htmlFor="gen-sep">Word Separator</label>
                <input
                  id="gen-sep"
                  className="input mono"
                  value={opts.separator}
                  onChange={(e) => setOpts({ ...opts, separator: e.target.value })}
                />
              </div>
            </>
          ) : (
            <div className="field">
              <label htmlFor="gen-len">
                {opts.mode === "hex" || opts.mode === "base64url"
                  ? `Entropy Bytes: ${opts.length} (${opts.length * 8} bits)`
                  : `Length: ${opts.length} characters`}
              </label>
              <input
                id="gen-len"
                type="range"
                min={12}
                max={64}
                value={opts.length}
                onChange={(e) => setOpts({ ...opts, length: Number(e.target.value) })}
                style={{ width: "100%" }}
              />
            </div>
          )}

          {opts.mode === "random" && (
            <div className="field">
              <label>Character Classes</label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={opts.include_upper}
                  onChange={(e) => setOpts({ ...opts, include_upper: e.target.checked })}
                />
                <span>Uppercase (A-Z)</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={opts.include_lower}
                  onChange={(e) => setOpts({ ...opts, include_lower: e.target.checked })}
                />
                <span>Lowercase (a-z)</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={opts.include_digits}
                  onChange={(e) => setOpts({ ...opts, include_digits: e.target.checked })}
                />
                <span>Digits (0-9)</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={opts.include_symbols}
                  onChange={(e) => setOpts({ ...opts, include_symbols: e.target.checked })}
                />
                <span>Symbols (!@#$...)</span>
              </label>
            </div>
          )}

          {opts.mode === "custom" && (
            <div className="field">
              <label htmlFor="gen-charset">Custom Charset</label>
              <input
                id="gen-charset"
                className="input mono"
                value={opts.charset}
                onChange={(e) => setOpts({ ...opts, charset: e.target.value })}
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
