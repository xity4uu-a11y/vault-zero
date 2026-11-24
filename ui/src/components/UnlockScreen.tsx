import React, { useEffect, useState } from "react";
import { discoverTauriDaemon, type DaemonConfig, VaultClient } from "../lib/api";
import type { ConnectionMode, VaultSession } from "../lib/types";
import { IconLock, IconMoon, IconShield, IconSun } from "./Icons";

type Props = {
  client: VaultClient;
  theme: "light" | "dark";
  onToggleTheme: () => void;
  onUnlocked: (session: VaultSession) => void;
};

export function UnlockScreen({ client, theme, onToggleTheme, onUnlocked }: Props) {
  const [mode, setMode] = useState<ConnectionMode>("preview");
  const [initNew, setInitNew] = useState<boolean>(!client.hasPreviewVault());
  const [vaultName, setVaultName] = useState("project");
  const [passphrase, setPassphrase] = useState("");
  const [daemonUrl, setDaemonUrl] = useState("http://127.0.0.1:41900");
  const [daemonToken, setDaemonToken] = useState("");
  const [vaultPath, setVaultPath] = useState("project.vz");
  const [daemonReachable, setDaemonReachable] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    discoverTauriDaemon().then((cfg) => {
      if (!active || !cfg) return;
      setMode("daemon");
      setDaemonUrl(cfg.url);
      setDaemonToken(cfg.token);
      setVaultPath(cfg.vaultPath);
      setDaemonReachable(true);
    });
    return () => {
      active = false;
    };
  }, []);

  async function handleCheckDaemon() {
    setError(null);
    const res = await client.checkDaemonHealth(daemonUrl);
    setDaemonReachable(res.ok);
    if (res.ok) {
      setInitNew(!res.vaultExists);
    } else {
      setError("Could not reach local daemon. Run `vault-zero serve` or switch to WebCrypto Preview.");
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!passphrase.trim()) {
      setError("Master passphrase is required.");
      return;
    }
    if (mode === "daemon" && !daemonToken.trim()) {
      setError("Daemon session token is required (printed by `vault-zero serve`).");
      return;
    }

    setBusy(true);
    try {
      const daemonCfg: DaemonConfig = {
        url: daemonUrl.replace(/\/+$/, ""),
        token: daemonToken.trim(),
        vaultPath: vaultPath.trim() || "project.vz",
      };
      const session = await client.unlock(mode, passphrase, {
        initNew,
        vaultName: vaultName.trim(),
        daemonCfg,
      });
      setPassphrase("");
      onUnlocked(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to unlock vault");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="unlock-page">
      <div className="unlock-card">
        <div className="unlock-header">
          <div className="brand-mark">
            <span className="brand-icon">
              <IconShield size={17} />
            </span>
            <span>Vault Zero</span>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            onClick={onToggleTheme}
            aria-label="Toggle color theme"
          >
            {theme === "light" ? <IconMoon size={16} /> : <IconSun size={16} />}
          </button>
        </div>

        <h1 className="unlock-title">{initNew ? "Initialize encrypted vault" : "Unlock vault"}</h1>
        <p className="unlock-subtitle">
          Zero-knowledge local secret management. Secrets stay encrypted on disk and unlock strictly in RAM.
        </p>

        <div className="segmented" role="tablist" aria-label="Vault backend mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "preview"}
            className={`segmented-btn ${mode === "preview" ? "active" : ""}`}
            onClick={() => {
              setMode("preview");
              setInitNew(!client.hasPreviewVault());
              setError(null);
            }}
          >
            WebCrypto Preview
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "daemon"}
            className={`segmented-btn ${mode === "daemon" ? "active" : ""}`}
            onClick={() => {
              setMode("daemon");
              setError(null);
            }}
          >
            Live Go Daemon
          </button>
        </div>

        {error && <div className="alert alert-fail">{error}</div>}

        <form onSubmit={handleSubmit}>
          {mode === "daemon" && (
            <>
              <div className="field">
                <label htmlFor="daemon-url">Loopback Daemon URL</label>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    id="daemon-url"
                    className="input mono"
                    value={daemonUrl}
                    onChange={(e) => setDaemonUrl(e.target.value)}
                    placeholder="http://127.0.0.1:41900"
                  />
                  <button type="button" className="btn btn-sm" onClick={handleCheckDaemon}>
                    Ping
                  </button>
                </div>
                {daemonReachable !== null && (
                  <div style={{ marginTop: 6 }}>
                    <span className={`badge ${daemonReachable ? "badge-pass" : "badge-fail"}`}>
                      {daemonReachable ? "Loopback daemon online" : "Daemon unreachable"}
                    </span>
                  </div>
                )}
              </div>

              <div className="field">
                <label htmlFor="daemon-token">Session Token (X-Vault-Token)</label>
                <input
                  id="daemon-token"
                  type="password"
                  className="input mono"
                  value={daemonToken}
                  onChange={(e) => setDaemonToken(e.target.value)}
                  placeholder="64-hex token from vault-zero serve"
                />
              </div>

              <div className="field">
                <label htmlFor="vault-path">Vault File Path (.vz)</label>
                <input
                  id="vault-path"
                  className="input mono"
                  value={vaultPath}
                  onChange={(e) => setVaultPath(e.target.value)}
                  placeholder="project.vz"
                />
              </div>
            </>
          )}

          {initNew && (
            <div className="field">
              <label htmlFor="vault-name">Vault Name</label>
              <input
                id="vault-name"
                className="input"
                value={vaultName}
                onChange={(e) => setVaultName(e.target.value)}
                placeholder="project"
              />
            </div>
          )}

          <div className="field">
            <label htmlFor="master-passphrase">Master Passphrase</label>
            <input
              id="master-passphrase"
              type="password"
              className="input"
              autoComplete="current-password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={initNew ? "Choose a strong master passphrase" : "Enter master passphrase"}
            />
          </div>

          <button type="submit" className="btn btn-primary full-width" disabled={busy}>
            <IconLock size={15} />
            {busy
              ? "Deriving key..."
              : initNew
                ? "Create & Unlock Vault"
                : "Unlock Vault"}
          </button>
        </form>

        <div
          style={{
            marginTop: 18,
            paddingTop: 14,
            borderTop: "1px solid var(--border-hairline)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            fontSize: 12,
            color: "var(--text-muted)",
          }}
        >
          <span className="mono">
            {mode === "daemon" ? "Argon2id + AES-256-GCM" : "WebCrypto AES-256-GCM"}
          </span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setInitNew((prev) => !prev)}
          >
            {initNew ? "Unlock existing" : "Create new vault"}
          </button>
        </div>
      </div>
    </div>
  );
}
