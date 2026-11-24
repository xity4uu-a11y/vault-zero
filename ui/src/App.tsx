import { useCallback, useEffect, useMemo, useState } from "react";
import { AuditPanel } from "./components/AuditPanel";
import { GeneratorDrawer } from "./components/GeneratorDrawer";
import {
  IconKey,
  IconLock,
  IconMoon,
  IconPuzzle,
  IconShield,
  IconSun,
  IconTerminal,
} from "./components/Icons";
import { PluginsPanel } from "./components/PluginsDrawer";
import { RunBuilder } from "./components/RunBuilder";
import { SecretTable } from "./components/SecretTable";
import { UnlockScreen } from "./components/UnlockScreen";
import { VaultClient } from "./lib/api";
import type { AuditReport, PluginManifest, SecretEntry, VaultSession } from "./lib/types";

type TabId = "secrets" | "audit" | "run" | "plugins";

function formatCountdown(sec: number): string {
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function App() {
  const client = useMemo(() => new VaultClient(), []);
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [session, setSession] = useState<VaultSession | null>(null);
  const [tab, setTab] = useState<TabId>("secrets");
  const [activeEnv, setActiveEnv] = useState("dev");
  const [secrets, setSecrets] = useState<SecretEntry[]>([]);
  const [auditReport, setAuditReport] = useState<AuditReport | null>(null);
  const [plugins, setPlugins] = useState<PluginManifest[]>([]);
  const [countdown, setCountdown] = useState(300);

  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [generatorInsertCb, setGeneratorInsertCb] = useState<((val: string) => void) | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const notify = useCallback((msg: string) => {
    setToast(msg);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const id = window.setTimeout(() => setToast(null), 2400);
    return () => window.clearTimeout(id);
  }, [toast]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const refreshData = useCallback(async () => {
    const [listRes, reportRes, pluginsRes] = await Promise.all([
      client.listSecrets(),
      client.audit(),
      client.listPlugins(),
    ]);
    setSecrets(listRes.secrets);
    setAuditReport(reportRes);
    setPlugins(pluginsRes);
    setSession((prev) =>
      prev ? { ...prev, environments: listRes.environments, vaultName: listRes.vault_name } : prev
    );
  }, [client]);

  const handleLock = useCallback(async () => {
    await client.lock();
    setSession(null);
    setSecrets([]);
    setAuditReport(null);
    setGeneratorOpen(false);
    notify("Vault locked and decrypted keys cleared from memory");
  }, [client, notify]);

  // Auto-lock countdown timer
  useEffect(() => {
    if (!session) return;
    const interval = window.setInterval(() => {
      setCountdown((prev) => {
        if (prev <= 1) {
          void handleLock();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(interval);
  }, [session, handleLock]);

  const resetActivityTimer = useCallback(() => {
    if (session) {
      setCountdown(session.autoLockSeconds);
    }
  }, [session]);

  async function handleUnlocked(nextSession: VaultSession) {
    setSession(nextSession);
    setActiveEnv(nextSession.environments[0] || "dev");
    setCountdown(nextSession.autoLockSeconds);
    await refreshData();
    notify(`Unlocked ${nextSession.vaultName}`);
  }

  async function handleSaveSecret(env: string, key: string, value: string, note: string, tags: string[]) {
    resetActivityTimer();
    await client.upsertSecret(env, key, value, note, tags);
    await refreshData();
    notify(`Saved ${env}/${key}`);
  }

  async function handleDeleteSecret(env: string, key: string) {
    resetActivityTimer();
    await client.deleteSecret(env, key);
    await refreshData();
    notify(`Deleted ${env}/${key}`);
  }

  async function handleImportEnv(env: string, content: string, overwrite: boolean) {
    resetActivityTimer();
    const res = await client.importEnv(env, content, overwrite);
    await refreshData();
    notify(`Imported ${res.imported} new, ${res.updated} updated, ${res.skipped} skipped`);
  }

  async function handleExportTemplate(env: string): Promise<string> {
    resetActivityTimer();
    return client.exportTemplate(env);
  }

  if (!session) {
    return (
      <>
        <UnlockScreen
          client={client}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === "light" ? "dark" : "light"))}
          onUnlocked={handleUnlocked}
        />
        {toast && <div className="toast">{toast}</div>}
      </>
    );
  }

  const auditScoreClass =
    !auditReport || auditReport.score >= 85
      ? "badge-pass"
      : auditReport.score >= 65
        ? "badge-warn"
        : "badge-fail";

  return (
    <div className="app-shell" onClick={resetActivityTimer}>
      <aside className="sidebar">
        <div className="brand-mark" style={{ padding: "4px 8px" }}>
          <span className="brand-icon">
            <IconShield size={16} />
          </span>
          <div>
            <div style={{ lineHeight: 1.2 }}>Vault Zero</div>
            <div style={{ fontSize: 11, color: "var(--text-muted)", fontWeight: 400 }}>
              {session.vaultName}
            </div>
          </div>
        </div>

        <div className="sidebar-section-label">Workspace</div>
        <button
          type="button"
          className={`nav-item ${tab === "secrets" ? "active" : ""}`}
          onClick={() => setTab("secrets")}
        >
          <span className="nav-item-left">
            <IconKey size={15} />
            Secrets
          </span>
          <span className="badge">{secrets.length}</span>
        </button>

        <button
          type="button"
          className={`nav-item ${tab === "audit" ? "active" : ""}`}
          onClick={() => setTab("audit")}
        >
          <span className="nav-item-left">
            <IconShield size={15} />
            Security Audit
          </span>
          {auditReport && (
            <span className={`badge ${auditScoreClass}`}>{auditReport.score}</span>
          )}
        </button>

        <button
          type="button"
          className={`nav-item ${tab === "run" ? "active" : ""}`}
          onClick={() => setTab("run")}
        >
          <span className="nav-item-left">
            <IconTerminal size={15} />
            Run Builder
          </span>
        </button>

        <button
          type="button"
          className={`nav-item ${tab === "plugins" ? "active" : ""}`}
          onClick={() => setTab("plugins")}
        >
          <span className="nav-item-left">
            <IconPuzzle size={15} />
            CLI Plugins
          </span>
          <span className="badge">{plugins.length}</span>
        </button>

        <div className="sidebar-footer">
          <button
            type="button"
            className="btn full-width"
            onClick={() => {
              setGeneratorInsertCb(null);
              setGeneratorOpen(true);
            }}
          >
            <IconKey size={14} />
            Secret Generator
          </button>
          <div style={{ fontSize: 11.5, color: "var(--text-muted)", padding: "2px 6px" }} className="mono">
            {session.mode === "daemon" ? "Argon2id + AES-256-GCM" : "WebCrypto AES-256-GCM"}
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <span className="badge badge-pass">Unlocked in RAM</span>
            <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
              {session.vaultPath}
            </span>
          </div>
          <div className="topbar-right">
            <span className="badge mono" title="Inactivity auto-lock countdown">
              Auto-lock {formatCountdown(countdown)}
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-icon"
              onClick={() => setTheme((t) => (t === "light" ? "dark" : "light"))}
              aria-label="Toggle light and dark theme"
            >
              {theme === "light" ? <IconMoon size={15} /> : <IconSun size={15} />}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void handleLock()}>
              <IconLock size={13} />
              Lock
            </button>
          </div>
        </header>

        <main className="content">
          {tab === "secrets" && (
            <SecretTable
              environments={session.environments}
              activeEnv={activeEnv}
              onSelectEnv={setActiveEnv}
              secrets={secrets}
              onSaveSecret={handleSaveSecret}
              onDeleteSecret={handleDeleteSecret}
              onImportEnv={handleImportEnv}
              onExportTemplate={handleExportTemplate}
              onOpenGeneratorForField={(cb) => {
                setGeneratorInsertCb(() => cb);
                setGeneratorOpen(true);
              }}
              onNotify={notify}
            />
          )}

          {tab === "audit" && (
            <AuditPanel
              report={auditReport}
              onRefresh={() => {
                resetActivityTimer();
                void refreshData();
                notify("Vault audit refreshed");
              }}
            />
          )}

          {tab === "run" && (
            <RunBuilder
              vaultPath={session.vaultPath}
              environments={session.environments}
              secrets={secrets}
              onNotify={notify}
            />
          )}

          {tab === "plugins" && <PluginsPanel plugins={plugins} onNotify={notify} />}
        </main>
      </div>

      <GeneratorDrawer
        open={generatorOpen}
        client={client}
        onClose={() => {
          setGeneratorOpen(false);
          setGeneratorInsertCb(null);
        }}
        onInsert={generatorInsertCb}
        onNotify={notify}
      />

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
