import { BUNDLED_PLUGINS } from "./pluginsData";
import type {
  AuditReport,
  ConnectionMode,
  GeneratedSecret,
  GenerateOptions,
  ImportReport,
  PluginManifest,
  SecretEntry,
  VaultSession,
} from "./types";
import { generateSecretWebCrypto, WebCryptoPreviewVault } from "./webcrypto";

type TauriBridge = {
  core?: {
    invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
};

declare global {
  interface Window {
    __TAURI__?: TauriBridge;
  }
}

export type DaemonConfig = {
  url: string;
  token: string;
  vaultPath: string;
};

export async function discoverTauriDaemon(): Promise<DaemonConfig | null> {
  const invoke = window.__TAURI__?.core?.invoke;
  if (!invoke) return null;
  try {
    const conn = await invoke<{ url: string; token: string; vault_path: string; running: boolean }>(
      "get_daemon_connection"
    );
    if (conn && conn.running && conn.token) {
      return { url: conn.url, token: conn.token, vaultPath: conn.vault_path };
    }
  } catch {
    return null;
  }
  return null;
}

export class VaultClient {
  private mode: ConnectionMode = "preview";
  private daemon: DaemonConfig = {
    url: "http://127.0.0.1:41900",
    token: "",
    vaultPath: "project.vz",
  };
  private preview = new WebCryptoPreviewVault();

  getMode(): ConnectionMode {
    return this.mode;
  }

  hasPreviewVault(): boolean {
    return this.preview.hasStoredVault();
  }

  configureDaemon(cfg: DaemonConfig): void {
    this.daemon = { ...cfg };
  }

  private async daemonRequest<T>(path: string, init?: RequestInit): Promise<T> {
    const resp = await fetch(`${this.daemon.url}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        "X-Vault-Token": this.daemon.token,
        ...(init?.headers ?? {}),
      },
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const msg = (data as { error?: string }).error || `Daemon request failed (HTTP ${resp.status})`;
      throw new Error(msg);
    }
    return data as T;
  }

  async checkDaemonHealth(url: string): Promise<{ ok: boolean; vaultExists: boolean; version?: string }> {
    try {
      const resp = await fetch(`${url}/api/v1/health`);
      if (!resp.ok) return { ok: false, vaultExists: false };
      const data = (await resp.json()) as { status?: string; vault_exists?: boolean; version?: string };
      return { ok: data.status === "ok", vaultExists: Boolean(data.vault_exists), version: data.version };
    } catch {
      return { ok: false, vaultExists: false };
    }
  }

  async unlock(
    mode: ConnectionMode,
    passphrase: string,
    opts?: { initNew?: boolean; vaultName?: string; daemonCfg?: DaemonConfig }
  ): Promise<VaultSession> {
    this.mode = mode;
    if (mode === "preview") {
      const payload = opts?.initNew
        ? await this.preview.init(opts.vaultName || "project-preview", passphrase, true)
        : await this.preview.unlock(passphrase);
      return {
        mode: "preview",
        vaultName: payload.vault_name,
        vaultPath: "browser-webcrypto://project.vz",
        environments: payload.environments,
        autoLockSeconds: 300,
      };
    }

    if (opts?.daemonCfg) {
      this.configureDaemon(opts.daemonCfg);
    }
    const endpoint = opts?.initNew ? "/api/v1/vault/init" : "/api/v1/vault/unlock";
    const res = await this.daemonRequest<{
      vault_name: string;
      vault_path: string;
      environments: string[];
    }>(endpoint, {
      method: "POST",
      body: JSON.stringify({
        name: opts?.vaultName || "",
        passphrase,
        vault_path: this.daemon.vaultPath,
      }),
    });

    return {
      mode: "daemon",
      vaultName: res.vault_name,
      vaultPath: res.vault_path,
      environments: res.environments,
      autoLockSeconds: 300,
    };
  }

  async lock(): Promise<void> {
    if (this.mode === "preview") {
      this.preview.lock();
      return;
    }
    await this.daemonRequest("/api/v1/vault/lock", { method: "POST" }).catch(() => undefined);
  }

  async listSecrets(env?: string): Promise<{ vault_name: string; environments: string[]; secrets: SecretEntry[] }> {
    if (this.mode === "preview") {
      return this.preview.list(env);
    }
    const qs = env ? `?env=${encodeURIComponent(env)}` : "";
    return this.daemonRequest(`/api/v1/secrets${qs}`);
  }

  async upsertSecret(env: string, key: string, value: string, note: string, tags: string[]): Promise<SecretEntry> {
    if (this.mode === "preview") {
      return this.preview.set(env, key, value, note, tags);
    }
    return this.daemonRequest("/api/v1/secrets", {
      method: "POST",
      body: JSON.stringify({ env, key, value, note, tags }),
    });
  }

  async deleteSecret(env: string, key: string): Promise<void> {
    if (this.mode === "preview") {
      return this.preview.remove(env, key);
    }
    await this.daemonRequest(`/api/v1/secrets/${encodeURIComponent(env)}/${encodeURIComponent(key)}`, {
      method: "DELETE",
    });
  }

  async importEnv(env: string, content: string, overwrite: boolean): Promise<ImportReport> {
    if (this.mode === "preview") {
      return this.preview.importDotEnv(env, content, overwrite);
    }
    return this.daemonRequest("/api/v1/secrets/import-env", {
      method: "POST",
      body: JSON.stringify({ env, content, overwrite }),
    });
  }

  async exportTemplate(env: string): Promise<string> {
    if (this.mode === "preview") {
      return this.preview.exportTemplate(env);
    }
    const res = await this.daemonRequest<{ template: string }>(
      `/api/v1/secrets/export-template?env=${encodeURIComponent(env)}`
    );
    return res.template;
  }

  async generateSecret(opts: GenerateOptions): Promise<GeneratedSecret> {
    if (this.mode === "preview") {
      return generateSecretWebCrypto(opts);
    }
    return this.daemonRequest("/api/v1/generate", {
      method: "POST",
      body: JSON.stringify(opts),
    });
  }

  async audit(): Promise<AuditReport> {
    if (this.mode === "preview") {
      return this.preview.audit();
    }
    return this.daemonRequest("/api/v1/audit");
  }

  async listPlugins(): Promise<PluginManifest[]> {
    if (this.mode === "preview") {
      return BUNDLED_PLUGINS;
    }
    try {
      const res = await this.daemonRequest<{ plugins: PluginManifest[] }>("/api/v1/plugins");
      return res.plugins.length > 0 ? res.plugins : BUNDLED_PLUGINS;
    } catch {
      return BUNDLED_PLUGINS;
    }
  }
}
