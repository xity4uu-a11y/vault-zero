import { useState } from "react";
import type { PluginManifest } from "../lib/types";
import { IconCheck, IconCopy } from "./Icons";

type Props = {
  plugins: PluginManifest[];
  onNotify: (msg: string) => void;
};

export function PluginsPanel({ plugins, onNotify }: Props) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function handleCopy(plugin: PluginManifest) {
    const cmd =
      plugin.example_usage || `${plugin.command} ${plugin.args_template.join(" ")}`;
    await navigator.clipboard.writeText(cmd);
    setCopiedId(plugin.id);
    onNotify(`Copied ${plugin.name} command`);
    window.setTimeout(() => setCopiedId(null), 1600);
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">CLI Integration Plugins</h2>
          <p className="page-subtitle">
            Schema-validated community CLI integrations loaded from <span className="mono">plugins/*.json</span>.
          </p>
        </div>
        <span className="badge badge-pass">{plugins.length} validated manifests</span>
      </div>

      <div className="plugins-grid">
        {plugins.map((plugin) => (
          <div key={plugin.id} className="card card-pad" style={{ display: "flex", flexDirection: "column" }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginBottom: 8 }}>
              <strong style={{ fontSize: 14.5 }}>{plugin.name}</strong>
              <span className="badge mono">v{plugin.version}</span>
            </div>

            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 10 }}>
              <span className="badge">{plugin.category}</span>
              {plugin.hooks.map((h) => (
                <span key={h} className="badge mono">
                  hook:{h}
                </span>
              ))}
            </div>

            <p style={{ margin: "0 0 12px", fontSize: 12.5, color: "var(--text-secondary)", flex: 1 }}>
              {plugin.description}
            </p>

            <div style={{ marginBottom: 12 }}>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 4, textTransform: "uppercase", letterSpacing: "0.04em" }}>
                Permissions
              </div>
              <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                {plugin.permissions.map((perm) => (
                  <span key={perm} className="badge mono">
                    {perm}
                  </span>
                ))}
              </div>
            </div>

            <pre className="code-block mono" style={{ margin: "0 0 12px", padding: "8px 10px", fontSize: 11.5 }}>
              {plugin.example_usage || `${plugin.command} ${plugin.args_template.join(" ")}`}
            </pre>

            <button type="button" className="btn btn-sm full-width" onClick={() => handleCopy(plugin)}>
              {copiedId === plugin.id ? <IconCheck size={13} /> : <IconCopy size={13} />}
              {copiedId === plugin.id ? "Copied CLI Usage" : "Copy Usage Command"}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
