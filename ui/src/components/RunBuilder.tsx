import { useState } from "react";
import type { SecretEntry } from "../lib/types";
import { IconCheck, IconCopy, IconTerminal } from "./Icons";

type Props = {
  vaultPath: string;
  environments: string[];
  secrets: SecretEntry[];
  onNotify: (msg: string) => void;
};

export function RunBuilder({ vaultPath, environments, secrets, onNotify }: Props) {
  const [env, setEnv] = useState(environments[0] || "dev");
  const [command, setCommand] = useState("npm run dev");
  const [redactOutput, setRedactOutput] = useState(true);
  const [copied, setCopied] = useState(false);

  const displayVault = vaultPath.startsWith("browser-webcrypto://") ? "project.vz" : vaultPath;
  const scopedSecrets = secrets.filter((s) => s.env === env);

  const cliParts = [
    "vault-zero run",
    `--vault ${displayVault}`,
    `--env ${env}`,
    ...(redactOutput ? ["--redact-output"] : []),
    "--",
    command.trim() || "npm start",
  ];
  const generatedCmd = cliParts.join(" ");

  async function handleCopy() {
    await navigator.clipboard.writeText(generatedCmd);
    setCopied(true);
    onNotify("Copied vault-zero run command");
    window.setTimeout(() => setCopied(false), 1600);
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Zero-Disk Run Builder</h2>
          <p className="page-subtitle">
            Decrypt secrets strictly in RAM and inject them into a child process without ever writing a .env file to disk.
          </p>
        </div>
      </div>

      <div className="card card-pad" style={{ marginBottom: 18 }}>
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "180px 1fr",
            gap: 14,
            marginBottom: 14,
          }}
        >
          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="run-env">Environment</label>
            <select
              id="run-env"
              className="select"
              value={env}
              onChange={(e) => setEnv(e.target.value)}
            >
              {environments.map((e) => (
                <option key={e} value={e}>
                  {e}
                </option>
              ))}
            </select>
          </div>
          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="run-cmd">Target Command</label>
            <input
              id="run-cmd"
              className="input mono"
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              placeholder="npm run dev"
            />
          </div>
        </div>

        <label className="checkbox-row" style={{ marginBottom: 16 }}>
          <input
            type="checkbox"
            checked={redactOutput}
            onChange={(e) => setRedactOutput(e.target.checked)}
          />
          <span>
            Enable <span className="mono">--redact-output</span> streaming scrubber (replaces accidental secret leaks in stdout/stderr with <span className="mono">[REDACTED:VAULT-ZERO]</span>)
          </span>
        </label>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
          <span style={{ fontSize: 12, fontWeight: 500, color: "var(--text-secondary)" }}>
            Generated CLI Command
          </span>
          <button type="button" className="btn btn-primary btn-sm" onClick={handleCopy}>
            {copied ? <IconCheck size={13} /> : <IconCopy size={13} />}
            {copied ? "Copied" : "Copy Command"}
          </button>
        </div>
        <pre className="code-block mono" style={{ margin: 0 }}>
          $ {generatedCmd}
        </pre>
      </div>

      <div className="card card-pad">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
          <div style={{ display: "inline-flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
            <IconTerminal size={15} />
            <span>In-Memory Injection Preview ({env})</span>
          </div>
          <span className="badge badge-pass">0 files written to disk</span>
        </div>

        <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginBottom: 12 }}>
          {scopedSecrets.length} environment {scopedSecrets.length === 1 ? "variable" : "variables"} will be injected directly into the child process environment block in RAM:
        </div>

        {scopedSecrets.length === 0 ? (
          <div style={{ fontSize: 13, color: "var(--text-muted)" }}>
            No keys stored in {env} yet.
          </div>
        ) : (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            {scopedSecrets.map((s) => (
              <span key={s.key} className="badge mono">
                {s.key}=••••••••
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
