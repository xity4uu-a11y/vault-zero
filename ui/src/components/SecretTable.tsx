import React, { useEffect, useState } from "react";
import type { SecretEntry } from "../lib/types";
import {
  IconCheck,
  IconCopy,
  IconDownload,
  IconEye,
  IconEyeOff,
  IconKey,
  IconPlus,
  IconSearch,
  IconTrash,
  IconUpload,
  IconClose,
} from "./Icons";

type Props = {
  environments: string[];
  activeEnv: string;
  onSelectEnv: (env: string) => void;
  secrets: SecretEntry[];
  onSaveSecret: (env: string, key: string, value: string, note: string, tags: string[]) => Promise<void>;
  onDeleteSecret: (env: string, key: string) => Promise<void>;
  onImportEnv: (env: string, content: string, overwrite: boolean) => Promise<void>;
  onExportTemplate: (env: string) => Promise<string>;
  onOpenGeneratorForField: (onInsert: (val: string) => void) => void;
  onNotify: (msg: string) => void;
};

function daysSince(iso: string): number {
  const diff = Date.now() - new Date(iso).getTime();
  return Math.max(0, Math.floor(diff / (24 * 60 * 60 * 1000)));
}

export function SecretTable({
  environments,
  activeEnv,
  onSelectEnv,
  secrets,
  onSaveSecret,
  onDeleteSecret,
  onImportEnv,
  onExportTemplate,
  onOpenGeneratorForField,
  onNotify,
}: Props) {
  const [search, setSearch] = useState("");
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Add/Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editKey, setEditKey] = useState("");
  const [editValue, setEditValue] = useState("");
  const [editNote, setEditNote] = useState("");
  const [editTags, setEditTags] = useState("");
  const [editingExisting, setEditingExisting] = useState(false);

  // Import modal state
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importOverwrite, setImportOverwrite] = useState(false);

  // Template preview modal
  const [templatePreview, setTemplatePreview] = useState<string | null>(null);

  // Auto-hide revealed values after 10 seconds for shoulder-surfing protection.
  useEffect(() => {
    const keys = Object.keys(revealed).filter((k) => revealed[k]);
    if (keys.length === 0) return;
    const timer = window.setTimeout(() => {
      setRevealed({});
    }, 10_000);
    return () => window.clearTimeout(timer);
  }, [revealed]);

  const envSecrets = secrets.filter((s) => s.env === activeEnv);
  const filtered = envSecrets.filter((s) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      s.key.toLowerCase().includes(q) ||
      (s.note ?? "").toLowerCase().includes(q) ||
      (s.tags ?? []).some((t) => t.toLowerCase().includes(q))
    );
  });

  function openCreateModal() {
    setEditingExisting(false);
    setEditKey("");
    setEditValue("");
    setEditNote("");
    setEditTags("");
    setModalOpen(true);
  }

  function openEditModal(entry: SecretEntry) {
    setEditingExisting(true);
    setEditKey(entry.key);
    setEditValue(entry.value);
    setEditNote(entry.note ?? "");
    setEditTags((entry.tags ?? []).join(", "));
    setModalOpen(true);
  }

  async function handleSaveModal(e: React.FormEvent) {
    e.preventDefault();
    if (!editKey.trim()) return;
    const tags = editTags
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    await onSaveSecret(activeEnv, editKey.trim(), editValue, editNote, tags);
    setModalOpen(false);
  }

  async function handleCopyValue(entry: SecretEntry) {
    await navigator.clipboard.writeText(entry.value);
    setCopiedKey(`${entry.env}/${entry.key}`);
    onNotify(`Copied ${entry.key} to clipboard`);
    window.setTimeout(() => setCopiedKey(null), 1800);
  }

  async function handleImportSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!importText.trim()) return;
    await onImportEnv(activeEnv, importText, importOverwrite);
    setImportText("");
    setImportOpen(false);
  }

  async function handleOpenTemplate() {
    const tmpl = await onExportTemplate(activeEnv);
    setTemplatePreview(tmpl);
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">Secrets</h2>
          <p className="page-subtitle">
            Environment-scoped credentials encrypted at rest. Revealed values automatically re-mask after 10 seconds.
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button type="button" className="btn" onClick={() => setImportOpen(true)}>
            <IconUpload size={14} />
            Import .env
          </button>
          <button type="button" className="btn" onClick={handleOpenTemplate}>
            <IconDownload size={14} />
            Export .env.example
          </button>
          <button type="button" className="btn btn-primary" onClick={openCreateModal}>
            <IconPlus size={14} />
            New Secret
          </button>
        </div>
      </div>

      <div className="card">
        <div className="toolbar">
          <div className="env-pills" role="tablist" aria-label="Environments">
            {environments.map((env) => {
              const count = secrets.filter((s) => s.env === env).length;
              return (
                <button
                  key={env}
                  type="button"
                  role="tab"
                  aria-selected={activeEnv === env}
                  className={`env-pill ${activeEnv === env ? "active" : ""}`}
                  onClick={() => onSelectEnv(env)}
                >
                  <span>{env}</span>
                  <span className="badge" style={{ padding: "0 6px", fontSize: 11 }}>
                    {count}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="search-wrap">
            <IconSearch size={14} />
            <input
              className="input search-input"
              placeholder="Filter keys, tags, notes..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>

        <div className="table-wrap">
          {filtered.length === 0 ? (
            <div className="empty-state">
              <div style={{ fontWeight: 500, marginBottom: 6 }}>No secrets in {activeEnv}</div>
              <div style={{ fontSize: 12.5, marginBottom: 14 }}>
                Add a secret directly or import an existing local .env file.
              </div>
              <button type="button" className="btn btn-primary btn-sm" onClick={openCreateModal}>
                <IconPlus size={14} />
                Add first secret
              </button>
            </div>
          ) : (
            <table className="secret-table">
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Value</th>
                  <th>Rotation</th>
                  <th>Version</th>
                  <th style={{ textAlign: "right" }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((entry) => {
                  const rowId = `${entry.env}/${entry.key}`;
                  const isShown = Boolean(revealed[rowId]);
                  const age = daysSince(entry.rotated_at);
                  const ageClass = age > 90 ? "badge-fail" : age >= 75 ? "badge-warn" : "badge-pass";
                  return (
                    <tr key={rowId}>
                      <td>
                        <div className="secret-key-cell mono">{entry.key}</div>
                        {entry.note && <div className="secret-note">{entry.note}</div>}
                        {entry.tags && entry.tags.length > 0 && (
                          <div style={{ display: "flex", gap: 4, marginTop: 4, flexWrap: "wrap" }}>
                            {entry.tags.map((t) => (
                              <span key={t} className="badge">
                                {t}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td>
                        <div className="secret-value-box mono">
                          <span className={`secret-value-text ${isShown ? "" : "masked-dots"}`}>
                            {isShown ? entry.value : "••••••••••••"}
                          </span>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon"
                            style={{ width: 24, height: 24 }}
                            onClick={() =>
                              setRevealed((prev) => ({ ...prev, [rowId]: !prev[rowId] }))
                            }
                            aria-label={isShown ? `Hide ${entry.key}` : `Reveal ${entry.key}`}
                          >
                            {isShown ? <IconEyeOff size={14} /> : <IconEye size={14} />}
                          </button>
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${ageClass}`}>
                          {age === 0 ? "Today" : `${age}d ago`}
                        </span>
                      </td>
                      <td>
                        <span className="badge mono">v{entry.version}</span>
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon"
                            onClick={() => handleCopyValue(entry)}
                            aria-label={`Copy ${entry.key}`}
                          >
                            {copiedKey === rowId ? <IconCheck size={14} /> : <IconCopy size={14} />}
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => openEditModal(entry)}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon"
                            onClick={() => onDeleteSecret(entry.env, entry.key)}
                            aria-label={`Delete ${entry.key}`}
                          >
                            <IconTrash size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Add / Edit Secret Modal */}
      {modalOpen && (
        <div className="overlay modal-overlay" role="dialog" aria-modal="true">
          <div className="modal">
            <div className="modal-header">
              <strong>
                {editingExisting ? `Edit ${editKey} (${activeEnv})` : `Add secret to ${activeEnv}`}
              </strong>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setModalOpen(false)}
              >
                <IconClose size={15} />
              </button>
            </div>
            <form onSubmit={handleSaveModal}>
              <div className="modal-body">
                <div className="field">
                  <label htmlFor="secret-key-input">Key</label>
                  <input
                    id="secret-key-input"
                    className="input mono"
                    value={editKey}
                    disabled={editingExisting}
                    onChange={(e) => setEditKey(e.target.value)}
                    placeholder="DATABASE_URL"
                    required
                  />
                </div>
                <div className="field">
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      marginBottom: 6,
                    }}
                  >
                    <label htmlFor="secret-val-input" style={{ marginBottom: 0 }}>
                      Value
                    </label>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => onOpenGeneratorForField((val) => setEditValue(val))}
                    >
                      <IconKey size={13} />
                      Generate CSPRNG
                    </button>
                  </div>
                  <input
                    id="secret-val-input"
                    className="input mono"
                    value={editValue}
                    onChange={(e) => setEditValue(e.target.value)}
                    placeholder="Enter secret value"
                    required
                  />
                </div>
                <div className="field">
                  <label htmlFor="secret-note-input">Note (optional)</label>
                  <input
                    id="secret-note-input"
                    className="input"
                    value={editNote}
                    onChange={(e) => setEditNote(e.target.value)}
                    placeholder="Service description or rotation procedure"
                  />
                </div>
                <div className="field" style={{ marginBottom: 0 }}>
                  <label htmlFor="secret-tags-input">Tags (comma-separated)</label>
                  <input
                    id="secret-tags-input"
                    className="input"
                    value={editTags}
                    onChange={(e) => setEditTags(e.target.value)}
                    placeholder="database, auth, quarterly"
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn" onClick={() => setModalOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary">
                  Save Encrypted
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Import .env Modal */}
      {importOpen && (
        <div className="overlay modal-overlay" role="dialog" aria-modal="true">
          <div className="modal">
            <div className="modal-header">
              <strong>Import .env into {activeEnv}</strong>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setImportOpen(false)}
              >
                <IconClose size={15} />
              </button>
            </div>
            <form onSubmit={handleImportSubmit}>
              <div className="modal-body">
                <div className="field">
                  <label htmlFor="dotenv-paste">Paste .env contents</label>
                  <textarea
                    id="dotenv-paste"
                    className="textarea mono"
                    value={importText}
                    onChange={(e) => setImportText(e.target.value)}
                    placeholder={"DATABASE_URL=demo_postgres_dsn_local\nREDIS_URL=redis://localhost:6379/0"}
                  />
                </div>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={importOverwrite}
                    onChange={(e) => setImportOverwrite(e.target.checked)}
                  />
                  <span>Overwrite existing keys in {activeEnv}</span>
                </label>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn" onClick={() => setImportOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary">
                  Import Encrypted
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Safe Template Export Modal */}
      {templatePreview !== null && (
        <div className="overlay modal-overlay" role="dialog" aria-modal="true">
          <div className="modal">
            <div className="modal-header">
              <strong>Key-Only .env.example ({activeEnv})</strong>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setTemplatePreview(null)}
              >
                <IconClose size={15} />
              </button>
            </div>
            <div className="modal-body">
              <div className="alert alert-pass">
                Zero secret values included. Safe to commit into version control.
              </div>
              <pre className="code-block mono">{templatePreview}</pre>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  await navigator.clipboard.writeText(templatePreview);
                  onNotify("Copied key-only .env.example template");
                }}
              >
                <IconCopy size={14} />
                Copy Template
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setTemplatePreview(null)}
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
