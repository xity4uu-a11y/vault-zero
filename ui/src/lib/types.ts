export type ConnectionMode = "daemon" | "preview";

export type SecretVersion = {
  version: number;
  value: string;
  updated_at: string;
  note?: string;
};

export type SecretEntry = {
  key: string;
  value: string;
  env: string;
  tags?: string[];
  note?: string;
  created_at: string;
  updated_at: string;
  rotated_at: string;
  version: number;
  history?: SecretVersion[];
};

export type AuditSeverity = "critical" | "high" | "medium" | "low";

export type AuditFinding = {
  id: string;
  rule: string;
  severity: AuditSeverity;
  env: string;
  key: string;
  message: string;
  recommendation: string;
};

export type AuditReport = {
  vault_name: string;
  score: number;
  grade: string;
  total_secrets: number;
  environments: number;
  findings: AuditFinding[];
  metrics: {
    healthy_secrets: number;
    weak_entropy_count: number;
    duplicate_value_count: number;
    overdue_rotation_count: number;
    average_entropy_bits: number;
  };
  generated_at: string;
};

export type GenerateMode = "random" | "hex" | "base64url" | "passphrase" | "custom";

export type GenerateOptions = {
  mode: GenerateMode;
  length: number;
  words: number;
  separator: string;
  charset: string;
  include_upper: boolean;
  include_lower: boolean;
  include_digits: boolean;
  include_symbols: boolean;
};

export type GeneratedSecret = {
  value: string;
  mode: GenerateMode;
  entropy_bits: number;
  charset_size: number;
  length: number;
};

export type PluginManifest = {
  id: string;
  name: string;
  version: string;
  description: string;
  category: string;
  author: string;
  command: string;
  args_template: string[];
  hooks: string[];
  permissions: string[];
  example_usage?: string;
  config_defaults?: Record<string, string | number | boolean>;
};

export type ImportReport = {
  env: string;
  imported: number;
  updated: number;
  skipped: number;
  keys: string[];
};

export type VaultSession = {
  mode: ConnectionMode;
  vaultName: string;
  vaultPath: string;
  environments: string[];
  autoLockSeconds: number;
};
