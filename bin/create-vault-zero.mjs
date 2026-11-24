#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

const VERSION = "1.0.0";

const HELP_TEXT = `create-vault-zero v${VERSION}
Initialize zero-knowledge local secret management in any repository.

Usage:
  npx create-vault-zero [options]

Options:
  --dir <path>       Target project directory (default: current working directory)
  --vault <file>     Encrypted vault filename (default: project.vz)
  --env <name>       Default environment name (default: dev)
  --dry-run          Preview changes without writing files
  --force            Overwrite existing .vault-zero.json configuration
  -v, --version      Print CLI version
  -h, --help         Show this help output

Examples:
  npx create-vault-zero
  npx create-vault-zero --dir ./my-api --vault secrets.vz
  npx create-vault-zero --dry-run
`;

function parseArgs(argv) {
  const opts = {
    dir: process.cwd(),
    vault: "project.vz",
    env: "dev",
    dryRun: false,
    force: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "-v":
      case "--version":
        opts.version = true;
        break;
      case "--dry-run":
        opts.dryRun = true;
        break;
      case "--force":
        opts.force = true;
        break;
      case "--dir":
        if (!argv[i + 1]) throw new Error("--dir requires a path value");
        opts.dir = resolve(argv[++i]);
        break;
      case "--vault":
        if (!argv[i + 1]) throw new Error("--vault requires a filename value");
        opts.vault = argv[++i];
        break;
      case "--env":
        if (!argv[i + 1]) throw new Error("--env requires an environment name");
        opts.env = argv[++i];
        break;
      default:
        throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

const GITIGNORE_BLOCK_HEADER = "# vault-zero secret hygiene rules";
const GITIGNORE_RULES = [
  ".env",
  ".env.*",
  "!.env.example",
  "*.vz.tmp*",
  "*.key",
  "*.pem",
];

function computeGitignoreUpdate(existingContent) {
  const existingLines = new Set(
    existingContent
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
  );
  const missing = GITIGNORE_RULES.filter((rule) => !existingLines.has(rule));
  if (missing.length === 0) {
    return { changed: false, missing: [], nextContent: existingContent };
  }
  const sep = existingContent.length > 0 && !existingContent.endsWith("\n") ? "\n\n" : existingContent.length > 0 ? "\n" : "";
  const block = `${GITIGNORE_BLOCK_HEADER}\n${missing.join("\n")}\n`;
  return {
    changed: true,
    missing,
    nextContent: `${existingContent}${sep}${block}`,
  };
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}\nRun 'create-vault-zero --help' for usage.`);
    process.exit(2);
  }

  if (opts.help) {
    process.stdout.write(HELP_TEXT);
    return;
  }
  if (opts.version) {
    console.log(`create-vault-zero v${VERSION}`);
    return;
  }

  if (!/^[a-zA-Z0-9._-]+\.vz$/.test(opts.vault)) {
    console.error(`Error: --vault must end with .vz and use safe filename characters (got "${opts.vault}")`);
    process.exit(2);
  }
  if (!/^[a-z][a-z0-9_-]{0,31}$/.test(opts.env)) {
    console.error(`Error: --env must match ^[a-z][a-z0-9_-]{0,31}$ (got "${opts.env}")`);
    process.exit(2);
  }

  const targetDir = opts.dir;
  const projectName = basename(targetDir) || "project";
  const configPath = join(targetDir, ".vault-zero.json");
  const gitignorePath = join(targetDir, ".gitignore");
  const templatePath = join(targetDir, ".env.example");

  const configPayload = {
    schema_version: 1,
    project: projectName,
    vault_file: opts.vault,
    default_env: opts.env,
    environments: ["dev", "staging", "prod"],
    cipher: "aes-256-gcm",
    kdf: "argon2id",
    redact_output_default: true,
    rotation_policy_days: 90,
  };

  const existingGitignore = existsSync(gitignorePath) ? readFileSync(gitignorePath, "utf8") : "";
  const gitignorePlan = computeGitignoreUpdate(existingGitignore);
  const configExists = existsSync(configPath);
  const templateExists = existsSync(templatePath);

  if (opts.dryRun) {
    console.log(`[dry-run] Target directory: ${targetDir}`);
    console.log(
      `[dry-run] ${configExists && !opts.force ? "SKIP" : "WRITE"} ${configPath}`
    );
    console.log(
      `[dry-run] ${gitignorePlan.changed ? `UPDATE ${gitignorePath} (+${gitignorePlan.missing.length} rules: ${gitignorePlan.missing.join(", ")})` : `OK ${gitignorePath} (all rules present)`}`
    );
    console.log(
      `[dry-run] ${templateExists ? "KEEP" : "CREATE"} ${templatePath}`
    );
    return;
  }

  if (!existsSync(targetDir)) {
    mkdirSync(targetDir, { recursive: true });
  }

  if (!configExists || opts.force) {
    writeFileSync(configPath, `${JSON.stringify(configPayload, null, 2)}\n`, "utf8");
    console.log(`Wrote ${configPath}`);
  } else {
    console.log(`Kept existing ${configPath} (use --force to overwrite)`);
  }

  if (gitignorePlan.changed) {
    writeFileSync(gitignorePath, gitignorePlan.nextContent, "utf8");
    console.log(`Updated ${gitignorePath} (+${gitignorePlan.missing.length} leak-prevention rules)`);
  } else {
    console.log(`Verified ${gitignorePath} (leak-prevention rules already present)`);
  }

  if (!templateExists) {
    const starterTemplate = [
      "# Generated by create-vault-zero",
      "# Commit keys only — NEVER put real secret values in this file.",
      "DATABASE_URL=",
      "REDIS_URL=",
      "APP_SIGNING_SECRET=",
      "",
    ].join("\n");
    writeFileSync(templatePath, starterTemplate, "utf8");
    console.log(`Created ${templatePath}`);
  }

  console.log("\nNext steps:");
  console.log(`  1. vault-zero init --vault ${opts.vault}`);
  console.log(`  2. vault-zero set DATABASE_URL --env ${opts.env}`);
  console.log(`  3. vault-zero run --env ${opts.env} --redact-output -- npm run dev`);
}

main();
