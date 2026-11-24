#!/usr/bin/env node
import { readdirSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(__dirname, "..");
const pluginsDir = process.argv[2] ? resolve(process.argv[2]) : join(repoRoot, "plugins");
const schemaPath = join(pluginsDir, "schema.json");

const schema = JSON.parse(readFileSync(schemaPath, "utf8"));
const allowedProps = new Set(Object.keys(schema.properties));
const requiredProps = schema.required || [];
const idRegex = new RegExp(schema.properties.id.pattern);
const versionRegex = new RegExp(schema.properties.version.pattern);
const validCategories = new Set(schema.properties.category.enum);
const validHooks = new Set(schema.properties.hooks.items.enum);
const validPermissions = new Set(schema.properties.permissions.items.enum);

const files = readdirSync(pluginsDir)
  .filter((f) => f.endsWith(".json") && f !== "schema.json")
  .sort();

if (files.length === 0) {
  console.error("FAIL: no plugin manifests found in", pluginsDir);
  process.exit(1);
}

const seenIds = new Map();
let passed = 0;
let failed = 0;

for (const file of files) {
  const fullPath = join(pluginsDir, file);
  const errors = [];
  let manifest;

  try {
    manifest = JSON.parse(readFileSync(fullPath, "utf8"));
  } catch (err) {
    errors.push(`Invalid JSON: ${err.message}`);
  }

  if (manifest && typeof manifest === "object" && !Array.isArray(manifest)) {
    for (const req of requiredProps) {
      if (!(req in manifest)) {
        errors.push(`Missing required field "${req}"`);
      }
    }
    for (const key of Object.keys(manifest)) {
      if (!allowedProps.has(key)) {
        errors.push(`Unknown property "${key}" (additionalProperties=false)`);
      }
    }

    const stem = basename(file, ".json");
    if (typeof manifest.id !== "string" || !idRegex.test(manifest.id)) {
      errors.push(`Invalid id "${manifest.id}"`);
    } else {
      if (manifest.id !== stem) {
        errors.push(`id "${manifest.id}" does not match filename stem "${stem}"`);
      }
      if (seenIds.has(manifest.id)) {
        errors.push(`Duplicate id "${manifest.id}" (already in ${seenIds.get(manifest.id)})`);
      } else {
        seenIds.set(manifest.id, file);
      }
    }

    if (typeof manifest.name !== "string" || manifest.name.trim().length < 3 || manifest.name.length > 80) {
      errors.push("Invalid name length");
    }
    if (typeof manifest.version !== "string" || !versionRegex.test(manifest.version)) {
      errors.push(`Invalid semver version "${manifest.version}"`);
    }
    if (
      typeof manifest.description !== "string" ||
      manifest.description.trim().length < 16 ||
      manifest.description.length > 280
    ) {
      errors.push("Invalid description length");
    }
    if (!validCategories.has(manifest.category)) {
      errors.push(`Invalid category "${manifest.category}"`);
    }
    if (typeof manifest.author !== "string" || manifest.author.trim().length < 2) {
      errors.push("Invalid author");
    }
    if (typeof manifest.command !== "string" || manifest.command.trim().length < 1) {
      errors.push("Invalid command");
    }
    if (!Array.isArray(manifest.args_template) || manifest.args_template.length === 0) {
      errors.push("args_template must be a non-empty array of strings");
    } else if (manifest.args_template.some((a) => typeof a !== "string" || a.trim().length === 0)) {
      errors.push("args_template entries must be non-empty strings");
    }
    if (!Array.isArray(manifest.hooks) || manifest.hooks.length === 0) {
      errors.push("hooks must be a non-empty array");
    } else {
      for (const h of manifest.hooks) {
        if (!validHooks.has(h)) errors.push(`Unsupported hook "${h}"`);
      }
    }
    if (!Array.isArray(manifest.permissions) || manifest.permissions.length === 0) {
      errors.push("permissions must be a non-empty array");
    } else {
      for (const p of manifest.permissions) {
        if (!validPermissions.has(p)) errors.push(`Unsupported permission "${p}"`);
      }
    }
    if (manifest.config_defaults !== undefined) {
      if (typeof manifest.config_defaults !== "object" || manifest.config_defaults === null || Array.isArray(manifest.config_defaults)) {
        errors.push("config_defaults must be an object");
      } else {
        for (const [k, v] of Object.entries(manifest.config_defaults)) {
          if (!["string", "number", "boolean"].includes(typeof v)) {
            errors.push(`config_defaults.${k} must be string, number, or boolean`);
          }
        }
      }
    }
  } else if (errors.length === 0) {
    errors.push("Manifest root must be a JSON object");
  }

  if (errors.length === 0) {
    passed++;
    console.log(`PASS  ${file}  (${manifest.id}@${manifest.version} [${manifest.category}])`);
  } else {
    failed++;
    console.error(`FAIL  ${file}`);
    for (const err of errors) {
      console.error(`      - ${err}`);
    }
  }
}

console.log(`\nPlugin validation summary: ${passed}/${files.length} PASS`);
if (failed > 0) {
  process.exit(1);
}
