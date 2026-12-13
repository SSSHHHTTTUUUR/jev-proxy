#!/usr/bin/env node
// Cordis overlay rows for dsh --patch.
//
// A row with an id replaces that row's config wholesale. Emitting only
// opencode-go would wipe the profile's other providers (openrouter). This
// copies the live llm-pi-ai row and adds opencode-go, and copies the live
// dsh-tui row with its deployment preset set to lean. The profile file is
// not modified. API keys are not read or written.
//
// dsh 0.2.2-rc.1 mounts presets only from @deepseek-ai/dsh-agent-preset
// rows in the registry. ~/.dsh/.agent-presets is not scanned. Selecting an
// id the registry does not know composes the session with no preset, which
// the TUI shows as "(roster not mounted)" and only the host tools. This
// overlay therefore also inserts the lean declaration: metadata from
// preset.yml, plugins from agent.cordis.yml, verbatim.
//
// lean is the deployment default only. dsh-tui still prefers
// DSH_TUI_PRESET, then ~/.dsh-tui/agent-preset.json, then this value, then
// the roster default. /preset standard therefore still persists, and one
// run can pin standard with DSH_TUI_PRESET=standard.
//
// The base URL has no /v1 suffix: pi-ai concatenates baseURL + path, and
// Anthropic already posts /v1/messages.

import { createRequire } from "node:module";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);

export function createJsTag(yamlDir) {
  let stringifyString = null;
  if (yamlDir) {
    try {
      ({ stringifyString } = require(join(yamlDir, "util.js")));
    } catch {
      try {
        ({ stringifyString } = require("yaml/util"));
      } catch {
        stringifyString = null;
      }
    }
  }
  return {
    identify: (value) =>
      value != null &&
      typeof value === "object" &&
      Object.prototype.hasOwnProperty.call(value, "jsSource"),
    tag: "tag:yaml.org,2002:js",
    resolve: (str) => ({ jsSource: str }),
    stringify(item, ctx, onComment, onChompKeep) {
      const source = String(item?.value?.jsSource ?? "");
      if (stringifyString && ctx) {
        return stringifyString(
          { value: source, comment: item.comment, type: item.type },
          Object.assign({ actualString: true }, ctx),
          onComment,
          onChompKeep,
        );
      }
      return JSON.stringify(source);
    },
  };
}

function main() {
  const [
    profilePath,
    yamlDir,
    baseURL,
    outPath,
    presetDir,
    presetId = "lean",
    bridgePath,
    controlTokenFile,
  ] = process.argv.slice(2);
  if (!profilePath || !yamlDir || !baseURL || !outPath || !presetDir) {
    console.error(
      "usage: jev-dsh-patch.mjs <cordis.patch.yml> <yaml-module-dir> <baseURL> <out.yml> <preset-dir> [preset] [jev-bridge.mjs] [control-token-file]",
    );
    process.exit(1);
  }
  if (!/^[a-z0-9][a-z0-9-]*$/.test(presetId)) {
    console.error(
      "jev-dsh-patch: preset must be a preset id (lowercase letters, digits, hyphens)",
    );
    process.exit(1);
  }

  let parsed;
  try {
    parsed = new URL(baseURL);
  } catch (err) {
    console.error(`jev-dsh-patch: baseURL is not a URL: ${err.message}`);
    process.exit(1);
  }
  const loopback =
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost");
  if (!loopback || parsed.username || parsed.password || parsed.pathname !== "/") {
    console.error(
      "jev-dsh-patch: baseURL must be http://127.0.0.1:<port> or http://localhost:<port> with no path",
    );
    process.exit(1);
  }

  let controlToken = "";
  if (controlTokenFile) {
    try {
      controlToken = readFileSync(controlTokenFile, "utf8").trim();
    } catch (err) {
      console.error(
        `jev-dsh-patch: cannot read control token file ${controlTokenFile}: ${err.message}`,
      );
      process.exit(1);
    }
    if (!/^[A-Za-z0-9_-]{16,}$/.test(controlToken)) {
      console.error("jev-dsh-patch: control token must be at least 16 URL-safe characters");
      process.exit(1);
    }
  }

  let YAML;
  try {
    YAML = require(yamlDir);
  } catch (err) {
    console.error(
      `jev-dsh-patch: cannot load the profile yaml package at ${yamlDir} (${err.message}). Refusing a partial overlay.`,
    );
    process.exit(1);
  }

  // The mutable profile uses !!js for a few dsh-tui fields. llm-pi-ai does not,
  // but the parser still has to accept the tag to reach that row.
  const jsTag = createJsTag(yamlDir);

  let rows;
  try {
    rows = YAML.parse(readFileSync(profilePath, "utf8"), { customTags: [jsTag] });
  } catch (err) {
    console.error(`jev-dsh-patch: cannot parse ${profilePath}: ${err.message}`);
    process.exit(1);
  }
  if (!Array.isArray(rows)) {
    console.error("jev-dsh-patch: profile patch is not a list");
    process.exit(1);
  }

  const row = rows.find((item) => item && item.id === "llm-pi-ai");
  if (!row || !row.config || typeof row.config !== "object") {
    console.error(
      "jev-dsh-patch: llm-pi-ai row is missing; refusing a partial overlay that Cordis would apply in place of the existing config",
    );
    process.exit(1);
  }
  if (!row.config.providers || typeof row.config.providers !== "object") {
    row.config.providers = {};
  }

  // Catalog route: baseURL overrides every model's baseUrl and the catalog
  // models and compat stay. No models list, no api field.
  row.config.providers["opencode-go"] = {
    baseURL,
    apiKeyEnv: "OPENCODE_API_KEY",
  };

  const overlayRow = { id: row.id, config: row.config };
  if (typeof row.name === "string") {
    overlayRow.name = row.name;
  }

  // Same wholesale-replace rule as llm-pi-ai. Copy the live row, then set
  // the deployment preset and the worker provider/model. A missing row cannot
  // be patched with `{preset}` alone: that would drop the rest of the TUI config.
  const tui = rows.find((item) => item && item.id === "dsh-tui");
  if (!tui || !tui.config || typeof tui.config !== "object") {
    console.error(
      "jev-dsh-patch: dsh-tui row is missing; refusing an overlay that would replace it with a preset-only config",
    );
    process.exit(1);
  }
  tui.config.preset = presetId;
  // Persisted ~/.dsh-tui/model.json wins whole over this pair. The catalog id
  // declares image input for read_image. effort.json (max) outranks
  // effortDefault on a normal boot; high is what a missing effort.json
  // resolves to.
  tui.config.provider = "opencode-go";
  tui.config.model = "deepseek-v4.1-flash";
  tui.config.effort = "high";
  tui.config.effortDefault = "high";
  const tuiRow = { id: tui.id, config: tui.config };
  if (typeof tui.name === "string") {
    tuiRow.name = tui.name;
  }

  // A preset's plugins are that agent's child plugins only. The bridge
  // registers host tools and commands, so it must be a host row like the
  // llm-pi-ai and dsh-tui rows. An untagged host listener stays global, and a
  // lean selection cannot register the bridge a second time through its
  // inherited child plugins.
  //
  // Absolute file URL so Cordis loads this ESM without an npm package. The Nix
  // wrapper passes the store copy; a source-tree dry-run falls back to the
  // sibling of the lean directory. agent.cordis.yml is not modified.
  const bridge = bridgeFile(presetDir, bridgePath);
  const bridgeRow = {
    id: "jev-bridge",
    name: pathToFileURL(bridge).href,
    config: controlToken ? { baseURL, controlToken } : { baseURL },
  };

  // Same patch-list dialect as a bundle cordis.patch.yml: an `insert` adds a
  // row, an `id` replaces one. The declaration package registers the preset
  // with the registry that the TUI bundle already mounts.
  const patches = [tuiRow, overlayRow, { insert: [bridgeRow] }];
  // A profile that already declares this preset id is left alone: rewriting
  // that row would replace its plugin list. It still gets the bridge row above.
  if (!declaresPreset(rows, presetId)) {
    patches.push(presetInsert(YAML, jsTag, presetDir, presetId));
  }

  const text = YAML.stringify(patches, { customTags: [jsTag] });
  writeFileSync(outPath, text.endsWith("\n") ? text : `${text}\n`, { mode: 0o600 });
}

function isDirectEntry() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectEntry()) {
  main();
}

// True when this profile layer already declares the same preset id. The
// bundle's own presets are not in this file; a second row with the same
// config.id fails declaration loading.

function bridgeFile(dir, explicit) {
  const path =
    explicit && String(explicit).trim()
      ? resolve(String(explicit))
      : resolve(dir, "..", "jev-bridge.mjs");
  if (!existsSync(path)) {
    console.error(`jev-dsh-patch: jev-bridge missing at ${path}`);
    process.exit(1);
  }
  return path;
}

function declaresPreset(list, id) {
  if (!Array.isArray(list)) return false;
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    if (
      item.name === "@deepseek-ai/dsh-agent-preset" &&
      item.config &&
      item.config.id === id
    ) {
      return true;
    }
    if (declaresPreset(item.insert, id)) return true;
    if (item.group === true && declaresPreset(item.config, id)) return true;
  }
  return false;
}

function presetInsert(YAML, jsTag, dir, id) {
  const metaPath = join(dir, "preset.yml");
  const pluginsPath = join(dir, "agent.cordis.yml");
  let meta;
  let plugins;
  try {
    meta = YAML.parse(readFileSync(metaPath, "utf8"), { customTags: [jsTag] });
    plugins = YAML.parse(readFileSync(pluginsPath, "utf8"), { customTags: [jsTag] });
  } catch (err) {
    console.error(
      `jev-dsh-patch: cannot read preset ${id} from ${dir}: ${err.message}`,
    );
    process.exit(1);
  }
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) {
    console.error(`jev-dsh-patch: ${metaPath} must be a mapping`);
    process.exit(1);
  }
  for (const key of ["name", "description"]) {
    if (typeof meta[key] !== "string" || meta[key].length === 0) {
      console.error(`jev-dsh-patch: ${metaPath} ${key} must be a non-empty string`);
      process.exit(1);
    }
  }
  if (typeof meta.order !== "number" || !Number.isInteger(meta.order)) {
    console.error(`jev-dsh-patch: ${metaPath} order must be an integer`);
    process.exit(1);
  }
  if (!Array.isArray(plugins) || plugins.length === 0) {
    console.error(`jev-dsh-patch: ${pluginsPath} must be a non-empty plugin list`);
    process.exit(1);
  }
  return {
    insert: [
      {
        id: `preset-${id}`,
        name: "@deepseek-ai/dsh-agent-preset",
        config: {
          id,
          name: meta.name,
          description: meta.description,
          order: meta.order,
          plugins,
        },
      },
    ],
  };
}
