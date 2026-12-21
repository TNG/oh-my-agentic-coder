// Runs the Desktop plugin (assets/desktop) against fake Desktop services.
import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const assets = new URL("../assets/desktop/", import.meta.url)

// load runs a plugin module as the Desktop does: CommonJS, with `task` and
// `console` as globals and require("./x.js") resolved in the plugin folder.
export function load(name, globals) {
  const cache = {}
  const plugin = { defineApp: setup => ({ setup }), defineWindow: setup => ({ setup }) }
  const require = mod => {
    if (mod === "@opencode/plugin") return plugin
    assert.match(mod, /^\.\/[a-z-]+\.js$/, `unexpected require ${mod}`)
    if (!cache[mod]) {
      const module = { exports: {} }
      cache[mod] = module
      new Function("require", "module", "exports", "task", "console", readFileSync(new URL(mod, assets), "utf8"))(
        require, module, module.exports, globals.task, globals.console)
    }
    return cache[mod].exports
  }
  return require("./" + name)
}

// The two ways the plugin reads its data folder: the data-file API of
// Desktop 2.6.4+ (contract 1.22), and /bin/sh through Process on 2.6.0-2.6.3.
export const hosts = {
  "data-file API": dataDir => ({
    App: {
      PluginDataDir: () => dataDir,
      ListDataDirAsync: async rel => {
        try {
          return readdirSync(join(dataDir, rel), { withFileTypes: true })
            .map(d => ({ name: d.name, path: `${rel}/${d.name}`, isDir: d.isDirectory() }))
        } catch {
          return null
        }
      },
      ReadDataFileAsync: async rel => {
        try {
          return readFileSync(join(dataDir, rel), "utf8")
        } catch {
          return null
        }
      },
    },
  }),
  "shell (contract 1.21)": dataDir => ({
    App: { PluginDataDir: () => dataDir },
    Process: {
      RunAsync: spec => new Promise(resolve => {
        execFile(spec.program, spec.args, { encoding: "utf8" }, (err, stdout, stderr) => {
          resolve({ ok: !err, code: err ? err.code : 0, stdout, stderr, timedOut: false })
        })
      }),
    },
  }),
}

export const NOW = 1_800_000_000_000

export const server = fields => JSON.stringify({
  name: "omac: proj", url: "http://127.0.0.1:4097", password: "pw", directory: "/work/proj", updated: NOW - 1000, ...fields,
})

// dataFolder makes a plugin data folder holding files (relative path ->
// content), removed when the test ends.
export function dataFolder(t, files) {
  const dir = mkdtempSync(join(tmpdir(), "omac-desktop-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(dir, rel, ".."), { recursive: true })
    writeFileSync(join(dir, rel), content)
  }
  return dir
}

export const settle = () => new Promise(resolve => setImmediate(resolve))
