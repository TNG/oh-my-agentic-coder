import assert from "node:assert/strict"
import { mkdirSync, readFileSync, rmSync, symlinkSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { NOW, dataFolder, hosts, load, server } from "./desktop-harness.mjs"

const manifest = readFileSync(new URL("../assets/desktop/plugin.toml", import.meta.url), "utf8")

// run starts the app half (app.js) on a data folder holding files and runs
// `polls` polls. between(n, dataDir) runs after poll n, before the next one.
// It returns what the plugin listed, one list per SetEntries.
async function run(t, host, files, { polls = 1, setup, override = s => s, between, nowMs = NOW } = {}) {
  const dataDir = dataFolder(t, files)
  setup?.(dataDir)
  const services = override({ System: { Now: () => nowMs }, ...hosts[host](dataDir) })
  const lists = []
  let spec = null
  let dispose = () => {}
  let finished
  const done = new Promise(resolve => { finished = resolve })
  let waits = 0
  const task = {
    spawn: f => f(),
    wait: async () => {
      waits++
      between?.(waits, dataDir)
      if (waits >= polls) dispose()
    },
  }
  const half = load("app.js", { task, console: { log() {}, warn() {} } })
  half.setup({
    GetService: name => (assert.ok(services[name], `unexpected service ${name}`), services[name]),
    AddServerSource: s => {
      spec = s
      return { SetEntries: (entries, ready) => lists.push({ entries, ready }), Withdraw() {} }
    },
    Disposing: { Connect: f => { dispose = () => { f(); finished() } } },
  })
  await done
  assert.equal(spec.id, "serve")
  return lists
}

const entry = (id, name, url) => ({ id, name, label: "omac", state: "ready", http: { url, password: "pw" } })

for (const host of Object.keys(hosts)) {
  test(`${host}: lists every omac server file as a ready server`, async t => {
    const lists = await run(t, host, {
      "servers/b1.json": server({ name: "omac: b", url: "http://127.0.0.1:4098" }),
      "servers/a1.json": server({ name: "omac: a" }),
    })
    assert.deepEqual(lists, [{
      ready: true,
      entries: [entry("a1", "omac: a", "http://127.0.0.1:4097"), entry("b1", "omac: b", "http://127.0.0.1:4098")],
    }])
  })

  test(`${host}: lists nothing without a servers folder`, async t => {
    assert.deepEqual(await run(t, host, {}), [{ ready: true, entries: [] }])
  })

  test(`${host}: skips files that are not omac server files`, async t => {
    const lists = await run(t, host, {
      "servers/remote.json": server({ url: "https://example.test:4097" }),
      "servers/lan.json": server({ url: "http://192.168.1.2:4097" }),
      "servers/port0.json": server({ url: "http://127.0.0.1:0" }),
      "servers/port-high.json": server({ url: "http://127.0.0.1:65536" }),
      "servers/broken.json": "{",
      "servers/null.json": "null",
      "servers/bad id.json": server(),
      "servers/notes.txt": server(),
      "servers/sub/x.json": server(),
    })
    assert.deepEqual(lists, [{ ready: true, entries: [] }])
  })

  test(`${host}: reads names and passwords with any characters`, async t => {
    const lists = await run(t, host, { "servers/a1.json": server({ name: "omac: a\nb\u0000c €", password: "p\nw" }) })
    assert.equal(lists[0].entries[0].name, "omac: a\nb\u0000c €")
    assert.equal(lists[0].entries[0].http.password, "p\nw")
  })

  test(`${host}: shows a server whose file omac serve stopped renewing as stopped`, async t => {
    const lists = await run(t, host, {
      "servers/old.json": server({ name: "omac: old", updated: NOW - 46_000 }),
      "servers/new.json": server({ name: "omac: new", updated: NOW - 44_000 }),
      "servers/legacy.json": server({ name: "omac: legacy", updated: undefined }),
      "servers/null-updated.json": server({ name: "omac: bad", updated: null }),
    })
    assert.deepEqual(lists[0].entries.map(e => [e.id, e.state, "http" in e]), [
      ["legacy", "ready", true],
      ["new", "ready", true],
      ["null-updated", "stopped", false],
      ["old", "stopped", false],
    ])
  })

  test(`${host}: drops a server once its file is gone from two polls in a row`, async t => {
    const lists = await run(t, host, { "servers/a1.json": server(), "servers/b1.json": server() }, {
      polls: 4,
      between: (n, dir) => {
        if (n === 1) rmSync(join(dir, "servers", "a1.json"))
      },
    })
    assert.deepEqual(lists.map(l => l.entries.map(e => e.id)), [["a1", "b1"], ["b1"]])
  })

  test(`${host}: keeps the servers through one failed poll`, async t => {
    let fail = false
    const lists = await run(t, host, { "servers/a1.json": server() }, {
      polls: 3,
      between: n => { fail = n === 1 },
      override: s => {
        const failing = async () => { throw new Error("busy") }
        return {
          ...s,
          App: { ...s.App, ListDataDirAsync: s.App.ListDataDirAsync && (rel => fail ? failing() : s.App.ListDataDirAsync(rel)) },
          Process: s.Process && { RunAsync: spec => fail ? failing() : s.Process.RunAsync(spec) },
        }
      },
    })
    assert.deepEqual(lists.map(l => l.entries.map(e => e.id)), [["a1"]])
  })

  test(`${host}: lists a server under its key, one entry per key`, async t => {
    const lists = await run(t, host, {
      "servers/c3.json": server({ key: "k1", name: "omac: crashed", updated: NOW - 60_000 }),
      "servers/d4.json": server({ key: "k1", name: "omac: running", url: "http://127.0.0.1:4098" }),
      "servers/e5.json": server({ key: "k2", name: "omac: second" }),
      "servers/f6.json": server({ key: "k2", name: "omac: third" }),
      "servers/g7.json": server({ key: "not a key", name: "omac: old file" }),
    })
    assert.deepEqual(lists[0].entries.map(e => [e.id, e.name, e.state]), [
      ["g7", "omac: old file", "ready"],
      ["k1", "omac: running", "ready"],
      ["k2", "omac: second", "ready"],
    ])
  })

  test(`${host}: prefers the most recently updated ready file for a shared key`, async t => {
    const lists = await run(t, host, {
      "servers/a1.json": server({ key: "k1", name: "omac: older", url: "http://127.0.0.1:4097", updated: NOW - 10_000 }),
      "servers/z9.json": server({ key: "k1", name: "omac: newer", url: "http://127.0.0.1:4098", updated: NOW - 1_000 }),
    })
    assert.deepEqual(lists[0].entries, [entry("k1", "omac: newer", "http://127.0.0.1:4098")])
  })

  test(`${host}: sets the list again only when it changes`, async t => {
    const lists = await run(t, host, { "servers/a1.json": server() }, { polls: 3 })
    assert.equal(lists.length, 1)
  })
}

// The data-file API confines reads itself; the shell reader has to skip a
// link that points out of the folder.
test("shell (contract 1.21): skips a symlinked server file", async t => {
  const lists = await run(t, "shell (contract 1.21)", { "elsewhere.json": server() }, {
    setup: dir => {
      mkdirSync(join(dir, "servers"))
      symlinkSync(join(dir, "elsewhere.json"), join(dir, "servers", "link.json"))
    },
  })
  assert.deepEqual(lists, [{ ready: true, entries: [] }])
})

test("shell (contract 1.21): lists nothing when the shell fails", async t => {
  const lists = await run(t, "shell (contract 1.21)", { "servers/a1.json": server() }, {
    override: s => ({ ...s, Process: { RunAsync: async () => ({ ok: false, code: 1, stdout: "", stderr: "boom", timedOut: false }) } }),
  })
  assert.deepEqual(lists, [{ ready: true, entries: [] }])
})

test("shell (contract 1.21): a raw NUL byte in one corrupt file does not drop later servers", async t => {
  const lists = await run(t, "shell (contract 1.21)", {
    "servers/a1.json": '{"bad":"\0"}',
    "servers/b2.json": server({ name: "omac: valid", url: "http://127.0.0.1:4098" }),
  })
  assert.deepEqual(lists, [{ ready: true, entries: [entry("b2", "omac: valid", "http://127.0.0.1:4098")] }])
})

test("the manifest asks for the capabilities the plugin uses", () => {
  assert.match(manifest, /^capabilities = \["servers", "process"\]$/m)
  assert.match(manifest, /^contract = "1\.21"$/m)
  assert.match(manifest, /^app = "app\.js"$/m)
})
