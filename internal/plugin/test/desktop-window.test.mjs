import assert from "node:assert/strict"
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { NOW, dataFolder, hosts, load, server, settle } from "./desktop-harness.mjs"

// window starts the window half (init.js) on a data folder holding files.
// Its loop checks once at start and again after each `await poll(seconds)`.
// stores is shared, as all windows of the app share it.
async function window(t, { files = {}, healthy = {}, stores = {}, host = "data-file API", dataDir } = {}) {
  dataDir ??= dataFolder(t, files)
  const drafts = []
  const pickers = []
  let wake = null
  let dispose = () => {}
  const services = {
    System: { Now: () => NOW },
    Servers: { Health: key => (key in healthy ? { healthy: healthy[key] } : null) },
    Layout: {
      OpenDraft: spec => drafts.push(spec),
      OpenProject: (key, title) => pickers.push({ key, title }),
    },
    Store: { Value: (name, def) => ({ Get: () => (name in stores ? stores[name] : def), Set: v => { stores[name] = v } }) },
    ...hosts[host](dataDir),
  }
  const task = {
    spawn: f => { f() },
    wait: () => new Promise(resolve => { wake = resolve }),
  }
  const half = load("init.js", { task, console: { log() {}, warn() {} } })
  half.setup({ GetService: name => services[name], Disposing: { Connect: f => { dispose = f } } })
  // Lets the loop run until it waits for its next poll.
  const step = async () => {
    for (let i = 0; i < 2000 && !wake && !disposed; i++) await new Promise(resolve => setTimeout(resolve, 1))
    await settle()
  }
  let disposed = false
  await step()
  t.after(async () => {
    disposed = true
    dispose()
    if (wake) wake(0)
    await step()
  })
  return {
    dataDir,
    drafts,
    pickers,
    healthy,
    poll: async (seconds = 2) => {
      const w = wake
      wake = null
      w(seconds)
      await step()
    },
  }
}

const folder = (fields = {}) => ({ "servers/a1.json": server({ name: "omac: a", directory: "/work/a", project: "prj_1", ...fields }) })

for (const host of Object.keys(hosts)) {
  test(`${host}: opens a draft in a new git project's folder once its server answered for a while`, async t => {
    const w = await window(t, { host, files: folder() })
    await w.poll()
    assert.equal(w.drafts.length, 0, "waits for the server's health")
    w.healthy["omac:a1"] = true // the health check lands later, without any signal
    await w.poll()
    assert.equal(w.drafts.length, 0, "gives the Desktop time to load the server's projects")
    await w.poll()
    await w.poll()
    assert.deepEqual(w.drafts, [{ serverKey: "omac:a1", directory: "/work/a" }])
  })

  test(`${host}: asks to add a folder outside any git repository through Add project`, async t => {
    const w = await window(t, { host, files: folder({ project: "global" }), healthy: { "omac:a1": true } })
    await w.poll()
    await w.poll()
    assert.deepEqual(w.drafts, [])
    assert.equal(w.pickers.length, 1)
    assert.equal(w.pickers[0].key, "omac:a1")
    assert.match(w.pickers[0].title, /\/work\/a/)
  })
}

test("opens each folder only once, across polls, restarts and windows", async t => {
  const stores = {}
  const dataDir = dataFolder(t, folder())
  const first = await window(t, { dataDir, healthy: { "omac:a1": true }, stores })
  for (let i = 0; i < 5; i++) await first.poll()
  const second = await window(t, { dataDir, healthy: { "omac:a1": true }, stores })
  for (let i = 0; i < 5; i++) await second.poll()
  assert.equal(first.drafts.length + second.drafts.length, 1)
})

test("two windows open the folder once", async t => {
  const stores = {}
  const dataDir = dataFolder(t, folder())
  const a = await window(t, { dataDir, healthy: { "omac:a1": true }, stores })
  const b = await window(t, { dataDir, healthy: { "omac:a1": true }, stores })
  for (let i = 0; i < 3; i++) {
    await a.poll()
    await b.poll()
  }
  assert.equal(a.drafts.length + b.drafts.length, 1)
})

test("starts waiting again when the server stops answering", async t => {
  const w = await window(t, { files: folder(), healthy: { "omac:a1": true } })
  await w.poll()
  w.healthy["omac:a1"] = false
  await w.poll()
  w.healthy["omac:a1"] = true
  await w.poll()
  assert.equal(w.drafts.length, 0, "the delay restarts")
  await w.poll()
  await w.poll()
  assert.equal(w.drafts.length, 1)
})

test("opens another folder served under a key it opened before", async t => {
  const w = await window(t, { files: folder(), healthy: { "omac:a1": true }, stores: { opened: { "omac:a1": "/work/old" } } })
  await w.poll()
  await w.poll()
  assert.equal(w.drafts.length, 1)
})

test("opens one folder per poll", async t => {
  const w = await window(t, {
    files: {
      ...folder(),
      "servers/b1.json": server({ name: "omac: b", directory: "/work/b", project: "prj_2", url: "http://127.0.0.1:4098" }),
    },
    healthy: { "omac:a1": true, "omac:b1": true },
  })
  await w.poll()
  await w.poll()
  assert.equal(w.drafts.length, 1)
  await w.poll()
  assert.deepEqual(w.drafts.map(d => d.directory).sort(), ["/work/a", "/work/b"])
})

test("waits again for a server that stopped and came back", async t => {
  const w = await window(t, { files: folder(), healthy: { "omac:a1": true } })
  await w.poll()
  writeFileSync(join(w.dataDir, "servers", "a1.json"), server({ name: "omac: a", directory: "/work/a", project: "prj_1", updated: NOW - 60_000 }))
  for (let i = 0; i < 3; i++) await w.poll()
  writeFileSync(join(w.dataDir, "servers", "a1.json"), server({ name: "omac: a", directory: "/work/a", project: "prj_1" }))
  await w.poll()
  assert.equal(w.drafts.length, 0, "the delay restarts")
  await w.poll()
  await w.poll()
  assert.equal(w.drafts.length, 1)
})

test("leaves stopped servers and servers without a folder alone", async t => {
  const w = await window(t, {
    files: {
      ...folder({ updated: NOW - 60_000 }),
      "servers/b1.json": server({ directory: undefined }),
    },
    healthy: { "omac:a1": true, "omac:b1": true },
  })
  for (let i = 0; i < 3; i++) await w.poll()
  assert.deepEqual(w.drafts, [])
  assert.deepEqual(w.pickers, [])
})

test("keeps polling when a read fails", async t => {
  const w = await window(t, { files: folder(), healthy: { "omac:a1": true } })
  writeFileSync(join(w.dataDir, "servers", "a1.json"), "{")
  await w.poll()
  writeFileSync(join(w.dataDir, "servers", "a1.json"), server({ name: "omac: a", directory: "/work/a", project: "prj_1" }))
  for (let i = 0; i < 3; i++) await w.poll()
  assert.equal(w.drafts.length, 1)
})

test("retries opening a folder when Layout.OpenDraft throws", async t => {
  const stores = {}
  const dataDir = dataFolder(t, folder())
  let calls = 0
  const drafts = []
  let wake = null
  let dispose = () => {}
  const services = {
    System: { Now: () => NOW },
    Servers: { Health: key => (key === "omac:a1" ? { healthy: true } : null) },
    Layout: {
      OpenDraft: spec => {
        calls++
        if (calls === 1) throw new Error("transient")
        drafts.push(spec)
      },
      OpenProject: () => {},
    },
    Store: { Value: (name, def) => ({ Get: () => (name in stores ? stores[name] : def), Set: v => { stores[name] = v } }) },
    ...hosts["data-file API"](dataDir),
  }
  const task = { spawn: f => { f() }, wait: () => new Promise(resolve => { wake = resolve }) }
  const half = load("init.js", { task, console: { log() {}, warn() {} } })
  half.setup({ GetService: name => services[name], Disposing: { Connect: f => { dispose = f } } })
  const step = async () => {
    for (let i = 0; i < 2000 && !wake; i++) await new Promise(resolve => setTimeout(resolve, 1))
    await settle()
  }
  await step()
  t.after(async () => { dispose(); if (wake) wake(0); await settle() })
  for (let i = 0; i < 4; i++) {
    const w = wake; wake = null; w(2); await step()
  }
  assert.equal(calls, 2)
  assert.equal(drafts.length, 1)
  assert.equal(stores.opened["omac:a1"], "/work/a")
})
