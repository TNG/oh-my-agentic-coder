// Reads the server files that `omac serve --for-opencode-desktop` keeps in
// this plugin's data folder, one per served folder, servers/<key>.json:
// {"key", "name", "url", "password", "directory", "project", "updated", "stopped"}.
// omac serve renews "updated" (Unix milliseconds) every 15 seconds and marks
// "stopped": true (clearing "password") when it exits cleanly, so Desktop
// keeps the server and any open session tabs until omac serve restarts.
// "key" is the server's id here; it follows the folder, so files of one
// folder, such as one that an earlier omac serve left, share it.

const FILE = /^([A-Za-z0-9-]{1,64})\.json$/;
const KEY = /^[A-Za-z0-9-]{1,64}$/;
// omac serves on loopback only; anything else in a file is not omac's.
const LOOPBACK_URL = /^http:\/\/127\.0\.0\.1:([0-9]{1,5})$/;
// Three missed renewals by omac serve.
const STALE_MS = 45000;

function isValidLoopbackURL(url) {
    const m = LOOPBACK_URL.exec(url);
    if (m === null) {
        return false;
    }
    const port = Number(m[1]);
    return port >= 1 && port <= 65535;
}

// fileId, the file's name without ".json", is the id of a file without a
// "key", as earlier omac versions wrote them.
function parseServer(fileId, text, nowMs) {
    let v;
    try {
        v = JSON.parse(text);
    } catch (_) {
        return null;
    }
    if (v === null || typeof v !== "object" || typeof v.url !== "string" || !isValidLoopbackURL(v.url)) {
        return null;
    }
    const id = typeof v.key === "string" && KEY.test(v.key) ? v.key : fileId;
    const http = { url: v.url };
    if (typeof v.password === "string" && v.password !== "") {
        http.password = v.password;
    }
    const name = typeof v.name === "string" && v.name !== "" ? v.name : v.url;
    const directory = typeof v.directory === "string" ? v.directory : "";
    const project = typeof v.project === "string" ? v.project : "";
    const hasUpdated = v.updated !== undefined;
    const updated = typeof v.updated === "number" && Number.isFinite(v.updated) ? v.updated : -Infinity;
    if (v.stopped === true || (hasUpdated && (!Number.isFinite(updated) || nowMs - updated > STALE_MS))) {
        return { entry: { id, name, label: "omac", state: "stopped" }, directory, project, updated };
    }
    return { entry: { id, name, label: "omac", state: "ready", http }, directory, project, updated };
}

// Returns a reader for the server files using the data-file API of Desktop
// 2.6.4 and later (contract 1.22). Each call resolves to [name, text] pairs.
function reader(ctx) {
    const App = ctx.GetService("App");
    return async () => {
        const entries = (await App.ListDataDirAsync("servers")) || [];
        const names = entries.filter((e) => !e.isDir && FILE.test(e.name)).map((e) => e.name);
        const texts = await Promise.all(names.map((name) => App.ReadDataFileAsync("servers/" + name)));
        return names.map((name, i) => [name, texts[i]]).filter(([, text]) => typeof text === "string");
    };
}

// The servers in one read, by id: { entry, directory, project }. Of several
// files with one id, a running server wins over a stopped one; among running
// servers, the most recently updated file wins, with filename order breaking
// ties so the choice does not change between polls.
function serversIn(files, nowMs) {
    const servers = {};
    const sorted = files.slice().sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    for (const [name, text] of sorted) {
        const m = FILE.exec(name);
        if (m === null) {
            continue;
        }
        const server = parseServer(m[1], text, nowMs);
        if (server === null) {
            continue;
        }
        const seen = servers[server.entry.id];
        if (
            seen === undefined ||
            (seen.entry.state !== "ready" && server.entry.state === "ready") ||
            (seen.entry.state === "ready" && server.entry.state === "ready" && server.updated > seen.updated)
        ) {
            servers[server.entry.id] = server;
        }
    }
    return servers;
}

module.exports = { reader, serversIn };
