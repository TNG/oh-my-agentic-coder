// Reads the server files that `omac serve --for-opencode-desktop` keeps in
// this plugin's data folder, servers/<id>.json: {"name", "url", "password",
// "directory", "project", "updated"}. omac serve renews "updated" (Unix
// milliseconds) every 15 seconds and removes the file when it stops.

const FILE = /^([A-Za-z0-9-]{1,64})\.json$/;
// omac serves on loopback only; anything else in a file is not omac's.
const LOOPBACK_URL = /^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/;
const MAX_FILE_BYTES = 65536;
// Three missed renewals by omac serve.
const STALE_MS = 45000;

// Prints each server file as <name> NUL <content> NUL. Symlinks are skipped.
const LIST_SCRIPT =
    'cd -- "$1" 2>/dev/null || exit 0\n' +
    "for f in *.json; do\n" +
    '  if [ -f "$f" ] && [ ! -L "$f" ]; then printf "%s\\0" "$f"; head -c ' + MAX_FILE_BYTES + ' -- "$f"; printf "\\0"; fi\n' +
    "done\n";

function parseServer(id, text, nowMs) {
    let v;
    try {
        v = JSON.parse(text);
    } catch (_) {
        return null;
    }
    if (v === null || typeof v !== "object" || typeof v.url !== "string" || !LOOPBACK_URL.test(v.url)) {
        return null;
    }
    const http = { url: v.url };
    if (typeof v.password === "string" && v.password !== "") {
        http.password = v.password;
    }
    const name = typeof v.name === "string" && v.name !== "" ? v.name : v.url;
    const directory = typeof v.directory === "string" ? v.directory : "";
    const project = typeof v.project === "string" ? v.project : "";
    if (typeof v.updated === "number" && nowMs - v.updated > STALE_MS) {
        return { entry: { id, name, label: "omac", state: "stopped" }, directory, project };
    }
    return { entry: { id, name, label: "omac", state: "ready", http }, directory, project };
}

// Reads the server files with the data-file API of Desktop 2.6.4 and later
// (contract 1.22). Returns [name, text] pairs.
async function readWithDataFiles(App) {
    const entries = (await App.ListDataDirAsync("servers")) || [];
    const out = [];
    for (const e of entries) {
        if (e.isDir || !FILE.test(e.name)) {
            continue;
        }
        const text = await App.ReadDataFileAsync("servers/" + e.name);
        if (typeof text === "string") {
            out.push([e.name, text]);
        }
    }
    return out;
}

// Reads the server files through /bin/sh, for Desktop 2.6.0 to 2.6.3,
// which have no data-file API.
async function readWithShell(App, Process) {
    const res = await Process.RunAsync({
        program: "/bin/sh",
        args: ["-c", LIST_SCRIPT, "sh", App.PluginDataDir() + "/servers"],
        timeout: 10,
    });
    if (!res || !res.ok) {
        throw new Error("listing the server files failed: " + (res && (res.error || res.stderr)));
    }
    const parts = res.stdout.split("\0");
    const out = [];
    for (let i = 0; i + 1 < parts.length; i += 2) {
        out.push([parts[i], parts[i + 1]]);
    }
    return out;
}

// A function reading the server files, the best way this Desktop allows.
function reader(ctx) {
    const App = ctx.GetService("App");
    if (typeof App.ListDataDirAsync === "function" && typeof App.ReadDataFileAsync === "function") {
        return () => readWithDataFiles(App);
    }
    return () => readWithShell(App, ctx.GetService("Process"));
}

// The servers in one read, by id: { entry, directory, project }.
function serversIn(files, nowMs) {
    const servers = {};
    for (const [name, text] of files) {
        const m = FILE.exec(name);
        if (m === null || servers[m[1]]) {
            continue;
        }
        const server = parseServer(m[1], text, nowMs);
        if (server !== null) {
            servers[m[1]] = server;
        }
    }
    return servers;
}

module.exports = { reader, serversIn };
