// Lists the OpenCode servers that `omac serve --for-opencode-desktop` runs,
// from the server files described in servers.js. A file that omac serve stops
// renewing, as after a crash, shows its server as stopped until
// omac desktop cleanup removes it.
const plugin = require("@opencode/plugin");
const { reader, serversIn } = require("./servers.js");

const POLL_SECONDS = 2;
// A server stays listed until this many polls in a row miss it, so one failed
// read does not make the Desktop forget a running server.
const MISSES_TO_DROP = 2;

// Merges one poll's servers into the listed ones: a server missing from the
// poll keeps its last entry until it has been missing MISSES_TO_DROP times.
function merge(listed, found) {
    const next = {};
    for (const id of Object.keys(found)) {
        next[id] = { server: found[id], misses: 0 };
    }
    for (const id of Object.keys(listed)) {
        if (!next[id] && listed[id].misses + 1 < MISSES_TO_DROP) {
            next[id] = { server: listed[id].server, misses: listed[id].misses + 1 };
        }
    }
    return next;
}

function entriesOf(listed) {
    return Object.keys(listed)
        .sort()
        .map((id) => listed[id].server.entry);
}

module.exports = plugin.defineApp((ctx) => {
    const System = ctx.GetService("System");
    const read = reader(ctx);
    const source = ctx.AddServerSource({ id: "serve", title: "omac serve", order: 10 });
    let disposed = false;
    let listed = {};
    let shown = null;
    ctx.Disposing.Connect(() => {
        disposed = true;
    });

    task.spawn(async () => {
        while (!disposed) {
            let found = {};
            try {
                found = serversIn(await read(), System.Now());
            } catch (_) {
                // Counts as a poll that found nothing, which drops no server at once.
            }
            listed = merge(listed, found);
            const entries = entriesOf(listed);
            const key = JSON.stringify(entries);
            if (key !== shown) {
                shown = key;
                source.SetEntries(entries, true);
            }
            await task.wait(POLL_SECONDS);
        }
    });
});
