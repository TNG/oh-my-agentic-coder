// Lists the folder of each omac server under that server on Home. The
// Desktop lists a server's folder only once it has been opened there, and a
// plugin cannot add it directly. So the first time a folder's server answers,
// this opens the folder once (the server's key follows the folder): the
// Desktop then keeps listing it, and a folder the user closes stays closed.
// - A git project: a draft in the folder, which also switches the window to
//   the server.
// - A folder outside any git repository (the server's project "global"): the
//   Desktop lists such a folder only after it was added through Add project,
//   so this opens Add project's folder picker for the server, titled with the
//   folder to pick.
const plugin = require("@opencode/plugin");
const { reader, serversIn } = require("./servers.js");

const POLL_SECONDS = 2;
// Gives the Desktop time to load the new server's projects: a draft opened
// before they are loaded does not count as using the folder.
const OPEN_DELAY_SECONDS = 3;

module.exports = plugin.defineWindow((ctx) => {
    const Servers = ctx.GetService("Servers");
    const Layout = ctx.GetService("Layout");
    const Store = ctx.GetService("Store");
    const System = ctx.GetService("System");
    const read = reader(ctx);
    // Server key -> folder, for each folder opened once. Shared by all windows.
    const opened = Store.Value("opened", {});
    const healthySince = {};
    let disposed = false;
    ctx.Disposing.Connect(() => {
        disposed = true;
    });

    const isOpened = (f) => {
        const done = opened.Get();
        return done !== null && typeof done === "object" && done[f.key] === f.directory;
    };
    const markOpened = (f) => {
        const done = opened.Get();
        opened.Set(Object.assign({}, done !== null && typeof done === "object" ? done : {}, { [f.key]: f.directory }));
    };

    function open(f) {
        if (f.project === "global") {
            Layout.OpenProject(f.key, "Choose " + f.directory + " to list it under " + f.name);
        } else {
            Layout.OpenDraft({ serverKey: f.key, directory: f.directory });
        }
        markOpened(f);
    }

    async function check(nowSeconds) {
        const servers = serversIn(await read(), System.Now());
        for (const key of Object.keys(healthySince)) {
            if (servers[key.slice("omac:".length)] === undefined) {
                delete healthySince[key];
            }
        }
        for (const id of Object.keys(servers)) {
            const s = servers[id];
            const f = { key: "omac:" + id, name: s.entry.name, directory: s.directory, project: s.project };
            if (s.entry.state !== "ready" || f.directory === "" || isOpened(f)) {
                delete healthySince[f.key];
                continue;
            }
            const health = Servers.Health(f.key);
            if (!health || health.healthy !== true) {
                delete healthySince[f.key];
                continue;
            }
            if (healthySince[f.key] === undefined) {
                healthySince[f.key] = nowSeconds;
            }
            // One folder per poll: opening several at once would switch the
            // window to each server in turn or stack Add project pickers.
            if (nowSeconds - healthySince[f.key] >= OPEN_DELAY_SECONDS) {
                open(f);
                return;
            }
        }
    }

    task.spawn(async () => {
        let seconds = 0;
        while (!disposed) {
            try {
                await check(seconds);
            } catch (_) {
                // A server file omac is replacing right now: the next poll reads it.
            }
            const waited = await task.wait(POLL_SECONDS);
            seconds += typeof waited === "number" && waited > 0 ? waited : POLL_SECONDS;
        }
    });
});
