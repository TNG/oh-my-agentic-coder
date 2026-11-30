package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/registry"
)

// controlInfo is the small record each running `omac start` and `omac serve`
// publishes so that other omac CLI invocations (register, deregister,
// secrets) can find it and ask it to reload a directory after they change
// on-disk state.
//
// Every process writes its own record, serve-control/<pid>.json in the
// user config dir (see controlInfoPath), so several omac processes can run
// side by side and each gets the reloads for its own folders. The records
// live in ~/.config/omac/, a fixed place the CLI commands find from any
// --workdir, and one the sandbox baseline never mounts, so a confined agent
// can neither read the token nor rewrite the address.
//
// ControlToken is the per-session bearer token required on all control-plane
// requests, so host-side CLI commands can notify the process without knowing
// the token out-of-band.
type controlInfo struct {
	ControlBase  string `json:"control_base"`
	ControlToken string `json:"control_token"`
	PID          int    `json:"pid"`
	StartedAt    string `json:"started_at"`
	// Dirs are the folders the process serves: the workdir of `omac start`,
	// the folder of `omac serve --for-opencode-desktop`. Empty means any
	// folder: a plain `omac serve`, which activates the folders it is asked
	// for, or an omac too old to record it.
	Dirs []string `json:"dirs,omitempty"`
}

// controlInfoDir returns the directory holding one control record per
// running omac process, or "" when the user config dir cannot be resolved.
func controlInfoDir() string {
	dir := registry.GlobalDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "serve-control")
}

// controlInfoPath returns this process's control record path, or "".
func controlInfoPath() string {
	dir := controlInfoDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, strconv.Itoa(os.Getpid())+".json")
}

// legacyControlInfoPath is the single record omac versions before
// serve-control/ wrote. It is still read, so an older omac that is running
// during an upgrade keeps getting reloads; it is never written.
func legacyControlInfoPath() string {
	dir := registry.GlobalDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "serve-control.json")
}

// writeControlInfo publishes this process's control URL, token and the
// folders it serves (nil: any folder). It also removes records of processes
// that ended without cleaning up. Best-effort: a write failure is logged by
// the caller but does not abort the launch.
func writeControlInfo(controlBase, controlToken string, dirs []string) error {
	p := controlInfoPath()
	if p == "" {
		return fmt.Errorf("control-info: no user config dir available; refusing to write to shared temp")
	}
	ci := controlInfo{
		ControlBase:  controlBase,
		ControlToken: controlToken,
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		Dirs:         dirs,
	}
	data, err := json.MarshalIndent(ci, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	pruneControlInfos(dir)
	tmp := p + ".tmp"
	// O_EXCL: fail if a symlink is already in place at the staging path so
	// an attacker cannot redirect the write into another file. Remove any
	// leftover staging file first (e.g. from a previous crash).
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

// pruneControlInfos removes the records, and leftover staging files, of
// processes that are gone, and the legacy record once its process is.
func pruneControlInfos(dir string) {
	if p := legacyControlInfoPath(); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			var ci controlInfo
			if json.Unmarshal(data, &ci) != nil || !pidLiveAndOwned(ci.PID) {
				_ = os.Remove(p)
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		pid, ok := recordPID(strings.TrimSuffix(e.Name(), ".tmp"))
		if ok && !pidLiveAndOwned(pid) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// recordPID returns the pid a record file is named after ("<pid>.json").
func recordPID(name string) (int, bool) {
	digits, ok := strings.CutSuffix(name, ".json")
	if !ok {
		return 0, false
	}
	pid, err := strconv.Atoi(digits)
	return pid, err == nil && pid > 0
}

// removeControlInfo deletes this process's control record.
func removeControlInfo() {
	if p := controlInfoPath(); p != "" {
		_ = os.Remove(p)
	}
}

// readControlInfos returns the valid control records of running omac
// processes, newest first: the per-process records plus the legacy one.
// A record is skipped when it is unparsable, names a dead or foreign
// process (or a pid other than its file name), or points to a
// non-loopback address.
func readControlInfos() []controlInfo {
	var out []controlInfo
	if dir := controlInfoDir(); dir != "" {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			pid, ok := recordPID(e.Name())
			if !ok {
				continue
			}
			if ci, ok := readControlInfoFile(filepath.Join(dir, e.Name())); ok && ci.PID == pid {
				out = append(out, ci)
			}
		}
	}
	if p := legacyControlInfoPath(); p != "" {
		if ci, ok := readControlInfoFile(p); ok {
			ci.Dirs = nil // the old format names no folders
			out = append(out, ci)
		}
	}
	sortNewestFirst(out)
	return out
}

// sortNewestFirst orders records by start time, newest first.
func sortNewestFirst(infos []controlInfo) {
	sort.SliceStable(infos, func(i, j int) bool { return infos[i].started().After(infos[j].started()) })
}

// started is when the process started; zero when the record does not say.
func (ci controlInfo) started() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, ci.StartedAt)
	return t
}

func readControlInfoFile(p string) (controlInfo, bool) {
	data, err := os.ReadFile(p)
	if err != nil {
		return controlInfo{}, false
	}
	var ci controlInfo
	if err := json.Unmarshal(data, &ci); err != nil {
		return controlInfo{}, false
	}
	if ci.ControlBase == "" || !isLoopbackURL(ci.ControlBase) || !pidLiveAndOwned(ci.PID) {
		return controlInfo{}, false
	}
	return ci, true
}

// servingFolder returns the processes that name absDir among their folders.
func servingFolder(infos []controlInfo, absDir string) []controlInfo {
	var out []controlInfo
	for _, ci := range infos {
		if slices.Contains(ci.Dirs, filepath.Clean(absDir)) {
			out = append(out, ci)
		}
	}
	return out
}

// servingAnyFolder returns the processes that serve any folder (plain omac
// serve, or an older omac), keeping the order of infos.
func servingAnyFolder(infos []controlInfo) []controlInfo {
	var out []controlInfo
	for _, ci := range infos {
		if len(ci.Dirs) == 0 {
			out = append(out, ci)
		}
	}
	return out
}

// isLoopbackURL returns true when the host in rawURL is a loopback address.
func isLoopbackURL(rawURL string) bool {
	// Trim scheme so net.SplitHostPort works on both http://host:port and host:port.
	host := rawURL
	for _, pfx := range []string{"http://", "https://"} {
		if len(rawURL) > len(pfx) && rawURL[:len(pfx)] == pfx {
			host = rawURL[len(pfx):]
			break
		}
	}
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		// No port — treat bare host.
		h = host
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// noRunningOmac is the reason notifyReload and notifyReloadGlobal give
// when no omac process is running; callers print nothing for it.
const noRunningOmac = "no running omac process detected"

// notifyReload best-effort asks the running omac processes that serve
// absDir to reload it, so a skill just installed/registered/edited there is
// picked up without a restart: every process that names absDir among its
// folders, or, when none does, the newest reachable process that serves any
// folder (a plain omac serve), as when omac kept a single record. So a plain
// serve that has absDir active is not reloaded while an omac start or a
// desktop serve names it; its plugin refreshes the folder on the next turn
// anyway. Errors are
// swallowed and surfaced only via the boolean and the message; this must
// never fail a CLI command whose primary on-disk work already succeeded.
//
// notified is true when at least one reload POST returned 2xx; reason
// carries a short human-readable status either way.
func notifyReload(absDir string) (notified bool, reason string) {
	infos := readControlInfos()
	body, _ := json.Marshal(map[string]string{"dir": absDir})
	reload := func(ci controlInfo) (int, error) { return postControl(ci, "/__omac__/reload", body, 5*time.Second) }
	var outcomes []reloadOutcome
	if targets := servingFolder(infos, absDir); len(targets) > 0 {
		for _, ci := range targets {
			status, err := reload(ci)
			outcomes = append(outcomes, reloadOutcome{ci, status, err})
		}
	} else {
		for _, ci := range servingAnyFolder(infos) {
			status, err := reload(ci)
			outcomes = append(outcomes, reloadOutcome{ci, status, err})
			if err == nil && status/100 == 2 {
				break // the newest live one; older records are stale or a second serve
			}
		}
	}
	return summarize(outcomes, "reloaded "+absDir, func(status int) string {
		if status == http.StatusBadRequest {
			// e.g. dir not under the plain serve's --root, or not a directory
			return fmt.Sprintf("the running omac serve does not serve %s (%d), so it was not reloaded", absDir, status)
		}
		return fmt.Sprintf("omac reload returned %d", status)
	})
}

// notifyReloadGlobal best-effort asks every running omac process to
// re-activate its user-global skills, so a global skill just
// registered/deregistered is picked up without a restart. Same contract as
// notifyReload.
func notifyReloadGlobal() (notified bool, reason string) {
	var outcomes []reloadOutcome
	for _, ci := range readControlInfos() {
		status, err := postControl(ci, "/__omac__/reload-global", nil, 10*time.Second)
		outcomes = append(outcomes, reloadOutcome{ci, status, err})
	}
	return summarize(outcomes, "reloaded global skills", func(status int) string {
		return fmt.Sprintf("omac reload-global returned %d", status)
	})
}

// reloadOutcome is the answer of one omac process to a reload request.
type reloadOutcome struct {
	ci     controlInfo
	status int
	err    error
}

// summarize turns the outcomes into notifyReload's result: done ("reloaded
// X") when any process reloaded, else the reasons it did not; failed words
// a non-2xx status.
func summarize(outcomes []reloadOutcome, done string, failed func(status int) string) (bool, string) {
	if len(outcomes) == 0 {
		return false, noRunningOmac
	}
	var reasons []string
	reloaded := 0
	for _, o := range outcomes {
		switch {
		case o.err != nil:
			// Most likely the process exited and left a stale record.
			reasons = append(reasons, fmt.Sprintf("omac not reachable at %s (stale control record?)", o.ci.ControlBase))
		case o.status >= 200 && o.status < 300:
			reloaded++
		default:
			reasons = append(reasons, failed(o.status))
		}
	}
	switch reloaded {
	case 0:
		return false, strings.Join(reasons, "; ")
	case 1:
		return true, done + " in the running omac process"
	default:
		return true, fmt.Sprintf("%s in %d running omac processes", done, reloaded)
	}
}

// controlTransport carries the control-plane requests; nil is the default
// transport. Tests replace it to answer without loopback sockets.
var controlTransport http.RoundTripper

// postControl POSTs body to path on ci's control plane with its token.
func postControl(ci controlInfo, path string, body []byte, timeout time.Duration) (int, error) {
	req, err := http.NewRequest(http.MethodPost, ci.ControlBase+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	if ci.ControlToken != "" {
		req.Header.Set("X-Omac-Control-Token", ci.ControlToken)
	}
	resp, err := (&http.Client{Timeout: timeout, Transport: controlTransport}).Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}
