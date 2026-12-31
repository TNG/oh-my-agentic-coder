package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/opencodestate"
	"github.com/TNG/oh-my-agentic-coder/internal/osinfo"
)

// detectOS is replaced in tests to exercise WSL2-specific messages.
var detectOS = osinfo.Detect

// The ports `omac serve --for-opencode-desktop` picks from: OpenCode's
// default server port 4096 and the 99 after it.
const (
	desktopServePortFirst = 4096
	desktopServePortLast  = 4195
)

// desktopServe is the --for-opencode-desktop part of omac serve: it serves
// the folder omac runs in, the way `omac start` does, on its own port with a
// password, and lists the server in OpenCode Desktop while omac runs, once
// the server proves it is the one omac started. All methods are no-ops on a
// nil *desktopServe, so runServe calls them in every mode.
type desktopServe struct {
	env    *Env
	stderr io.Writer
	dir    string         // the served folder, symlink-resolved (see Env.Workdir)
	host   map[int]string // ports of the host's OpenCode service, never picked
	port   int
	server opencodestate.DesktopServer // the Desktop entry; set by prepareInner
	client *http.Client
	poll   time.Duration
	// quiet is how long the server may answer without reporting the
	// folder's project before omac says so.
	quiet time.Duration
	// removeWait bounds how long stop waits for the removal from the
	// Desktop, which holds back Ctrl-C meanwhile.
	removeWait time.Duration
	// heartbeat is how often beat runs (desktopHeartbeat; tests shorten it).
	heartbeat time.Duration

	// mu guards hold, started and stopped: stop runs on the main goroutine
	// and from a strict-audit failure on any goroutine.
	mu       sync.Mutex
	hold     net.Listener // keeps port bound from the pick until releasePort
	started  bool
	stopped  bool
	stopOnce sync.Once
	// held catches termination signals from start until stop has removed
	// the Desktop entry, so a second Ctrl-C does not leave it behind.
	held         chan os.Signal
	cancel       context.CancelFunc // ends the wait for the server
	done         chan struct{}      // closed when the listing goroutine ends
	listed       atomic.Bool        // set by the listing goroutine
	listedPlugin atomic.Bool        // set when a Desktop 2.6.4+ store was written
	// removed is closed when the Desktop removal stop started has finished,
	// also after stop gave up waiting for it, so a test can wait for it.
	removed chan struct{}
}

// newDesktopServe checks the arguments --for-opencode-desktop is combined
// with; an error means misuse.
func newDesktopServe(env *Env, h config.Harness, noInner bool, workdirFlag string, roots []string) (*desktopServe, error) {
	switch {
	case h.Name != "opencode":
		return nil, fmt.Errorf("--for-opencode-desktop works only with the opencode harness, not %s", h.Name)
	case noInner:
		return nil, errors.New("--for-opencode-desktop lists the OpenCode server omac starts in the Desktop, so it cannot be combined with --no-inner")
	case len(roots) > 0:
		return nil, errors.New("--for-opencode-desktop serves only the folder omac runs in, so --root has no use with it")
	case workdirFlag != "" && !sameDir(workdirFlag, env.Workdir):
		return nil, fmt.Errorf("--for-opencode-desktop serves the folder omac runs in (%s); to serve %s, run omac from there instead of passing --workdir", env.Workdir, workdirFlag)
	}
	return &desktopServe{
		env:        env,
		stderr:     env.Stderr,
		dir:        env.Workdir,
		host:       hostOpenCodeServicePorts(h),
		client:     &http.Client{Timeout: 5 * time.Second},
		poll:       500 * time.Millisecond,
		quiet:      30 * time.Second,
		removeWait: 10 * time.Second,
		heartbeat:  desktopHeartbeat,
	}, nil
}

// sameDir reports whether path names the same directory as dir (including
// symlink aliases and case variants on case-insensitive volumes).
func sameDir(path, dir string) bool {
	fi1, err1 := os.Stat(path)
	fi2, err2 := os.Stat(dir)
	return err1 == nil && err2 == nil && os.SameFile(fi1, fi2)
}

// folder returns the served folder, or "" outside desktop mode.
func (d *desktopServe) folder() string {
	if d == nil {
		return ""
	}
	return d.dir
}

// servedDirs returns the folders for the control record (nil: any folder).
func (d *desktopServe) servedDirs() []string {
	if d == nil {
		return nil
	}
	return []string{d.dir}
}

// resolvePassword returns the password the server gets and where it comes
// from. The Desktop needs one to connect, so a random one is made up when
// the user set none.
func (d *desktopServe) resolvePassword(password string) (string, serveAuthSource, error) {
	if d == nil || password != "" {
		return password, passwordFromEnv, nil
	}
	password, err := mintServerPassword()
	return password, passwordFromDesktop, err
}

// mintServerPassword returns a random password for the OpenCode server.
func mintServerPassword() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate the server password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// prepareInner reserves the server's port, adds it to the inner server
// command unless that already sets one, and prepares the Desktop listing.
func (d *desktopServe) prepareInner(inner []string, h config.Harness, password string) ([]string, error) {
	if d == nil {
		return inner, nil
	}
	if err := d.checkNotAlreadyServed(); err != nil {
		return nil, err
	}
	foreign, err := opencodestate.ForeignDesktopServers()
	if err != nil {
		fmt.Fprintln(d.env.Stderr, "omac serve: read the servers listed in OpenCode Desktop:", err)
	}
	port, ok, err := h.ListenPortOverride(inner)
	if err != nil {
		return nil, err
	}
	if ok {
		if err := d.reserveGivenPort(port, foreign); err != nil {
			return nil, err
		}
	} else {
		savedPort, hasSaved := opencodestate.SavedDesktopServerPort(d.dir)
		claimed := opencodestate.SavedDesktopServerPorts()
		port, hold, err := pickDesktopServePortForDir(d.dir, savedPort, hasSaved, foreign, d.host, claimed)
		if err != nil {
			return nil, err
		}
		d.port, d.hold = port, hold
		inner = append(inner, h.ServerLaunch.PortFlag, strconv.Itoa(port))
	}
	d.server = opencodestate.DesktopServer{
		URL:       desktopServerURL(d.port),
		Password:  password,
		Name:      opencodestate.DesktopServerNamePrefix + filepath.Base(d.dir),
		Directory: d.dir,
	}
	fmt.Fprintf(d.env.Stdout, "omac serve: OpenCode server for %s on %s\n", d.dir, desktopServerURL(d.port))
	return inner, nil
}

// checkNotAlreadyServed refuses to start a second --for-opencode-desktop
// server for d.dir while a live omac server is already listed for that folder,
// and prunes stale entries for d.dir whose server no longer answers.
func (d *desktopServe) checkNotAlreadyServed() error {
	// Store read errors are reported once by ForeignDesktopServers in prepareInner.
	listed, _ := opencodestate.OmacDesktopServers()
	for _, s := range listed {
		if s.Stopped || s.Directory == "" || !sameDir(s.Directory, d.dir) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, res := openCodeProjectID(ctx, d.client, opencodestate.DesktopServer{URL: s.URL, Password: s.Password})
		cancel()
		switch res {
		case probeFound:
			if s.HeartbeatStale() {
				return fmt.Errorf("OpenCode Desktop already lists a running omac server for %s at %s, but its omac serve has not renewed the entry for over 45 seconds. An OpenCode process it left behind still answers there (or the machine just woke up); stop that OpenCode process and run omac desktop cleanup, or start this one without --for-opencode-desktop", d.dir, s.URL)
			}
			return fmt.Errorf("OpenCode Desktop already lists a running omac server for %s at %s. Stop that omac serve first, or start this one without --for-opencode-desktop. If no omac serve runs anymore, an OpenCode process it left behind still answers there: stop that process, then run omac desktop cleanup", d.dir, s.URL)
		case probeNoAnswer, probeNotOurs:
			if s.HeartbeatStale() {
				if s.FromPlugin {
					_ = opencodestate.MarkDesktopServerStopped(s.URL, s.Password)
				} else {
					_ = opencodestate.RemoveDesktopServer(s.URL, s.Password)
				}
			}
		}
	}
	return nil
}

// pruneDeadStaleForDir reconciles stale entries for d.dir whose server no
// longer answers: Desktop 2.6.4+ entries are scrubbed to cleanly stopped
// (preserving the saved port and open Desktop tabs when a restart fails
// before registering), and legacy Desktop <=2.5 entries are removed.
func (d *desktopServe) pruneDeadStaleForDir() {
	listed, _ := opencodestate.OmacDesktopServers()
	for _, s := range listed {
		if s.Directory == "" || !s.HeartbeatStale() || !sameDir(s.Directory, d.dir) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, res := openCodeProjectID(ctx, d.client, opencodestate.DesktopServer{URL: s.URL, Password: s.Password})
		cancel()
		if res == probeNoAnswer || res == probeNotOurs {
			if s.FromPlugin {
				_ = opencodestate.MarkDesktopServerStopped(s.URL, s.Password)
			} else {
				_ = opencodestate.RemoveDesktopServer(s.URL, s.Password)
			}
		}
	}
}

// reserveGivenPort checks and binds a port the user passed to the server.
func (d *desktopServe) reserveGivenPort(port int, foreign map[string]bool) error {
	if foreign[desktopServerURL(port)] {
		return fmt.Errorf("OpenCode Desktop already lists a server at %s that omac did not add; %s", desktopServerURL(port), anotherPortHint(port))
	}
	if reason, ok := d.host[port]; ok {
		return fmt.Errorf("port %d %s; %s", port, reason, anotherPortHint(port))
	}
	if portAnswers(port) {
		return fmt.Errorf("port %d is already in use; %s", port, anotherPortHint(port))
	}
	hold, err := net.Listen("tcp", loopbackAddr(port))
	if err != nil {
		return fmt.Errorf("cannot use port %d (%v); %s", port, err, anotherPortHint(port))
	}
	d.port, d.hold = port, hold
	return nil
}

// anotherPortHint tells how to pass the server a port other than port.
func anotherPortHint(port int) string {
	return fmt.Sprintf(`pick another port after "--", e.g. omac serve --for-opencode-desktop -- --port %d`, port+1)
}

// pickDesktopServePort binds the first port in the desktop range that is
// free, is not one of the host OpenCode service's ports, and that no Desktop
// entry added by someone else uses (see opencodestate.ForeignDesktopServers),
// so omac never takes over a server the user listed. The port stays bound
// until releasePort, so another omac starting at the same time picks another.
func pickDesktopServePort(foreign map[string]bool, host map[int]string) (int, net.Listener, error) {
	return pickDesktopServePortForDir("", 0, false, foreign, host, nil)
}

// pickDesktopServePortForDir tries the folder's previously recorded port
// first when available, then prefers free ports in the desktop range not
// claimed by another folder's saved entry, falling back to any free port in
// the range so stopped entries never exhaust the pool.
func pickDesktopServePortForDir(dir string, savedPort int, hasSaved bool, foreign map[string]bool, host map[int]string, claimed map[int]string) (int, net.Listener, error) {
	tryBind := func(port int) (net.Listener, bool) {
		if _, ok := host[port]; ok || foreign[desktopServerURL(port)] || portAnswers(port) {
			return nil, false
		}
		hold, err := net.Listen("tcp", loopbackAddr(port))
		if err != nil {
			return nil, false
		}
		return hold, true
	}
	if hasSaved {
		if hold, ok := tryBind(savedPort); ok {
			return savedPort, hold, nil
		}
	}
	for _, skipClaimed := range []bool{true, false} {
		for port := desktopServePortFirst; port <= desktopServePortLast; port++ {
			if skipClaimed {
				if owner, ok := claimed[port]; ok && (dir == "" || owner == "" || !sameDir(owner, dir)) {
					continue
				}
			}
			if hold, ok := tryBind(port); ok {
				return port, hold, nil
			}
		}
	}
	return 0, nil, fmt.Errorf(`no free port for the OpenCode server between %d and %d; stop an omac serve you no longer need, or pick a port outside that range after "--", e.g. omac serve --for-opencode-desktop -- --port %d`,
		desktopServePortFirst, desktopServePortLast, desktopServePortLast+5)
}

func desktopServerURL(port int) string {
	return "http://" + loopbackAddr(port)
}

// releasePort frees the reserved port right before the server starts, so
// the window in which another process could take it is only the server's
// startup. A process that does is not listed (see waitForProject).
func (d *desktopServe) releasePort() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.hold != nil {
		_ = d.hold.Close()
		d.hold = nil
	}
}

// start lists the server in the Desktop once it answers, and from now on
// holds back termination signals until stop is done.
func (d *desktopServe) start() {
	if d == nil || d.server.URL == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	d.started = true
	d.held = make(chan os.Signal, 1)
	signal.Notify(d.held, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.done = make(chan struct{})
	go func() {
		defer close(d.done)
		id, err := d.waitForProject(ctx)
		switch {
		case errors.Is(err, errNotOurServer):
			fmt.Fprintf(d.stderr, "omac serve: another program answers on %s, so omac's OpenCode server probably could not start there. Nothing was added to OpenCode Desktop. Stop that program, or %s\n", d.server.URL, anotherPortHint(d.port))
			return
		case err != nil:
			return
		}
		d.server.ProjectID = id
		if d.register() {
			d.beat(ctx)
		}
	}()
}

// desktopHeartbeat is how often omac serve marks its Desktop 2.6+ entry as
// running. omac's Desktop plugin shows the server as stopped after three
// missed beats (STALE_MS in internal/plugin/assets/desktop/servers.js).
const desktopHeartbeat = 15 * time.Second

// beat marks the server as running in Desktop 2.6+ every heartbeat until
// ctx ends, so the Desktop tells a running server from one a crashed omac
// serve left.
func (d *desktopServe) beat(ctx context.Context) {
	if d.heartbeat <= 0 {
		return
	}
	ticker := time.NewTicker(d.heartbeat)
	defer ticker.Stop()
	last := "" // the error reported last, so a lasting one is shown once
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			msg := ""
			if err := opencodestate.RefreshDesktopServer(d.server); err != nil {
				msg = err.Error()
			}
			if msg != "" && msg != last {
				fmt.Fprintln(d.stderr, "omac serve: mark the server as running in OpenCode Desktop:", msg)
			}
			last = msg
		}
	}
}

// register lists the server in the Desktop and reports whether a Desktop
// 2.6.4+ store was written, which needs beat.
func (d *desktopServe) register() bool {
	installed, installErr := opencodestate.InstallDesktopPlugin()
	if installErr != nil {
		fmt.Fprintln(d.stderr, "omac serve: install omac's plugin in OpenCode Desktop:", installErr)
	}
	for _, dir := range installed {
		fmt.Fprintf(d.stderr, "omac serve: installed omac's plugin for OpenCode Desktop 2.6.4+ in %s; restart OpenCode Desktop and enable the plugin when it asks, so it lists omac's servers\n", dir)
	}
	listing, err := opencodestate.RegisterDesktopServer(d.server)
	if err != nil {
		fmt.Fprintln(d.stderr, "omac serve: list the server in OpenCode Desktop:", err)
	}
	if len(listing.Stores) == 0 {
		if err == nil {
			d.explainNoDesktop()
		}
		return false
	}
	d.listed.Store(true)
	if listing.Plugin {
		d.listedPlugin.Store(true)
	}
	if installErr != nil && listing.Plugin {
		fmt.Fprintf(d.stderr, "omac serve: wrote server entry for %q (%s) with %s, but installing omac's Desktop 2.6.4+ plugin failed (see above). OpenCode Desktop 2.6.4 and later may not list it until the folder named in the error above is fixed and omac serve is restarted\n",
			d.server.Name, d.server.URL, d.server.Directory)
		return listing.Plugin
	}
	fmt.Fprintf(d.stderr, "omac serve: listed %q (%s) with %s in OpenCode Desktop; 2.6.4 and later show it within seconds once omac's plugin is enabled (Settings › Extensions › Plugins), versions up to 2.5 after a window reload (Cmd+R, or Ctrl+R on Linux)\n",
		d.server.Name, d.server.URL, d.server.Directory)
	return listing.Plugin
}

// explainNoDesktop tells why the server was not listed when omac found no
// Desktop data folder to write to.
func (d *desktopServe) explainNoDesktop() {
	if links := opencodestate.SymlinkedDesktopDirs(); len(links) > 0 {
		fmt.Fprintf(d.stderr, "omac serve: OpenCode Desktop's data folder %s is a symbolic link, and omac does not write through links, so %s is not listed there. To list it, replace the link with the folder it points to, then restart omac serve\n", strings.Join(links, ", "), d.server.URL)
		return
	}
	if detectOS() == osinfo.WSL {
		fmt.Fprintf(d.stderr, "omac serve: %s is not listed in OpenCode Desktop: omac found no Linux OpenCode Desktop data inside WSL2 and cannot list servers in OpenCode Desktop for Windows. To connect, restart omac serve with OMAC_SERVE_PASSWORD set to a password of your choice, then add %s in the Desktop yourself\n", d.server.URL, d.server.URL)
		return
	}
	fmt.Fprintf(d.stderr, "omac serve: found no OpenCode Desktop data, so %s is not listed there; open OpenCode Desktop once, then restart omac serve. To connect another client instead, restart omac serve with OMAC_SERVE_PASSWORD set to a password of your choice\n", d.server.URL)
}

// stop ends the wait for the server, marks it stopped in Desktop 2.6.4+ (or
// removes it from Desktops up to 2.5), and frees a still-reserved port. The
// update also runs when listing failed halfway, e.g. after writing one of two
// stores. It waits for the listing goroutine first, so a listing or heartbeat
// still running cannot write the entry back. Every caller returns only once
// that is done or removeWait has passed, so a strict-audit exit on another
// goroutine cannot end the process mid-update, and a stuck lock cannot keep
// omac from exiting. Exiting during an update is safe: every store writes
// atomically.
func (d *desktopServe) stop() {
	if d == nil {
		return
	}
	d.stopOnce.Do(func() {
		d.releasePort()
		d.mu.Lock()
		d.stopped = true
		started := d.started
		d.mu.Unlock()
		if !started {
			return
		}
		defer signal.Stop(d.held)
		d.cancel()
		d.removed = make(chan struct{})
		var removeErr error
		go func() {
			<-d.done
			removeErr = opencodestate.StopDesktopServer(d.server)
			d.pruneDeadStaleForDir()
			close(d.removed)
		}()
		var err error
		select {
		case <-d.removed:
			err = removeErr
		case <-time.After(d.removeWait):
			err = fmt.Errorf("still waiting after %s", d.removeWait)
		}
		if err != nil {
			fmt.Fprintf(d.stderr, "omac serve: could not update %q in OpenCode Desktop (%v); run omac desktop cleanup later\n", d.server.Name, err)
			return
		}
		if d.listed.Load() {
			if d.listedPlugin.Load() {
				fmt.Fprintf(d.stderr, "omac serve: marked %q as stopped in OpenCode Desktop; it stays listed so open tabs survive a restart. Run omac desktop remove in this folder to drop it.\n", d.server.Name)
			} else {
				fmt.Fprintf(d.stderr, "omac serve: removed %q from OpenCode Desktop\n", d.server.Name)
			}
		}
	})
}

// errNotOurServer: the server on the port does not enforce the password
// omac gave its OpenCode server, so another process holds the port.
var errNotOurServer = errors.New("not the OpenCode server omac started")

// waitForProject polls the server until it reports the served folder's
// project ID. Only the OpenCode server omac started enforces the password
// omac gave it, so an ID from a request with that password, plus a refusal
// of a wrong one, shows the server is the right one before it is listed.
// Asking also makes the server record the folder as a project, which
// Desktop 2.x needs to list it. Returns errNotOurServer, or ctx.Err() when
// the server stops first.
func (d *desktopServe) waitForProject(ctx context.Context) (string, error) {
	var answeringSince time.Time
	for {
		id, res := openCodeProjectID(ctx, d.client, d.server)
		switch res {
		case probeFound:
			return id, nil
		case probeNotOurs:
			return "", errNotOurServer
		case probeNoProject:
			if answeringSince.IsZero() {
				answeringSince = time.Now()
			} else if d.quiet > 0 && time.Since(answeringSince) >= d.quiet {
				fmt.Fprintf(d.stderr, "omac serve: the OpenCode server at %s answers but does not report the project of %s; it is listed in OpenCode Desktop once it does\n", d.server.URL, d.server.Directory)
				d.quiet = 0
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(d.poll):
		}
	}
}

// projectIDPattern matches OpenCode project IDs: in 1.x a commit hash, or
// "global" for a folder outside a repository; in 2.x "prj_…" for every
// folder.
var projectIDPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// projectProbe is what one round of openCodeProjectID found. Only
// probeNoAnswer and probeNotOurs are certain enough for omac desktop cleanup
// to remove an entry.
type projectProbe int

const (
	probeNoAnswer  projectProbe = iota // the connection is refused: nothing listens
	probeUnclear                       // a timeout, a reset or a server error
	probeNoProject                     // the server answers but reports no project (yet)
	probeNotOurs                       // the server refuses omac's password, or accepts a wrong one
	probeFound
)

// openCodeProjectID asks the server at s.URL, with s.Password, for the
// project of s.Directory ("": the server's own folder): OpenCode 1.x
// answers GET /project/current, 2.x GET /api/location. 1.x goes first
// because it forwards unknown paths to its web app upstream
// (app.opencode.ai); 2.x serves its bundled web app for them, without
// asking for the password. probeFound also means the server refused a
// wrong password, i.e. it is the OpenCode server omac gave s.Password.
func openCodeProjectID(ctx context.Context, client *http.Client, s opencodestate.DesktopServer) (string, projectProbe) {
	probes := []struct{ path, folderParam string }{
		{"/project/current", "directory"},
		{"/api/location", "location[directory]"},
	}
	result := probeNoAnswer
	for _, p := range probes {
		target := strings.TrimRight(s.URL, "/") + p.path
		if s.Directory != "" {
			target += "?" + url.Values{p.folderParam: {s.Directory}}.Encode()
		}
		status, body, err := getWithPassword(ctx, client, target, s.Password)
		switch {
		case err != nil && result == probeNoAnswer && errors.Is(err, syscall.ECONNREFUSED):
			return "", probeNoAnswer
		case err != nil:
			return "", probeUnclear
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			return "", probeNotOurs
		case status >= http.StatusInternalServerError:
			result = probeUnclear
			continue
		}
		if id := projectIDIn(body); status == http.StatusOK && id != "" {
			refused, err := refusesWrongPassword(ctx, client, target, s.Password)
			switch {
			case err != nil:
				return "", probeUnclear
			case !refused:
				return "", probeNotOurs
			case !projectIDPattern.MatchString(id):
				// The answer comes from the sandboxed server; only an ID of
				// OpenCode's shape goes into the Desktop's state.
				id = ""
			}
			return id, probeFound
		}
		if result != probeUnclear {
			result = probeNoProject
		}
	}
	return "", result
}

// projectIDIn returns the project ID in a 1.x project ({"id"}) or a 2.x
// location ({"project":{"id"}}), or "".
func projectIDIn(body []byte) string {
	var v struct {
		ID      string `json:"id"`
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	if v.ID != "" {
		return v.ID
	}
	return v.Project.ID
}

// refusesWrongPassword reports whether target, which accepted password,
// refuses a different one, i.e. the server enforces password. An OpenCode
// server started without a password (1.x) accepts any. An error means the
// check gave no answer.
func refusesWrongPassword(ctx context.Context, client *http.Client, target, password string) (bool, error) {
	status, _, err := getWithPassword(ctx, client, target, password+"-wrong")
	switch {
	case err != nil:
		return false, err
	case status >= http.StatusInternalServerError:
		return false, fmt.Errorf("status %d", status)
	}
	return status == http.StatusUnauthorized || status == http.StatusForbidden, nil
}

// getWithPassword GETs target with OpenCode's basic-auth user and password.
func getWithPassword(ctx context.Context, client *http.Client, target, password string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, nil, err
	}
	req.SetBasicAuth("opencode", password)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, body, nil
}
