// Package protocol defines what the microVM host and the guest agent
// exchange: vsock ports, the service names of multiplexed streams, and
// the control messages.
//
// The guest opens two kinds of vsock connections to the host. One per
// mounted export goes to FilesPort and starts with the export name on a
// line of its own, followed by 9P. One goes to SessionPort and carries
// every other stream (package mux). The host picks the target of each
// guest-opened stream from its service name; a guest cannot name a host
// address.
package protocol

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

// Guest-to-host vsock ports.
const (
	FilesPort   = 1024
	SessionPort = 1025
)

// Services the guest opens; the host connects them.
const (
	ServiceProxy      = "proxy"
	ServiceFacade     = "facade"
	ServiceFacadeUnix = "facade-unix"
	openPortPrefix    = "port/"
)

// Services the host opens; the guest serves them.
const (
	ServiceControl = "control"
	ServiceTTY     = "tty"
	forwardPrefix  = "forward/"
)

// OpenPortService is the service for a guest connection to host loopback
// port n (profile network.open_port).
func OpenPortService(n int) string { return openPortPrefix + strconv.Itoa(n) }

// ParseOpenPortService returns the port of an OpenPortService name.
func ParseOpenPortService(s string) (int, bool) { return parsePort(s, openPortPrefix) }

// ForwardService is the service for a host connection to guest loopback
// port n (profile network.listen_port and the harness serve port).
func ForwardService(n int) string { return forwardPrefix + strconv.Itoa(n) }

// ParseForwardService returns the port of a ForwardService name.
func ParseForwardService(s string) (int, bool) { return parsePort(s, forwardPrefix) }

func parsePort(s, prefix string) (int, bool) {
	rest, ok := strings.CutPrefix(s, prefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != rest {
		return 0, false
	}
	return n, true
}

// Message types on the control stream.
const (
	TypeConfig  = "config"  // host -> guest: Config
	TypeReady   = "ready"   // guest -> host: Config applied; Message holds warnings, one per line
	TypeStart   = "start"   // host -> guest: Start
	TypeStarted = "started" // guest -> host
	TypeResize  = "resize"  // host -> guest: Rows, Cols
	TypeSignal  = "signal"  // host -> guest: Signal
	TypeExit    = "exit"    // guest -> host: Code
	TypeError   = "error"   // guest -> host: Message; the guest gives up
	// TypeProgress tells the user what a slow setup step does (guest ->
	// host: Message); it may come any number of times before "ready".
	TypeProgress = "progress"
)

// Message is one line on the control stream.
type Message struct {
	Type    string  `json:"type"`
	Config  *Config `json:"config,omitempty"`
	Start   *Start  `json:"start,omitempty"`
	Rows    uint16  `json:"rows,omitempty"`
	Cols    uint16  `json:"cols,omitempty"`
	Signal  string  `json:"signal,omitempty"`
	Code    int     `json:"code,omitempty"`
	Message string  `json:"message,omitempty"`
}

// Config is what the guest sets up before it starts the harness.
type Config struct {
	// Time is the host's clock in Unix seconds.
	Time     int64  `json:"time"`
	Hostname string `json:"hostname"`
	// Cache is the 9P cache mode for the mounts.
	Cache  string  `json:"cache"`
	Mounts []Mount `json:"mounts"`
	// ProxyPort is where the guest listens for the proxy, on every guest
	// address (containers reach it at the Docker bridge address); 0 means
	// no proxy.
	ProxyPort int `json:"proxy_port,omitempty"`
	// ProxyURL is the proxy as the harness's environment names it, with
	// the session token, for programs the guest itself configures (Docker).
	ProxyURL string `json:"proxy_url,omitempty"`
	// FacadePort and FacadeSocket are where the guest listens for the
	// facade, at the same port and path as on the host.
	FacadePort   int    `json:"facade_port,omitempty"`
	FacadeSocket string `json:"facade_socket,omitempty"`
	// OpenPorts are host loopback ports the guest may reach, each at the
	// same port on guest loopback.
	OpenPorts []int `json:"open_ports,omitempty"`
	User      User  `json:"user"`
	// Docker starts a Docker daemon configured for the proxy.
	Docker bool `json:"docker,omitempty"`
	// CacheDisk mounts the second disk at CacheDiskPath, formatting it
	// first if it is blank. It holds package caches (the host points the
	// cache variables at CacheToolsPath) and Docker's data.
	CacheDisk bool `json:"cache_disk,omitempty"`
	// Harness, when set, is installed in the guest before the harness
	// starts (once per version, on the cache disk).
	Harness *Harness `json:"harness,omitempty"`
}

// Harness is the agent harness the guest installs and runs.
type Harness struct {
	Name string `json:"name"`
	// Package is the npm package spec, e.g. "@openai/codex@0.142.5".
	Package string `json:"package"`
	// Command is the program the package installs, e.g. "codex".
	Command string `json:"command"`
	// GuestOnly are absolute paths the guest backs with its cache disk
	// instead of the shared folder they lie in (see
	// config.LinuxInstall.GuestOnlyPaths).
	GuestOnly []string `json:"guest_only,omitempty"`
	// GuestOnlyDirs are absolute folders the guest backs with its cache
	// disk, except the Shared file names in them.
	GuestOnlyDirs []GuestOnlyDir `json:"guest_only_dirs,omitempty"`
}

// GuestOnlyDir is a folder the guest keeps to itself, but for Shared.
type GuestOnlyDir struct {
	Path   string   `json:"path"`
	Shared []string `json:"shared,omitempty"`
}

// Where the cache disk is mounted in the guest, and the user's folder on
// it that the tool cache variables name.
const (
	CacheDiskPath  = "/var/cache/omac"
	CacheToolsPath = CacheDiskPath + "/tools"
)

// Mount is one export of the host's file server.
type Mount struct {
	Export   string `json:"export"`
	Path     string `json:"path"`
	ReadOnly bool   `json:"read_only,omitempty"`
	// File marks a single-file export: the export is a folder holding
	// only that file, which the guest bind-mounts to Path.
	File bool `json:"file,omitempty"`
	// Cache overrides Config.Cache for this mount. Write-only exports
	// need "none": with caching, Linux opens files for reading too.
	Cache string `json:"cache,omitempty"`
	// Aliases are other names of Path on the host (macOS's /tmp is
	// /private/tmp). The guest shows the mount at each alias that does not
	// exist in the guest yet, so it never covers the guest's own files.
	Aliases []string `json:"aliases,omitempty"`
}

// User is the account the harness runs as: the host user's IDs and home.
type User struct {
	Name string `json:"name"`
	UID  int    `json:"uid"`
	GID  int    `json:"gid"`
	Home string `json:"home"`
}

// Start describes the harness process.
type Start struct {
	Argv []string `json:"argv"`
	Env  []string `json:"env"`
	Dir  string   `json:"dir"`
	TTY  bool     `json:"tty"`
	Rows uint16   `json:"rows,omitempty"`
	Cols uint16   `json:"cols,omitempty"`
}

// Conn reads and writes control messages, one JSON object per line.
// Send may be called from several goroutines.
type Conn struct {
	r  *bufio.Reader
	mu sync.Mutex
	w  io.Writer
}

// maxLine bounds one control message.
const maxLine = 1 << 20

func NewConn(rw io.ReadWriter) *Conn {
	return &Conn{r: bufio.NewReaderSize(rw, 64<<10), w: rw}
}

func (c *Conn) Send(m Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.w.Write(append(b, '\n'))
	return err
}

func (c *Conn) Receive() (Message, error) {
	var line []byte
	for {
		chunk, isPrefix, err := c.r.ReadLine()
		if err != nil {
			return Message{}, err
		}
		line = append(line, chunk...)
		if len(line) > maxLine {
			return Message{}, fmt.Errorf("protocol: control message longer than %d bytes", maxLine)
		}
		if !isPrefix {
			break
		}
	}
	var m Message
	if err := json.Unmarshal(line, &m); err != nil {
		return Message{}, fmt.Errorf("protocol: %w", err)
	}
	return m, nil
}
