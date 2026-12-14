package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/pathutil"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

// configPreflight stops a subcommand before it touches any file when the
// environment would make omac use a config location the user did not mean:
// an XDG variable that is not an absolute path, or config that exists only in
// ~/.config/omac although XDG_CONFIG_HOME points elsewhere. `version` is
// exempt because bug reports ask for it.
func configPreflight(subcommand string, stderr io.Writer) int {
	if subcommand == "version" {
		return ExitOK
	}
	if err := pathutil.CheckXDGPathsAbsolute(pathutil.XDGBaseDirVars()...); err != nil {
		fmt.Fprint(stderr, relativeXDGPathMessage(err))
		return ExitConfigInvalid
	}
	if stranded := findStrandedConfig(); len(stranded.items) > 0 {
		fmt.Fprint(stderr, stranded.message())
		return ExitConfigInvalid
	}
	return ExitOK
}

// preflightScopeNote tells a user who ran an unrelated command why it stopped.
const preflightScopeNote = "  Outside a sandbox session, this check runs before every omac command except \"omac version\" and help requests.\n"

func relativeXDGPathMessage(err error) string {
	msg := fmt.Sprintf("omac: %v.\n", err)
	var relErr *pathutil.RelativeXDGPathError
	if errors.As(err, &relErr) && (relErr.Value == "~" || strings.HasPrefix(relErr.Value, "~/")) {
		msg += fmt.Sprintf("  omac does not expand ~, and the shell skips it inside quotes. Write $HOME instead:  %s=\"$HOME%s\"\n",
			relErr.Var, strings.TrimPrefix(relErr.Value, "~"))
	}
	msg += "  Set it to an absolute path, or unset it.\n"
	return msg + preflightScopeNote
}

// strandedConfig lists config that exists in the old folder but not in the
// config folder XDG_CONFIG_HOME selects.
type strandedConfig struct {
	configDir string
	oldDir    string
	items     []strandedItem
}

type strandedItem struct {
	name     string
	isDir    bool
	profiles int
}

// findStrandedConfig reports an item only when it is actually seen in the old
// folder and known to be absent from the config folder. A missing or
// unreadable old folder yields nothing: omac also runs inside its own
// sandbox, where that folder is blocked. An unreadable config folder yields
// nothing either: it may hold the migrated files, and the copy command would
// overwrite them.
func findStrandedConfig() strandedConfig {
	oldDir := pathutil.LegacyConfigDir()
	if oldDir == "" {
		return strandedConfig{}
	}
	configDir, err := pathutil.ConfigDir()
	if err != nil {
		return strandedConfig{}
	}
	found := strandedConfig{configDir: configDir, oldDir: oldDir}
	if n := countProfiles(filepath.Join(oldDir, pathutil.SandboxProfilesDirName)); n > 0 && isAbsent(filepath.Join(configDir, pathutil.SandboxProfilesDirName)) {
		found.items = append(found.items, strandedItem{name: pathutil.SandboxProfilesDirName, isDir: true, profiles: n})
	}
	if isRegularFile(filepath.Join(oldDir, config.GlobalFileName)) && isAbsent(filepath.Join(configDir, config.GlobalFileName)) {
		found.items = append(found.items, strandedItem{name: config.GlobalFileName})
	}
	return found
}

func countProfiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && sandboxprofile.IsProfileFileName(e.Name()) {
			n++
		}
	}
	return n
}

func isAbsent(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

func isRegularFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func (s strandedConfig) message() string {
	var b strings.Builder
	fmt.Fprintf(&b, "omac: XDG_CONFIG_HOME is %q, so omac reads its config from %s.\n", os.Getenv("XDG_CONFIG_HOME"), s.configDir)
	fmt.Fprintf(&b, "  These exist only in the old folder %s and are not used:\n", s.oldDir)
	var sources []string
	freshDir := s.configDir
	var freshFiles []string
	for _, item := range s.items {
		sources = append(sources, shellQuote(filepath.Join(s.oldDir, item.name)))
		if item.isDir {
			fmt.Fprintf(&b, "    %s/   (%d %s)\n", item.name, item.profiles, plural(item.profiles, "profile", "profiles"))
			freshDir = filepath.Join(s.configDir, item.name)
		} else {
			fmt.Fprintf(&b, "    %s\n", item.name)
			freshFiles = append(freshFiles, shellQuote(filepath.Join(s.configDir, item.name)))
		}
	}
	fmt.Fprintf(&b, "\n  To keep them:\n    mkdir -p %s && cp -R %s %s\n",
		shellQuote(s.configDir), strings.Join(sources, " "), shellQuote(s.configDir+"/"))
	if len(freshFiles) > 0 {
		fmt.Fprintf(&b, "    Afterwards, if %s names a sandbox profile by file path under %s, change it to the copy under %s.\n",
			config.GlobalFileName, s.oldDir, s.configDir)
	}
	fresh := "mkdir -p " + shellQuote(freshDir)
	if len(freshFiles) > 0 {
		fresh += " && touch " + strings.Join(freshFiles, " ")
	}
	fmt.Fprintf(&b, "  To start with the built-in defaults instead (the old files stay unused):\n    %s\n", fresh)
	fmt.Fprintf(&b, "  Or unset XDG_CONFIG_HOME to keep using %s.\n", s.oldDir)
	return b.String() + preflightScopeNote
}

// shellQuote wraps s in single quotes so a pasted command survives spaces and
// shell metacharacters in the path.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// asksForHelp reports whether the subcommand's own arguments request its
// help text, which must stay reachable when the config check would refuse.
// Arguments after "--" belong to the inner command.
func asksForHelp(command string, args []string) bool {
	if len(args) > 0 && args[0] == "help" {
		switch command {
		case "approvals", "cache", "desktop", "plugin", "sandbox":
			return true
		}
	}
	for _, arg := range args {
		switch arg {
		case "--":
			return false
		case "-h", "-help", "--help":
			return true
		}
	}
	return false
}
