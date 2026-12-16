package cli

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"text/tabwriter"

	"github.com/TNG/oh-my-agentic-coder/internal/config"
	"github.com/TNG/oh-my-agentic-coder/internal/registry"
	"github.com/TNG/oh-my-agentic-coder/internal/skillstate"
)

// wellKnownInterpreters is the set of command[0] values that indicate the
// actual skill artifact is command[1]. Used by `omac list` and `omac doctor`
// to produce a useful "binary present" signal when a skill ships a script
// run by a system interpreter.
var wellKnownInterpreters = map[string]bool{
	"python":  true,
	"python3": true,
	"ruby":    true,
	"node":    true,
	"bun":     true,
	"bash":    true,
	"sh":      true,
	"zsh":     true,
	"env":     true, // `env python3 ...` edge case
	"uv":      true, // `uv run script.py`
	"uvx":     true,
}

// skillArtifactCandidate picks the element of command[] that best represents
// "the thing the user built". Falls through to command[0] for native binaries.
func skillArtifactCandidate(command []string) string {
	if len(command) == 0 {
		return ""
	}
	head := filepath.Base(command[0])
	if wellKnownInterpreters[head] && len(command) > 1 {
		// Skip intermediate flags (anything starting with "-"), then take
		// the first non-flag token as the script path.
		for _, t := range command[1:] {
			if len(t) > 0 && t[0] == '-' {
				continue
			}
			return t
		}
	}
	return command[0]
}

func runList(args []string, env *Env) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	showAll := fs.Bool("all", false, "Also list stale registrations whose skill directory no longer exists on disk.")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: omac list [--all]")
		fs.PrintDefaults()
	}
	if code, ok := parseFlags(fs, args, env); !ok {
		return code
	}

	workdirReg, err := registry.Load(env.Workdir)
	if err != nil {
		fmt.Fprintln(env.Stderr, "omac list:", err)
		return ExitIOError
	}
	globalReg, err := registry.LoadGlobal()
	if err != nil {
		fmt.Fprintln(env.Stderr, "omac list:", err)
		return ExitIOError
	}
	// Track which names came from the workdir layer so we can label
	// scope and so the merged view honors "workdir wins".
	workdirNames := map[string]struct{}{}
	for _, e := range workdirReg.Registered {
		workdirNames[e.Name] = struct{}{}
	}
	reg := mergeRegistries(globalReg, workdirReg)
	if len(reg.Registered) == 0 {
		fmt.Fprintln(env.Stdout, "(no skills registered in this workdir or globally)")
		return ExitOK
	}

	tw := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSCOPE\tMOUNT\tSECRETS\tBINARY-PRESENT\tREGISTERED")

	// SkipBundleHash: the list reports whether a skill can be read, not
	// whether its files changed.
	resolver := skillstate.New(skillstate.Options{SkipBundleHash: true})
	shown := 0
	for _, e := range reg.Registered {
		scope := "global"
		if _, ok := workdirNames[e.Name]; ok {
			scope = "workdir"
		}
		absDir := skillDirOf(env.Workdir, e)
		armed, problems := resolver.Inspect(e, absDir)
		// A registration whose skill is deleted or cannot be read is not a
		// live skill: listing it was the source of "deleted the .opencode dir
		// but the skill still shows up". It is reported below instead.
		usable := !skillstate.Has(problems, skillstate.MetaBroken)
		if !usable && !*showAll {
			continue
		}

		var mount string
		binaryPresent := "?"
		if usable {
			sidecar := armed.Meta.Sidecar
			mount = sidecar.MountOrDefault(e.Name)
			if candidate := skillArtifactCandidate(sidecar.Command); candidate != "" {
				abs := candidate
				if !filepath.IsAbs(abs) {
					abs = filepath.Join(absDir, abs)
				}
				if _, err := os.Stat(abs); err == nil {
					binaryPresent = "yes"
				} else if _, err := exec.LookPath(candidate); err == nil {
					// Falls back to $PATH for tokens like bare "python3".
					binaryPresent = "yes (on $PATH)"
				} else {
					binaryPresent = "no"
				}
			}
		} else {
			mount = "(broken: omac.yaml cannot be used)"
			if gone, _ := skillFolderGone(absDir); gone {
				mount = "(stale: skill directory missing)"
			}
			binaryPresent = "no"
		}
		fmt.Fprintf(tw, "%s\t%s\t/%s/\t%d\t%s\t%s\n",
			e.Name, scope, mount, len(e.DeclaredSecretNames), binaryPresent,
			e.RegisteredAt.Format("2006-01-02 15:04"))
		shown++
	}
	tw.Flush()

	// The registrations left out above come from both registry layers, not
	// from the merged view: that view holds one copy per skill name and would
	// hide a deleted copy behind a live one.
	var stale, broken []unlistedSkill
	for _, layer := range []struct {
		reg    *registry.Registry
		scope  string
		global bool
	}{{workdirReg, "workdir", false}, {globalReg, "global", true}} {
		for _, e := range layer.reg.Registered {
			absDir := skillDirOf(env.Workdir, e)
			unlisted := unlistedSkill{copy: skillCopyOf(e, absDir, env.Workdir), scope: layer.scope}
			// deregister selects the registry layer with --global, wherever
			// the entry points.
			unlisted.copy.Global = layer.global
			if gone, _ := skillFolderGone(absDir); gone {
				stale = append(stale, unlisted)
				continue
			}
			_, problems := resolver.Inspect(e, absDir)
			if p := skillstate.First(problems, skillstate.MetaBroken); p != nil {
				unlisted.cause = p.Detail
				broken = append(broken, unlisted)
			}
		}
	}

	if shown == 0 && !*showAll {
		fmt.Fprintln(env.Stdout, "(no live skills; see below for the registrations left out)")
	}
	if len(stale) > 0 {
		fmt.Fprintf(env.Stderr, "\nomac list: %d stale registration(s) whose skill directory no longer exists:\n", len(stale))
		for _, s := range stale {
			fmt.Fprintf(env.Stderr, "  %s (%s, was %s) — remove with: %s\n",
				s.copy.Name, s.scope, s.copy.displayDir(), s.copy.deregisterCmd())
		}
		fmt.Fprintln(env.Stderr, "  or run `omac deregister --prune` to remove all stale registrations at once.")
	}
	if len(broken) > 0 {
		fmt.Fprintf(env.Stderr, "\nomac list: %d registration(s) not listed because their %s cannot be used:\n", len(broken), config.MetaFileName)
		for _, s := range broken {
			fmt.Fprintf(env.Stderr, "  %s (%s, %s) — %s\n", s.copy.Name, s.scope, s.copy.displayDir(), oneLine(s.cause))
			fmt.Fprintf(env.Stderr, "    fix the file, then run: %s\n", s.copy.registerCmd("--force"))
			fmt.Fprintf(env.Stderr, "    or remove with: %s\n", s.copy.deregisterCmd())
		}
	}
	return ExitOK
}

// unlistedSkill is a registration `omac list` leaves out of its table: the
// skill is deleted, or its omac.yaml cannot be used.
type unlistedSkill struct {
	copy  skillCopy
	scope string // "workdir" | "global"
	cause string // why omac.yaml cannot be used; "" for a deleted skill
}
