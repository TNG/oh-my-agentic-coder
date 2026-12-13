//go:build !darwin

package sandboxrun

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/TNG/oh-my-agentic-coder/internal/audit"
	"github.com/TNG/oh-my-agentic-coder/internal/netproxy"
	"github.com/TNG/oh-my-agentic-coder/internal/sandboxprofile"
)

var errMicroVMMacOSOnly = errors.New("the microvm runtime is only available on macOS; use the builtin runtime")

func checkMicroVMProfile(*sandboxprofile.Profile, bool) error { return errMicroVMMacOSOnly }

func runMicroVM(Options, *sandboxprofile.Profile, *Grants, []string, *netproxy.Server, audit.Auditor, func(string, ...any), io.Writer) (int, error) {
	return 1, errMicroVMMacOSOnly
}

// MicroVMDoctor reports that the microvm runtime is unavailable here.
func MicroVMDoctor(string) ([]string, bool) {
	return []string{"[fail] microvm runtime: " + errMicroVMMacOSOnly.Error()}, false
}

// SetupMicroVMImage reports that the microvm runtime is unavailable here.
func SetupMicroVMImage(context.Context, string, *http.Client, io.Writer) error {
	return errMicroVMMacOSOnly
}
