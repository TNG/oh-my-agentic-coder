// Package ciguard holds security regression tests for omac's own CI
// workflows and release scripts. They run in the default go test ./...
//
// Unlike the rest of the security suite, these properties are about YAML
// and shell text, not Go code: a workflow's `run:` block is shell that
// nothing in the normal edit loop parses, so an injection there is
// invisible to `go vet`/`go build`.
package ciguard
