// Package fsserver serves host folders to a microVM guest over 9P2000.L.
//
// The guest is untrusted. Every lookup is resolved one name at a time
// with descriptor-relative calls that never follow a symlink on the
// host, so neither ".." nor a link nor a folder swapped for a link
// during a request can reach a path outside an export. Symlinks are
// handed to the guest unresolved and resolved there, where host paths
// outside the exports do not exist.
//
// The server is macOS-only for now; the package is empty elsewhere.
package fsserver
