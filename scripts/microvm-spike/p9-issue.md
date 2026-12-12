# Draft: issue for github.com/hugelgupf/p9

**Title:** Txattrwalk: clunking the xattr fid closes the original fid's File

**Version:** v0.5.1

In `txattrwalk.handle` (`p9/handlers.go`), when `GetXattr` or
`ListXattrs` succeeds, the new fid is created as

```go
newRef := &fidRef{server: cs.server, file: ref.file, ...}
cs.InsertFID(t.newFID, newRef)
```

so it shares the original fid's `File` but has its own reference count.
`Tclunk` on the new fid drops that count to zero, and `fidRef.DecRef`
calls `f.file.Close()`: the original fid's `File` is closed while the
original fid is still in use.

Linux's v9fs client with `cache=loose` lists extended attributes often
(`Txattrwalk` with an empty name, `Tread`, `Tclunk`), so directories it
keeps fids for start failing: walks from them return ENOTDIR or EBADF
from a `File` implementation that releases its descriptors in `Close`.

**Reproduction:** a server whose `File.ListXattrs` returns an empty list
and whose `Close` releases resources; client: `ListXattrs` on a directory
fid, then `Walk` from that fid.

**Possible fix:** do not call `Close` for an xattr fid's `File`, for
example by marking such refs and skipping `Close` in `DecRef`, or by
taking a reference on the original fid and releasing it instead.

We work around it by returning EOPNOTSUPP from `ListXattrs`.
