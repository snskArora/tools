# haulpass-plugins

Run-time plugins for [haulpass](https://github.com/snskArora/haulpass). Each folder is one plugin: a Go `package main` that exports `func New() plugin.Plugin` and is built into a `.so`.

| Plugin | What it does |
|---|---|
| [jellyfin](jellyfin/README.md) | asks a Jellyfin server to rescan its libraries after a haul |

Planned: `mergerfs` (pool awareness) and `btrfs` (disk health).

## Build

Go loads a plugin only when it was built against the same haulpass source, with the same Go version and flags, as the haulpass that loads it. So `go.mod` here points at a haulpass checkout beside this repository (`replace ... => ../../haulpass`), and both are built from it:

```bash
cd ~/github/tools/haulpass-plugins
make                # tests, then builds ../../haulpass/haulpass and every plugin into ~/.local/lib/haulpass/
```

`make plugins` builds only the `.so` files, `make host` only haulpass. `HAULPASS=<path>` and `OUT=<folder>` change where haulpass is checked out and where the `.so` files go. It needs Go and a C compiler.

Rebuild the plugins when the code of haulpass's `plugin` package changes (any code change there, not only the interfaces), when the Go version changes, or when the build flags change. Changes elsewhere in haulpass do not need it. A stale `.so` is refused with "plugin was built with a different version of package ...".

Linux and macOS only. Run-time plugins run on the machine haulpass runs on, with your rights.
