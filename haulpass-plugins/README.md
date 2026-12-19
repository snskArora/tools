# haulpass-plugins

Plugins for [haulpass](https://github.com/snskArora/haulpass). Each folder is one plugin: a small program that haulpass starts and talks to over its plugin protocol.

| Plugin | What it does |
|---|---|
| [jellyfin](jellyfin/README.md) | asks a Jellyfin server to rescan its libraries after a haul |

Planned: `mergerfs` (pool awareness) and `btrfs` (disk health).

## Build

```bash
cd ~/github/tools/haulpass-plugins
make                # tests, then builds every plugin into ~/.local/lib/haulpass/
```

`make plugins` builds without the tests. `OUT=<folder>` changes where the programs go. It needs Go and nothing else.

A built plugin works with any haulpass that speaks the same plugin protocol version: the release binaries and your own builds alike. It does not have to be rebuilt when haulpass or Go changes. `haulpass plugin check ~/.local/lib/haulpass/jellyfin` shows what a plugin says about itself.

The plugins here are written in Go and use haulpass's `plugin` package (`plugin.Serve`), so `go.mod` points at a haulpass checkout beside this repository (`replace ... => ../../haulpass`). That is a build-time need only.

Plugins run on the machine haulpass runs on, with your rights.
