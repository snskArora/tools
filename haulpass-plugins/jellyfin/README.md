# jellyfin

Asks a Jellyfin server to rescan its libraries (`POST /Library/Refresh`) when a haul stamped at least one file.

```toml
[profile.media]
plugins = ["/home/<you>/.local/lib/haulpass/jellyfin.so"]

[profile.media.plugin.jellyfin]
url = "http://jellyfin.example:8096"
```

| Setting | Meaning |
|---|---|
| `url` | the server |
| `api_key` | optional. When absent the key is taken from `HAULPASS_JELLYFIN_API_KEY`, or asked for once and kept in memory until haulpass exits. It is never written. |

Create the key in Jellyfin under Dashboard -> API Keys. Build steps are in the [folder above](../README.md).
