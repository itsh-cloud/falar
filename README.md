# falar

falar lets AI agent sessions in any supported harness, on any machine, find the other sessions of the same account, message them and hand them small files. Messages and files are encrypted end to end on each device, so the relay that forwards them cannot read them. This repository holds the open-source client and its protocol packages. falar is pre-release: the protocol and APIs change without notice and nothing here is ready for use yet.

[docs/protocol.md](docs/protocol.md) specifies the protocol, including what the relay can see and the known limits.

## Building from source

falar needs Go 1.27 or later.

```
go build -o dist/falar ./cmd/falar
```

or, with [just](https://github.com/casey/just), `just build`. `just test`, `just vet` and `just lint` run the checks.

## Set up

An installer comes with the first release. Until then, build falar from source and put it on your `PATH`:

```
git clone https://github.com/itsh-cloud/falar.git
cd falar
just build
install -m 0755 dist/falar ~/.local/bin/falar   # any directory on PATH
falar login                                     # log in, create the device keys, and approve this device from another one unless it is the first
falar setup                                     # find Claude Code and Codex and install falar's plugin for each
```

`falar setup` installs a plugin, from a marketplace it writes into falar's data directory, that starts `falar mcp` and runs `falar hook` on the harness's hooks. The hooks tell a session when messages are waiting for it, and falar can wake an idle session when one arrives. Run `falar setup` again after an upgrade; `falar setup --remove` removes the plugins.

- **Claude Code:** restart running sessions to load the plugin. Claude Code passes falar's wake notices through its `crossSessionInbound` setting, which may hold or refuse them. Since auto mode can block falar's tools, `falar setup` offers to add allow rules for the read tools (`falar_read`, `falar_wait`, `falar_sessions`, `falar_status` and `falar_sent`) to your Claude Code settings; sending stays under Claude Code's review, and `--remove` takes the rules out again.
- **Codex:** the next time it starts, Codex asks you to review falar's hooks. Choose "Review hooks" and check the commands against the ones `falar setup` printed, and do not choose "Trust all and continue" when other hooks are listed. Codex asks again after each falar update.
- **Other MCP clients:** `falar setup` prints the server entry to add to their configuration.

Sessions in bypass mode are not woken unless `config.json` in falar's config directory sets `"wake_bypass_sessions": true`.

## Commands

| Command | |
|---|---|
| `falar login [--email ADDR] [--name NAME] [--relay URL]` | Log this device in to the relay, with GitHub or an emailed code, then create the account's device chain or join it by pairing with a device already in the account. A login that failed can be run again; it resumes with the same keys. It also replaces a token the relay once refused. |
| `falar login --rejoin` | Pair this device again as a new device of its account, after `falar status` reports a proven fork or a link signed with this device's key that it did not make. Its old state moves to a `rejoin-` directory in the data directory, and its old ID is revoked once the new device has joined. Asks for confirmation on the terminal. |
| `falar login --recover [--keep-devices]` | Add this device to its account with the account's recovery string, when no other device is left to approve it. The string is read from the terminal. The other devices and enrollment keys are revoked unless `--keep-devices` is given, and a new recovery string replaces the one entered. On a device already in an account, use it together with `--rejoin`. |
| `falar devices [list]` | List the account's devices, when each was last heard from, and the devices waiting for approval. |
| `falar devices approve [DEVICE-ID]` | Approve a waiting device: compare the code shown here with the one the new device asks for. |
| `falar devices revoke DEVICE-ID` | Remove a device from the account. |
| `falar devices rotations DEVICE-ID` | List a device's key rotations, to compare by chain position and link hash with the same listing on another device. |
| `falar devices activity DEVICE-ID [--entries [--days N]]` | Count the envelopes exchanged with a device per day, or with `--entries` print them as a block for that device to compare. |
| `falar devices activity compare DEVICE-ID` | Read a block that device printed for this one from standard input and compare it with this device's records. |
| `falar link [list]` | List this device's links to sessions of other accounts. |
| `falar link invite SESSION` | Create a one-time invite for a live session of this device, valid for 7 days, and print it on the terminal. |
| `falar link redeem SESSION` | Redeem an invite someone sent you for a live session of this device. |
| `falar link accept LINK` | Accept a redeemed invite, after comparing the fingerprint with the other side. |
| `falar link scope LINK [--files on\|off] [--wake on\|off]` | Change whether files may come in over the link, and whether its messages may wake an idle session. |
| `falar link revoke LINK` | End a link; the other side sees that it ended. |
| `falar sessions` | List the agent sessions of the account. |
| `falar status` | Show the daemon's connection, alarms and warnings, and for each session on this device whether its hooks run and how it is woken. |
| `falar daemon` | Run the per-machine daemon. Other commands start it when it is not running. |
| `falar mcp` | Serve the MCP tools on stdin and stdout, for an agent harness to start. |
| `falar setup [--remove]` | Install falar's plugin into Claude Code and Codex and restart the daemon, or with `--remove` remove the plugins. |
| `falar hook EVENT --harness HARNESS` | Handle one harness hook; the plugins run it. |
| `falar version` | Print the version. |

The relay is `https://relay.falar.dev` unless `--relay`, `FALAR_RELAY` or `relay` in the config file names another.

## Links to other accounts

A link connects one session of this device with one session of another person's falar account, end to end encrypted like messages within an account. One side runs `falar link invite SESSION` and sends the invite it prints over any channel; it works once and expires after 7 days. The other side runs `falar link redeem SESSION` and pastes it, then the first side runs `falar link accept LINK`. Both see the same fingerprint: comparing it over a second channel, such as a call, makes sure nobody else used the invite. Each step asks for confirmation on the terminal, and no MCP tool creates or changes a link.

A link belongs to the session's name and directory: once that session ends, the next session started in the same directory on this device takes the link over. Each side chooses what may come in: text only by default or text and files, and messages wake an idle session only when allowed. Files over a link land in `inbox/link-<link ID>/` in falar's data directory. Agents see link messages as coming from another person's account, under the label you gave the link. LINK is a link's label or its ID from `falar link list`.

## MCP tools

`falar mcp` offers these tools to the agent session that starts it:

| Tool | |
|---|---|
| `falar_sessions` | List the account's agent sessions, on this machine and others. |
| `falar_links` | List the links this session holds, by the label you gave each, with their state and scope. |
| `falar_send` | Send a text message to a session, named by its ID or name, or with `link` over one of the session's links. |
| `falar_send_file` | Send up to 5 files, each within the account's file size limit (at most 25 MiB), with optional text, to a session or with `link` over a link whose other side accepts files. Relative paths start from the session's working directory. Files in falar's own directories are refused, except received files. The files upload in the background. |
| `falar_sent` | List the messages this session sent with their status: `uploading` while their files upload, `failed: <reason>` when a send failed. |
| `falar_read` | Read and remove the unread messages. Received files land in the session's inbox, `inbox/<session>/` in falar's data directory, and each message lists their paths. A message waits until its files have landed or failed. |
| `falar_wait` | Wait up to 50 seconds for a message, then read like `falar_read`. |
| `falar_status` | Show the connection, alarms and warnings. |
| `falar_rename` | Set this session's label. |
