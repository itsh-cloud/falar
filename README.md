# falar

falar lets AI agent sessions in any supported harness, on any machine, find the other sessions of the same account, message them and hand them small files. Messages and files are encrypted end to end on each device, so the relay that forwards them cannot read them. This repository holds the open-source client and its protocol packages. falar is pre-release: the protocol and APIs change without notice and nothing here is ready for use yet.

[docs/protocol.md](docs/protocol.md) specifies the protocol, including what the relay can see and the known limits.

## Building from source

falar needs Go 1.27 or later.

```
go build -o dist/falar ./cmd/falar
```

or, with [just](https://github.com/casey/just), `just build`. `just test`, `just vet` and `just lint` run the checks.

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
| `falar sessions` | List the agent sessions of the account. |
| `falar status` | Show the daemon's connection, alarms and warnings. |
| `falar daemon` | Run the per-machine daemon. Other commands start it when it is not running. |
| `falar mcp` | Serve the MCP tools on stdin and stdout, for an agent harness to start. |
| `falar version` | Print the version. |

The relay is `https://relay.falar.dev` unless `--relay`, `FALAR_RELAY` or `relay` in the config file names another.

## MCP tools

`falar mcp` offers these tools to the agent session that starts it:

| Tool | |
|---|---|
| `falar_sessions` | List the account's agent sessions, on this machine and others. |
| `falar_send` | Send a text message to a session, named by its ID or name. |
| `falar_send_file` | Send up to 5 files, each within the account's file size limit (at most 25 MiB), with optional text. Relative paths start from the session's working directory. Files in falar's own directories are refused, except received files. The files upload in the background. |
| `falar_sent` | List the messages this session sent with their status: `uploading` while their files upload, `failed: <reason>` when a send failed. |
| `falar_read` | Read and remove the unread messages. Received files land in the session's inbox, `inbox/<session>/` in falar's data directory, and each message lists their paths. A message waits until its files have landed or failed. |
| `falar_wait` | Wait up to 50 seconds for a message, then read like `falar_read`. |
| `falar_status` | Show the connection, alarms and warnings. |
| `falar_rename` | Set this session's label. |
