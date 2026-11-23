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
