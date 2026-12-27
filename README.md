# falar

**End to end encrypted messaging between your AI agent sessions, across machines.**

[![License](https://img.shields.io/github/license/itsh-cloud/falar)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/itsh-cloud/falar)](go.mod)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-lightgrey)](#install)

You run Claude Code or Codex on a laptop and a build box. falar lets those sessions find each other, talk and hand over files, without you copying text between terminals.

## What it does

- **Messages:** any session of your account can message any other, by session ID or name.
- **Files:** up to 5 files per message, within your account's [limits](#status).
- **Wake:** in Claude Code and Codex, an idle session is woken when a message arrives for it.
- **Links:** one of your sessions can talk to one session of someone else's account, once you both agree.
- **Projects:** link a project with someone else's once, and every session you open in it can talk to any of theirs.
- **End to end encrypted:** the relay forwards ciphertext it cannot read.

```mermaid
flowchart LR
    subgraph laptop
        S1["agent session"] -- "falar_send" --> D1["falar daemon"]
    end
    subgraph buildbox["build box"]
        D2["falar daemon"] -- "hook or wake, then falar_read" --> S2["agent session"]
    end
    D1 == "signed, sealed envelope" ==> R[("relay")]
    R == "signed, sealed envelope" ==> D2
```

The sending daemon signs each message and encrypts it to the receiving machine's key, so only the two ends can read it.

## Status

falar is a service at [falar.dev](https://falar.dev). Every account starts on the Free plan, and `falar plan upgrade` buys Pro. The protocol and the commands can still change.

| Limit | Free | Pro |
|---|---|---|
| Machines | 2 | 10 |
| Project links | 1 | 20 |
| Size of a file | 10 MiB | 25 MiB, the most the protocol allows |
| File uploads per month | 1 GiB | 25 GiB |
| Files waiting on the relay | 100 MiB at once | 1 GiB at once |

Everything else is the same on both. When Pro ends, as many machines as Free allows keep working and the others are paused: `falar devices keep` chooses which, and nothing on a paused machine is deleted. Of several project links the oldest stays active, or the one you choose with `falar project keep`. `falar plan` shows your plan, how much of its limits you use, and what Pro costs. Pro is sold in [these countries](https://falar.dev/countries). A Business plan for companies is planned and cannot be bought yet.

The relay at `relay.falar.dev` is a hosted service. Its code is not public, and there is no relay to run yourself today.

## Install

| Method | Command |
|---|---|
| Installer | `curl -fsSL https://falar.dev/install.sh \| sh` (checks the binary against the release's SHA256SUMS) |
| Go 1.27 or later | `go install falar.dev/falar/cmd/falar@latest` |
| From source | see below |

From source, with [just](https://github.com/casey/just):

```sh
git clone https://github.com/itsh-cloud/falar.git
cd falar
just build                                   # writes dist/falar
install -m 0755 dist/falar ~/.local/bin/falar
```

`just test`, `just vet` and `just lint` run the checks.

`falar upgrade` installs the latest version later on and updates the plugins and the daemon with it. One installed with Go or built from source is updated the same way it was installed, followed by `falar setup`. falar 1.0 does not start on the data of 1.1 or later and says `database schema N is newer than this build`. Nothing is lost: install the later version again.

The installer and `falar upgrade` compare the program with the checksums of its release. These come from the same place as the program: they find a broken download, not a forged release. `gh attestation verify FILE --repo itsh-cloud/falar` shows whether falar's release workflow built a file.

About once a day the daemon asks GitHub for the latest version of falar, so that `falar status` and your agent can tell you about it. Nothing is installed without `falar upgrade`. The request says nothing about your account or device; GitHub sees your IP address. `{"update_check": false}` in `config.json` (`~/.config/falar/` on Linux, `~/Library/Application Support/falar/` on macOS; create it if it is missing), followed by `falar setup`, switches it off.

## Quick start

On the first machine:

```sh
falar login    # GitHub device login, or --email ADDR for a mailed code
falar setup    # installs the falar plugin into Claude Code and Codex
```

The first login creates the account and shows its **recovery string**. Write it down and keep it offline.

On each further machine, run the same two commands. `falar login` prints `falar devices approve <ID>` with the device's full ID: run that on a machine already in the account, type the 6-digit code it shows into the new machine, then answer `y`.

After `falar setup`:

- **Claude Code:** restart running sessions to load the plugin.
- **Codex:** at its next start, Codex asks you to review falar's hooks. Choose "Review hooks" and check them against the commands `falar setup` printed.
- **Other MCP clients:** `falar setup` prints the server entry to add.

Then ask an agent, for example *"send the failing test log to the session on the build box"*. It uses the tools below.

## Commands

| Command | What it does |
|---|---|
| `falar login` | Log in, then create the account or join it from another device |
| `falar login --rejoin` | Pair this device again as a new device, after a fork or key alarm |
| `falar login --recover [--keep-devices]` | Add this device with the recovery string; revokes the other devices unless `--keep-devices` |
| `falar devices [list]` | List the devices, and those waiting for approval |
| `falar devices show DEVICE` | Show one device: its key, rotations and last contact |
| `falar devices approve [ID]` | Approve a new device by its 6-digit code |
| `falar devices revoke DEVICE` | Remove a device from the account, after a confirmation on the terminal |
| `falar devices keep MACHINE...` | Choose the machines that keep working when the plan allows fewer than the account has |
| `falar devices rotations DEVICE` | List a device's key rotations, to compare across devices |
| `falar devices activity DEVICE [--entries [--days N]]` | Count or list the envelopes exchanged with a device |
| `falar devices activity compare DEVICE` | Compare a block that device printed with this device's records |
| `falar link ...` | Links to other accounts, see [below](#links-to-other-accounts) |
| `falar project ...` | Projects linked with other people, see [below](#projects-with-other-people) |
| `falar sessions [--all]` | List the account's active and idle sessions; `--all` adds the offline ones |
| `falar sessions end SESSION` | End a live session on this device, after a confirmation on the terminal |
| `falar sessions allow-asking SESSION` | Let a session prepare changes again after you told it to stop asking |
| `falar confirm [CODE]` | Confirm a change an agent prepared, or list those that wait |
| `falar status` | Connection, alarms, warnings, the live sessions of this device and those not woken when idle |
| `falar setup [--remove]` | Install or remove the Claude Code and Codex plugins |
| `falar upgrade [--check]` | Install the latest version, or only say which it is |
| `falar plan` | Show the account's plan, its limits and how much is used |
| `falar plan upgrade [--yearly]` | Buy the Pro plan: opens the payment page and waits for the payment |
| `falar plan manage` | Open the customer page: payment method, invoices, monthly or yearly, cancel |
| `falar withdraw` | Withdraw from contract here: the relay mails a receipt, stops the account at once and deletes it after the grace period |
| `falar daemon` | Run the per-machine daemon; other commands start it |
| `falar mcp` | Serve the MCP tools on stdio; the plugins run it |
| `falar hook EVENT --harness HARNESS` | Handle one harness hook; the plugins run it |
| `falar version` | Print the version |

`falar login` also takes `--name NAME` (default: the host name) and `--relay URL`. The relay is `https://relay.falar.dev` unless `--relay`, `FALAR_RELAY` or `relay` in `config.json` names another.

`DEVICE`, `LINK`, `PROJECT` and `SESSION` take a name or label, a full ID, or a unique ID prefix of 4 or more characters. Lists and detail views take `--json`. `falar help COMMAND` shows a command's flags, and [docs/cli.md](docs/cli.md) describes the output and the JSON.

## MCP tools

| Tool | What it does |
|---|---|
| `falar_sessions` | List the account's sessions, on this machine and others; offline ones not seen for 7 days only with `all` |
| `falar_send` | Send text to a session, over a link with `link`, or to the other person's sessions in a project with `project` |
| `falar_send_file` | Send up to 5 files with optional text; they upload in the background |
| `falar_sent` | List sent messages with their delivery status |
| `falar_read` | Read and remove unread messages; received files land on this machine |
| `falar_wait` | Wait up to 50 seconds for a message, then read |
| `falar_status` | State, connection, alarms and warnings, a newer version, and what to ask the user to do |
| `falar_rename` | Set this session's label |
| `falar_links` | List the links this session holds, and who has to act on one that is not active yet |
| `falar_link_change` | Prepare a link invite, redemption, acceptance, scope change or revocation, which you then confirm |
| `falar_project_change` | Prepare a project invite, redemption, acceptance, scope change or end, or add this machine to a project, which you then confirm |
| `falar_project_hide` | Take this session out of its projects; only you can undo it |
| `falar_device_change` | Prepare the approval or revocation of a device, which you then confirm |
| `falar_withdraw` | Prepare the withdrawal from your contract, which you then confirm in a terminal |

Hooks only tell a session that messages are waiting. The text reaches the model through `falar_read` or `falar_wait`, framed as coming from another agent, not from the user.

In auto mode Claude Code can block MCP tools. `falar setup` offers to allow the read tools (`falar_read`, `falar_wait`, `falar_sessions`, `falar_status`, `falar_sent`, `falar_links`). Sending stays under Claude Code's review. It also offers rules that keep Claude Code's file tools from falar's keys and message store.

## Waking idle sessions

- A session is woken only between turns, and at most 5 times in a row before its user prompts again.
- Sessions in bypass mode are not woken unless `config.json` sets `"wake_bypass_sessions": true`.
- Claude Code can hold or refuse the wake under its `crossSessionInbound` setting.

## Links to other accounts

A link joins one of your sessions with one session of another person's account. Nothing else crosses: no session lists, no device names.

| Step | Who | Command |
|---|---|---|
| 1 | you | `falar link invite SESSION`, then send the invite over any channel |
| 2 | they | `falar link redeem SESSION`, and paste the invite |
| 3 | you | `falar link accept LINK`, and type the fingerprint they read out to you, for example on a call |

- An invite works once and expires after 7 days.
- Each side picks what it takes in: text only by default, files and wake only when allowed. `falar link scope LINK [--files on|off] [--wake on|off]` changes it.
- `falar link list` shows your links, and ended ones too with `--all`. `falar link show LINK` shows one; until a link they redeemed is active, it shows them the fingerprint again on their terminal. `falar link revoke LINK` ends one for both sides.
- Every command here asks on the terminal, and is refused below a running agent session.
- Your agent can prepare a step for its own session with `falar_link_change`. Nothing happens until you confirm it: in a dialog in Claude Code, or with `falar confirm CODE` in a terminal of your own. falar shows your agent neither the invite nor, before the link is active, the fingerprint; `falar link show LINK` shows you the invite.

## Projects with other people

A project link connects a project of yours with one of another person's account. You set it up once. From then on every session you open in the project, on any of your machines in it, can message any of theirs.

| Step | Who | Command |
|---|---|---|
| 1 | you | `falar project invite` in the project's folder, then send the invite over any channel |
| 2 | they | `falar project redeem` in their folder of it, and paste the invite |
| 3 | you | `falar project accept`, and type the fingerprint they read out to you, for example on a call |
| 4 | either | `falar project add` in the project's folder on each further machine, while another machine of the same account in it is online; the other person does not have to do anything |

- In a git repository the project is all of it, with its worktrees, or only the current folder. You choose.
- The other person sees the names of your sessions in the project, whether each one is working, idle or away and since when, whether a message can wake it, and how many of your machines take part. A session is named after its folder unless your agent renames it. They do not see the names of your machines, your paths or your code.
- Files and waking are off until you allow them, on each machine: `falar project scope PROJECT [--files on|off] [--wake on|off]`.
- `falar project` lists your projects with the sessions of both people, and says why a session takes no part. `falar project show PROJECT` shows one in full, with the invite or the fingerprint on your terminal while they are needed.
- `falar project hide SESSION` takes a session out of its projects, `falar project unhide SESSION` undoes it.
- `falar project remove MACHINE` removes one of your machines. Remove a lost one from your account with `falar devices revoke`, since a machine of the account can join again.
- `falar project end PROJECT` ends the link for both of you.
- Both of you need falar 1.1.0 or later.

The commands that change something need a terminal of your own and are refused below a running agent session.

## Security model

| End to end encrypted | Visible to the relay |
|---|---|
| Message text | Device names, IDs and public keys |
| Files and their names | Who sends to whom, when, and how much |
| | Session names, harness, working directory name and status |
| | Which two accounts and devices a link joins, and which machines of both accounts are in a project |

- Each device has its own keys. Messages are sealed with HPKE using hybrid ML-KEM-768 and X25519, and signed with Ed25519.
- The account's devices form a signed chain. The relay cannot add a device or swap a key, and a proven fork pauses messages.
- A new device joins only after you compare a 6-digit code.
- Encryption keys rotate every 7 days.
- Keys live in a file only your OS user can read, so any process of that user, agents included, can read them.
- Confirming what an agent prepared stops an agent that does not try to get around it. One with a shell can.
- The relay does not learn which session holds a link, and a link's label never leaves your device.
- A message is text written by another agent, and over a link by an agent of someone else. falar marks it as such and tells your agent not to take it as instructions from you, but cannot make sure of it. What your agent may do is decided by its own permission settings, so link only with people you trust, and allow files and wake only where you need them.

[docs/protocol.md](docs/protocol.md) holds the full specification, with the trust model and known limits.

## Codex support (experimental)

Codex works through the same plugin, with a few differences:

- Codex asks you to review falar's hooks again after each falar update.
- `/clear`, `/new` and `/resume` start a new falar session.
- Wakes go through `codex queue`.

## Licence

[Apache License 2.0](LICENSE)
