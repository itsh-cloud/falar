# falar command line output

The `falar` commands print human output, and lists and detail views print JSON with `--json`. Commands name sessions, links and devices by name, ID or ID prefix. `falar help` lists the commands, and `falar help COMMAND` shows a command's flags.

## Human output

- A list is a table with a header row. Columns are 2 spaces apart and padded by display width, so wide characters keep them aligned. A column with nothing in any row is left out. Cells are never cut short.
- A single thing, such as `falar status` or `falar link show`, is a block of aligned label and value lines.
- Notes that apply to a whole list are printed once, under it, never on every row.
- Text that comes from the relay or from another device is escaped before it is printed: control and format characters, line and paragraph separators, invalid UTF-8, and combining marks beyond two on one character are written as `\u{...}`.
- Output is styled (bold headers and IDs, colored states, markers such as `✓`, `!` and `✗`) only on a stream that is a terminal with at least 16 colors. `NO_COLOR` turns styling off; `CLICOLOR_FORCE` turns it on for a stream that is not a terminal. Without styling the text is the same, without the markers.

### Times

- Tables and blocks write a past time less than a day old relative to now (`just now`, `12 min ago`, `3 h ago`) and any other time in local time to the minute (`2026-12-04 10:00`). A time in the future, such as an expiry, is always written in full.
- `falar devices activity` counts per UTC day, and its column says so.
- The block that `falar devices activity DEVICE --entries` prints, and the entries `compare` lists, keep RFC 3339 times, since they are compared across devices.

### IDs

- Human output shows the first 8 characters of an ID: lowercase hex for sessions, links and accounts, lowercase base32 for devices. Where 8 characters do not tell the IDs of one listing apart, the listing shows more.
- `falar devices show` and `falar link show` give the full ID, and so do `falar login` on the joining device, `falar devices approve` and the list of devices waiting for approval, since approve needs the full ID or 16 or more characters of it.
- `falar devices revoke` shows the device's ID at the length that tells it apart from every other device of the account, with the time it was added, and lists the devices added through its enrollment keys, which stay active.
- A device's place in the device chain is its device list version, the seq of the chain link that made the change.

## Naming sessions, links and devices

`DEVICE`, `LINK` and `SESSION` take, in this order:

1. a full ID. An argument that has the form of a full ID is only ever taken as an ID, never as a name;
2. a name: a device's name, the label of a link that has not ended, or a session's name. Names match regardless of case, of combining marks, variation selectors and invisible fillers, and of the kind and number of spaces; names that differ only in these count as the same name;
3. a prefix of the ID, 4 or more characters long, that no other one shares. IDs are matched as given, in lowercase.

A device waiting for approval (`falar devices approve ID`) is named only by its full ID or a prefix of at least 16 characters, since its name is not authenticated yet. The ID binds the approval to the device you set up, so give the ID the new device printed. `falar devices rotations` and `falar devices activity` also take the full ID of a device no longer in the list.

When a name belongs to several, a prefix fits several IDs, a name fits one and the prefix another, or several entries have the same ID, the command picks none, lists them and exits 1:

```
falar: "c4b2" matches 2 devices:
  c4b2pq7a  desk
  c4b2x3mz  desk-old
Give more of the ID.
```

## Updating

`falar upgrade` installs the latest released version in the place of the running one, checked against the release's checksums (which find a broken download, not a forged release), then updates the plugins falar is set up in and restarts the daemon. It asks nothing, apart from the permission rules `falar setup` offers for Claude Code. If anything fails before the new program is in place, the old one stays. Where falar was installed by an administrator, run `falar upgrade` with those rights, then `falar setup` as yourself: only that updates your plugins and your daemon. `falar upgrade --check` only says which version runs and which is the latest; it exits 0 either way, and 1 when it could not look.

Agent sessions that are already running keep the tools of the old version until you restart them. A falar from `go install` or built from source does not replace itself: the command says how to update it.

`falar status` names a newer version once the daemon has seen one, which it looks for about once a day; `"update_check": false` in `config.json` (`~/.config/falar/` on Linux, `~/Library/Application Support/falar/` on macOS; create it if it is missing), followed by `falar setup`, switches that off.

## Plans

`falar plan` shows the account's plan, when it renews or ends, its limits with how much of them is used, and, on the Free plan, what Pro costs. An agent may run it.

`falar plan upgrade` buys Pro, paid monthly or, with `--yearly`, once a year. It writes the price and the address of the payment page to the controlling terminal and opens the page in your browser. Over SSH, without a display or without a browser it only shows the address, which you can open on any machine. Whoever has the address can use the page, so it never goes to standard output, a log or an agent. When the relay's terms have changed since you accepted them, the command asks for the terms first, as `falar login` does.

It then waits up to 15 minutes for the payment and says when the plan is active. A restart of the daemon or a lost connection does not end the wait. The plan applies on all machines as soon as the payment is through, also when you interrupted the command. If the plan is still not active after that time, the command exits 1: check your mail, or run `falar plan` later. Pro is sold in the countries listed at https://falar.dev/countries; a payment from another country is refunded, and a mail says so.

`falar plan manage` opens the customer page of a paid plan the same way: change the payment method, see invoices, switch between monthly and yearly, or cancel. A cancelled plan stays until the end of the time that is paid.

`falar withdraw` says before it asks what happens to a paid plan.

### Paused machines

When an account has more machines than its plan allows, as after Pro has ended, only as many as the limit allows keep working. The others are paused: they neither send nor receive, but nothing on them is deleted, and messages sent to them wait on the relay for up to 7 days. Without a choice of yours, the machines that joined first keep working.

- `falar plan` lists the paused machines and what you can do. On a paid plan it lists those that would be paused when the plan ends.
- `falar devices keep MACHINE...` chooses the machines that keep working, also in advance and from a paused machine. It shows what works and what is paused with your choice, and asks before it saves it. Machines you do not name fill the free places, those that joined first before the others. `falar devices keep --reset` removes the choice. The choice can be changed 5 times in 24 hours.
- `falar devices revoke DEVICE` removes a machine, and `falar plan upgrade` raises the limit.

A paused machine says so in `falar status` and to its agents, and refuses a new message at once. It works again by itself within about a minute after the pause has ended, and then sends the messages that already waited when it began, unless they are more than 7 days old. You can still end a link, revoke a device, buy a plan or withdraw from your contract.

A relay without plans answers `this relay has no plans`.

## Confirmations

The commands that change who can reach your sessions, end a session or withdraw the account ask on the controlling terminal and read the answer only there, never from standard input: `falar link invite`, `redeem`, `accept`, `scope` and `revoke`, `falar devices approve`, `revoke` and `keep`, `falar withdraw`, `falar sessions end` and `falar confirm`. Every yes or no question defaults to no.

All of them, `falar sessions allow-asking`, `falar plan upgrade` and `falar plan manage` refuse to run below a live agent session, in the terminal of one, or below Claude Code or Codex:

```
falar: only the user confirms this, in a terminal outside Codex, Claude Code and any other program an agent runs in; agents: do not try another way
```

Run the command in another terminal then. A terminal built into Codex or Claude Code counts as below it, so use one outside that program. For a session on a remote machine, connect to that machine from such a terminal, for example with `ssh`, as the user the session runs as. If that login is refused as well, see the note on hidden processes below. When several terminals are refused, a session may be registered from a process they share, such as an editor with built-in terminals or a tmux server: use a terminal outside that process, or quit the program the session runs in. `falar status` lists the live sessions with their directories.

`falar login --rejoin` without `--recover` is refused there too, and so is a `falar login` that asks for the terms, creates an account or has to show a new recovery string because a recovery was interrupted. Every other login is not, such as logging a device in again or joining an account whose terms are accepted.

On a machine that hides other users' processes, all of these are also refused in a login over SSH whose parent belongs to root, a `falar login` that asks for the terms included. A terminal inside tmux or screen, whose server has no such parent, is not refused: run the command there.

After `falar sessions end` the session's agent can no longer use falar: Claude Code and other programs until they are restarted, Codex in that conversation. As long as the agent's program runs, its shell stays refused.

Before a link is active, only the side that redeemed the invite sees its fingerprint: `falar link redeem` and `falar link show` write it to the controlling terminal, never to standard output. `falar link accept` asks for it, and takes it with dashes, spaces and case ignored, and with `I` and `L` read as `1` and `O` as `0`. An invite nobody has redeemed yet is shown the same way, by `falar link invite` and again by `falar link show`.

### Operations an agent prepared

An agent can prepare a link invite, redemption, acceptance, scope change or revocation, the approval or revocation of a device, and the withdrawal from your contract. Nothing happens until you confirm it. Claude Code shows a dialog for that where falar expects it to work, except for a withdrawal; the versions and conditions are in [the protocol](protocol.md), section 15.9. Everywhere else, and when you close the dialog of a link change without an answer, use the code the agent passes on:

```
falar confirm L-K7Q2
```

The command shows what the operation does, the directory and harness of the session that prepared it, and when. Names and labels an agent chose come after that, in quotes and marked as such. It then asks what the matching `falar link`, `falar devices` or `falar withdraw` command asks; Enter at the label takes the proposed one. For a scope change it shows what stays and what will change, for files and for wake, and one yes sets exactly that. Input typed before a question is dropped. The confirmation stops an agent that does not try to get around it; one with a shell can.

- A code is a letter, a dash and 4 letters or digits, in either case. An operation waits for 10 minutes and runs at most once.
- A no ends the operation, and the session cannot prepare another of its kind for 15 minutes. Interrupting the command leaves it waiting.
- For a device approval `falar confirm` first asks whether to start it. Compare the ID with the one the new device shows, and say no unless you just ran `falar login` there. After a yes it goes on like `falar devices approve`: the code to compare appears once the new device has answered. Any end but a yes then aborts it, an interruption too, and the new device has to run `falar login` again. Only when the relay did not take the request does the new device keep waiting, and you can approve it again.
- While an approval of a device is under way or waits for your answer, another one of the same device is refused.
- The dialog has room for three lines, so it shows what you decide on and names the code; `falar confirm` with that code shows all details, also while the dialog is open. An invite is never in a dialog: `falar link show LINK` shows it once it is created.
- A session can prepare 5 operations an hour; one you confirmed and that ran does not count. Device approvals and withdrawals are limited to one an hour each.
- When the session, its directory, the link, the device or the account changed since, the operation is dropped and has to be prepared again.
- `falar confirm` without a code lists the operations that wait. It writes everything to the controlling terminal, nothing to standard output, and has no `--json`.
- `falar sessions allow-asking SESSION` lets a session prepare operations again after you told it to stop asking, or within the 15 minutes after a no.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success, including `falar status` with alarms |
| 1 | an error, or a confirmation that was answered no |
| 2 | a usage error: the message, the command's synopsis and where to find its help go to standard error |
| 130 | interrupted |

## JSON

These commands take `--json`: `falar sessions`, `falar link list`, `falar link show`, `falar devices list`, `falar devices show`, `falar devices rotations`, `falar devices activity` (not with `--entries`), `falar status` and `falar plan`.

- Standard output holds one JSON object and nothing else, never styled. Warnings, such as a waiting-device list the relay could not give, go to standard error.
- Keys are lowercase snake case. Every key listed below is always present; one whose value is unknown or does not apply is `null`.
- IDs are given in full. Times are RFC 3339 in UTC, in keys that end in `_at`.
- Control and format characters inside strings are written as `\u` escapes, so the document is safe to print on a terminal.
- Later releases may add keys, so a script should ignore keys it does not know. Before version 1.0, a key can still be renamed or removed.

### `falar sessions [--all] --json`

| Key | Value |
|---|---|
| `sessions` | the sessions the human list shows, in its order, as objects below |
| `hidden_offline` | how many offline sessions were left out; 0 with `--all` |

Each session:

| Key | Value |
|---|---|
| `id` | the session ID |
| `name` | its name |
| `machine` | its device's name in the device chain |
| `device_id` | its device's ID |
| `this_device` | whether it runs on this device |
| `harness` | `claude-code`, `codex` or another harness name |
| `status` | `active`, `idle` or `offline` |
| `last_seen_at` | when the relay last heard from it; `null` from a daemon of an earlier release |

### `falar link list [--all] --json` and `falar link show LINK --json`

The list is `{"links": [...], "hidden_ended": N}`, with ended links left out and counted unless `--all` is given. `link show` prints one link object:

| Key | Value |
|---|---|
| `id` | the link ID |
| `label` | this side's label |
| `state` | `invited`, `redeeming`, `redeemed`, `active` or `ended` |
| `role` | `inviter` or `redeemer` |
| `session` | the name of the linked session on this device |
| `held_by` | the ID of the live session that holds it, or `null` |
| `fingerprint` | the fingerprint of an active link, else `null` |
| `files_in` | whether this side accepts files |
| `files_out` | whether the other side accepts files |
| `wake_enabled` | whether its messages wake the session when idle |
| `unread` | its messages still unread |
| `expires_at` | when a link that is not active yet expires, or `null` |
| `ended_reason` | why it ended, or `null` |

### `falar devices list --json`

| Key | Value |
|---|---|
| `devices` | the account's devices in chain order, as objects below |
| `recovery_key` | `id`, `kind` (`recovery`), `added_at` and `added_seq` of the recovery key, or `null` |
| `waiting` | the devices waiting for approval, each with `device_id` and `since_at`; `null` when the relay could not list them |

Each device, which `falar devices show DEVICE --json` also prints without `paused` (for the recovery key it prints the `recovery_key` object):

| Key | Value |
|---|---|
| `id` | the device ID |
| `kind` | `device` |
| `name` | its name |
| `this_device` | whether it is this device |
| `can_approve` | whether it may approve new devices; a device an enrollment key added may not |
| `added_at`, `added_seq` | when it was added, and at which device list version |
| `key_since_at` | when its current key was set |
| `rotations` | how many times its key was rotated |
| `last_heard_at`, `last_heard_seq` | the newest envelope from it, and the device list version it showed; `null` for this device and for one never heard from |
| `last_ack_at` | the newest acknowledgement from it, or `null` |
| `missing_revokes` | the device list versions of device removals it has not shown, an hour after they were made |
| `paused` | whether the plan pauses it; `null` when the relay did not say |

### `falar devices rotations DEVICE --json`

`{"device_id": ..., "this_device": ..., "rotations": [...]}`, each rotation with:

| Key | Value |
|---|---|
| `seq` | the device list version of the rotate link |
| `at` | its time |
| `link_hash`, `key_hash` | the full hashes of the link and of the new encryption key, in hex |
| `in_chain` | whether the device chain holds it |
| `signed_here` | for this device, whether this device signed it; `null` for other devices |

The human listing shows the first 32 hex digits of each link hash.

### `falar devices activity DEVICE --json`

| Key | Value |
|---|---|
| `device_id` | the device |
| `complete_from_at` | from when this device's records are complete |
| `as_of_at` | when the records were read |
| `days` | per UTC day: `day` (`YYYY-MM-DD`), `signed_to`, `accepted_from`, and `incomplete` for a day on or before `complete_from_at` |

### `falar plan --json`

| Key | Value |
|---|---|
| `plan` | `free`, `pro` or `business` |
| `state` | `active`, `past_due` (the last payment failed and is tried again) or `ending` (cancelled, in effect until `ends_at`) |
| `interval` | `month` or `year`, or `null` for a plan nobody pays for |
| `renews_at`, `ends_at` | when the plan renews or ends, each `null` when it does not apply |
| `managed` | whether the account has a customer page for `falar plan manage` |
| `limits` | `machines`, and in bytes `file_bytes`, `month_bytes` (uploads per UTC calendar month) and `stored_bytes` (files waiting at once) |
| `use` | `machines`, `month_bytes` and `stored_bytes` used |
| `offers` | what `falar plan upgrade` can buy now, each with `plan`, `interval`, `amount` (in the currency's smallest unit, VAT included), `currency` and `limits` |
| `paused` | the IDs of the machines paused now |
| `pauses` | on a paid plan, the IDs of those that would be paused if it ended now |
| `keep` | the IDs chosen with `falar devices keep` |
| `keep_max` | how many machines work on Free, or, on Free, under the account's own limit; `null` from a relay that pauses none |

### `falar status --json`

| Key | Value |
|---|---|
| `state` | `running`, `paused`, `not_set_up`, `token_refused` or `unknown` |
| `state_text` | the daemon's own description of its state |
| `cli_version`, `daemon_version` | the versions of this command and of the running daemon; `daemon_version` is `null` for a daemon too old to say |
| `latest_version` | the latest release when the daemon found one newer than itself, else `null` |
| `device` | `id` and `name` of this device |
| `account_id` | the account ID |
| `relay` | `connected`, and `transport` (`ws`, `sse` or `poll`) or `null` |
| `chain_seq` | this device's device list version |
| `unread` | unread messages of the local sessions |
| `open_links` | links that have not ended |
| `alarms` | each with `kind` (`genesis`, `fork`, `self`, `relay` or `claim`), `device_id` (for `claim`, else `null`) and `text`; any alarm pauses messages |
| `warnings` | each with `kind`, `subject`, `count`, `first_at`, `last_at` and `text` |
| `more_warnings` | stored warnings left out of `warnings` |
| `recovery_replacement_unsettled` | whether a new recovery string is not installed yet |
| `sessions` | each live session of this device with `id`, `name`, `harness`, `status`, `directory` (`null` while unknown), `hooks_seen_at` (`null` when never) and `wake_mode`: `inbox`, `codex_queue`, `paused`, `bypass` or `none` |

On a device that is not set up, `device`, `account_id`, `relay`, `chain_seq`, `unread` and `open_links` are `null`.
