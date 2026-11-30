# Security policy

## How to report

Report a vulnerability privately, in either of these ways:

- GitHub private vulnerability reporting: https://github.com/itsh-cloud/falar/security/advisories/new
- Email to security@falar.dev

Please do not open a public issue for a vulnerability.

## Scope

- this repository: the falar client, daemon and protocol packages;
- the protocol in [docs/protocol.md](docs/protocol.md);
- the relay at `relay.falar.dev`;
- the website at `falar.dev`.

Out of scope: any other itsh host, and any itsh customer.

## Not allowed

- testing against other people's accounts, sessions or data;
- denial of service, including load tests against the relay;
- automated login runs, such as scripted GitHub or email logins.

## Safe harbour

We will not take legal action against good-faith research that stays within this scope and these rules, and we will not ask anyone else to. If in doubt, ask at security@falar.dev before you test.

## Response

We acknowledge a report within 5 working days. We disclose in coordination with the reporter, 90 days after the report by default, or earlier once a fix is released.

## Supported versions

Only the latest release gets security fixes.
