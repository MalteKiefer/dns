# Personal DNS zones

DNS records for several personal domains, managed as code with
[DNSControl](https://docs.dnscontrol.org/) and deployed to
[deSEC](https://desec.io/) through GitHub Actions.

## Managed zones

| Zone | Purpose |
| --- | --- |
| `kiefer-networks.de` | Web (GitHub Pages), self-hosted services, mailbox.org mail |
| `debgen.org` | Web (GitHub Pages) and mailbox.org mail |
| `lighthouse-bayreuth.de` | Web and Microsoft 365 mail |
| `lighthouse-franken.de` | Web and Microsoft 365 mail |
| `lighthouse-kirche.de` | Web and Microsoft 365 mail |
| `lighthouse-kirchen.de` | Web and Microsoft 365 mail |
| `lighthouse-kronach.de` | Web and Microsoft 365 mail |
| `limdm.com` | Docs (GitHub Pages) and mailbox.org mail |
| `mailgermania.de` | SimpleLogin mail |
| `p37.nexus` | mailbox.org mail |
| `pinlo.me` | mailbox.org mail, apex to the self-hosted server, wildcard to NetBird |
| `slimrmm.io` | mailbox.org mail |
| `sshvault.app` | mailbox.org mail |

## How it works

- [`dnsconfig.js`](dnsconfig.js) — the single source of truth for every DNS
  record (web, mail, SPF/DKIM/DMARC, TXT verification). Shared record sets
  live in helpers at the top: `MAILBOX_ORG()`, `SIMPLELOGIN()`, `M365()`,
  `GITHUB_PAGES` and `LIGHTHOUSE_WEB`.
- [`creds.json`](creds.json) — provider configuration. It holds no secrets: the
  deSEC token is read at runtime from the `DESEC_TOKEN` environment variable.
- [`.github/workflows/dns.yml`](.github/workflows/dns.yml) — CI/CD pipeline.
- [`go.mod`](go.mod) / [`go.sum`](go.sum) — pin the `dnscontrol` version as a
  Go tool.
- [`.github/dependabot.yml`](.github/dependabot.yml) — weekly updates for the
  pinned actions and `dnscontrol`.

Any change to the config is validated and previewed automatically. Once merged
into `main`, the records are pushed to the live zone.

## Pipeline

A single `deploy` job runs on every trigger.

| Trigger | `dnscontrol check` | `dnscontrol preview` | `dnscontrol push` |
| --- | --- | --- | --- |
| Pull request | yes | yes | no |
| Push to `main` | yes | no | yes |
| Manual dispatch | yes | no | yes |

Pull requests run in no environment. Pushes and manual runs use the `production`
environment. Runs are serialized through the `dns-deploy` concurrency group.

`dnscontrol` is pinned in `go.mod` and installed with `go install tool`.
Actions are pinned to commit SHAs. Dependabot opens PRs for both, and those
PRs get the usual preview run.

## Lint

[`.github/workflows/lint.yml`](.github/workflows/lint.yml) runs on every pull
request and push to `main`, without access to the deSEC token:

- `actionlint`: workflow syntax, expressions and embedded shell (shellcheck)
- `zizmor`: security audit of the workflows and Dependabot config
- `dnsconfig`: `go mod verify`, `dnscontrol check` and a `dnscontrol fmt`
  check (run `go tool dnscontrol fmt` before committing)

## Setup

1. Create a deSEC API token.
2. Add it as a repository secret named `DESEC_TOKEN`.
3. Create a GitHub environment named `production` (used by pushes and manual runs).

## Local usage

```sh
export DESEC_TOKEN="your-token"

go tool dnscontrol check     # validate the configuration
go tool dnscontrol preview   # show the diff against the live zone
go tool dnscontrol push      # apply the changes
```
