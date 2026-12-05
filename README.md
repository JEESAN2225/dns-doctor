# dns-doctor

DNS health check for a **domain**. It asks the domain's own name servers directly, not just your resolver, and reports broken delegation, out-of-sync servers, bad SOA timers, closed TCP 53, mail record mistakes, CAA and DNSSEC state.

![Tests](https://github.com/JEESAN2225/dns-doctor/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-16A34A)
![License](https://img.shields.io/badge/License-MIT-16A34A)

- **Read-only.** It only sends DNS queries, the same ones any resolver sends.
- **No dependencies.** It speaks DNS itself over UDP with TCP fallback, so it runs where `dig` is not installed.
- **Built for scripts.** Text, JSON or HTML output, `--quiet`, `--ignore`, and an exit code you can alert on.

## Install

```bash
pip install git+https://github.com/JEESAN2225/dns-doctor.git
dns-doctor --help
```

Or run it from a clone without installing:

```bash
git clone https://github.com/JEESAN2225/dns-doctor.git && cd dns-doctor
PYTHONPATH=src python3 -m dnsdoctor --help
```

## Use

```bash
dns-doctor example.com
dns-doctor example.com --resolver 9.9.9.9
dns-doctor example.com --quiet --json     # for monitoring
```

## Example

Real output for a domain behind Cloudflare (domain, name servers and addresses replaced):

```text
$ dns-doctor example.com --resolver 1.1.1.1
dns-doctor 1.0.0  example.com  2026-12-05 12:00:00

Delegation
  OK   [DEL-002] 2 name servers
       ns1.example-dns.net, ns2.example-dns.net
  OK   [DEL-003] Every name server answers authoritatively
  OK   [DEL-006] All name servers carry the same zone version
       serial 2421903946
  INFO [DEL-007] All name server IPv4 addresses share one /16 network (198.51.x.x)
       A single network outage could take all of them down. Anycast providers such as Cloudflare look like this by design.
       fix: If you run the servers yourself, put one in a different network.
  OK   [DEL-009] Name servers answer over TCP as well as UDP
SOA
  INFO [SOA-001] Primary name server ns1.example-dns.net, contact dns@example-dns.net
       serial 2421903946
  OK   [SOA-002] SOA timers are in the recommended ranges
       refresh 10000, retry 2400, expire 604800, minimum 1800
Addresses
  OK   [ADDR-001] example.com resolves
       203.0.113.13, 203.0.113.14, 2001:db8::1, 2001:db8::1
Mail records
  INFO [MAIL-001] No MX records
       Mail for this domain would fall back to its A record.
  INFO [MAIL-002] No SPF record on a domain that sends no mail
       fix: Publish "v=spf1 -all" so nobody can spoof it. Use mail-guard for the full mail check.
DNSSEC and CAA
  INFO [SEC-001] No CAA record
       Any certificate authority may issue for this domain.
       fix: Publish e.g. 0 issue "letsencrypt.org" to limit it to the CA you use.
  INFO [SEC-002] DNSSEC is not enabled
       Answers can be forged by anyone on the path to a resolver.
       fix: Enable DNSSEC at your DNS provider and publish the DS record at your registrar.

6 ok, 6 info, 0 warnings, 0 failures  (0.1s)
```

The `DEL-007` line is `INFO` on purpose: anycast providers such as Cloudflare put all their name servers in one network by design.

## Options

| Option | Meaning |
|---|---|
| `DOMAIN` | domain to check. A URL or `user@domain` is reduced to the domain |
| `--resolver IP` | recursive resolver to use (default: first one in `/etc/resolv.conf`) |
| `--timeout SEC` | per-query timeout (default 3) |
| `--no-dnssec` | skip the DNSSEC checks |
| Option | Meaning |
|---|---|
| `--json` | print the report as JSON |
| `--html FILE` | also write a standalone HTML report |
| `--quiet` | show only warnings and failures |
| `--ignore IDS` | hide findings by id, for example `--ignore SPF-004,DKIM-001` |
| `--color auto\|always\|never` | colour in text output |

### Exit code

| Code | Meaning |
|---|---|
| 0 | no warnings or failures |
| 1 | one or more warnings |
| 2 | one or more failures |
| 64 | bad command line |

## What it checks

Every finding has a stable id, shown in brackets, so you can `--ignore` it.

- **Delegation** (`DEL`): no NS records, a single name server, name servers that do not answer, lame delegation (the server does not know the zone), answers without the authoritative flag, name servers of one provider that disagree on the zone version, all servers in one /16, no IPv6 name server, TCP port 53 closed.
- **SOA** (`SOA`): primary server and contact, and refresh, retry, expire and negative-cache values against the RIPE-203 ranges.
- **Addresses** (`ADDR`, `TTL`): no A/AAAA at the apex, CNAME at the apex, missing `www`, very short or very long TTLs.
- **Mail records** (`MAIL`): no MX, MX that does not resolve or is a CNAME, missing or duplicated SPF. For the full mail check use [mail-guard](https://github.com/JEESAN2225/mail-guard).
- **DNSSEC and CAA** (`SEC`): CAA present, DS without DNSKEY, DNSKEY without DS, SERVFAIL from a broken chain, weak algorithms (RSASHA1, DSA), SHA-1-only DS digest, DS that matches no key.

## What it does not do

- It does not verify DNSSEC signatures itself. It reads the `AD` flag from your resolver, so use a validating one (`--resolver 1.1.1.1`) for that check.
- Zone versions are only compared between name servers of the same provider. Different providers (for example NS1 plus Route 53) number their zones independently, so it reports `INFO` instead.
- It cannot see records that only exist for some clients (split-horizon, geo DNS).
- A clean report means these checks passed, not that every record is the one you meant.

## Tested how

`python -m unittest discover -s tests` starts scriptable fake DNS servers on `127.0.0.1` (UDP and TCP, with flags such as lame, non-authoritative, truncated and SERVFAIL) and runs the whole tool against them: a healthy zone gives no warnings, and each fault gives its exact finding id. It was also run for real against live domains. A false warning that appeared on `github.com` (two providers with different serial numbers) is now a regression test.

## Related tools

Same author, same output format and exit codes:
[mail-guard](https://github.com/JEESAN2225/mail-guard) (SPF, DKIM, DMARC, MTA-STS),
[cert-watch](https://github.com/JEESAN2225/cert-watch) (TLS certificate expiry and quality),
[website-guard](https://github.com/JEESAN2225/website-guard) (live website security audit),
[cpanel-guard](https://github.com/JEESAN2225/cpanel-guard) (one cPanel account),
[whm-guard](https://github.com/JEESAN2225/whm-guard) (cPanel/WHM server),
[proxmox-guard](https://github.com/JEESAN2225/proxmox-guard) (Proxmox VE node).

## License

MIT
