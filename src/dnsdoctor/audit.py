"""dns-doctor: read-only DNS health check for a domain.

Asks the domain's own name servers directly (not just your resolver) and reports lame or
inconsistent delegation, bad SOA timers, DNSSEC state, CAA, mail and address records.
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .dnsclient import DnsError, Resolver, build_query, exchange_tcp, qname
from .report import Audit, add_output_args, build_report, emit, short_list, split_list

A_DEL = "Delegation"
A_SOA = "SOA"
A_ADDR = "Addresses"
A_MAIL = "Mail records"
A_SEC = "DNSSEC and CAA"

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
WEAK_DNSSEC_ALGS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1"}
WEAK_DS_DIGESTS = {1: "SHA-1"}


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("domain", help="domain to check, for example example.com")
    p.add_argument("--resolver", metavar="IP", help="recursive resolver to use (default: first one in /etc/resolv.conf)")
    p.add_argument("--timeout", type=float, default=3.0, metavar="SEC", help="per-query timeout (default 3)")
    p.add_argument("--no-dnssec", action="store_true", help="skip the DNSSEC checks")
    add_output_args(p)


def normalize_domain(text: str) -> str:
    d = text.strip().lower().rstrip(".")
    if "://" in d:
        d = d.split("://", 1)[1].split("/", 1)[0]
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("not a domain name: " + text)
    if not DOMAIN_RE.match(d):
        raise ValueError("not a domain name: " + text)
    return d


# ---------------------------------------------------------------------------- pure rules

def provider_key(ns: str) -> str:
    """Name servers of one provider usually share their last two labels (ns1.x.net, ns2.x.net)."""
    return ".".join(ns.lower().rstrip(".").split(".")[-2:])


def check_soa_values(audit: Audit, soa: Dict[str, Any]) -> None:
    """RIPE-203 style ranges for the SOA timers."""
    refresh, retry, expire, minimum = soa["refresh"], soa["retry"], soa["expire"], soa["minimum"]
    problems = []
    if not 1200 <= refresh <= 86400:
        problems.append("refresh %d (want 1200-86400)" % refresh)
    if not 120 <= retry <= 7200:
        problems.append("retry %d (want 120-7200)" % retry)
    if not 604800 <= expire <= 3600000:
        problems.append("expire %d (want 604800-3600000)" % expire)
    if not 60 <= minimum <= 86400:
        problems.append("negative-cache TTL %d (want 60-86400)" % minimum)
    if retry >= refresh:
        problems.append("retry %d is not smaller than refresh %d" % (retry, refresh))
    if problems:
        audit.warn(A_SOA, "SOA-002", "SOA timers outside recommended ranges", "; ".join(problems),
                   "Typical values: refresh 7200, retry 3600, expire 1209600, minimum 3600. Ignore if your DNS provider manages them.")
    else:
        audit.ok(A_SOA, "SOA-002", "SOA timers are in the recommended ranges",
                 "refresh %d, retry %d, expire %d, minimum %d" % (refresh, retry, expire, minimum))


def serial_note(serial: int) -> str:
    s = str(serial)
    if len(s) == 10 and s[:4].isdigit() and 1990 <= int(s[:4]) <= 2100 and 1 <= int(s[4:6]) <= 12 and 1 <= int(s[6:8]) <= 31:
        return "date-style serial %s-%s-%s #%s" % (s[:4], s[4:6], s[6:8], s[8:])
    return "serial %d" % serial


def spf_count(texts: List[str]) -> int:
    return sum(1 for t in texts if t.lower().startswith("v=spf1"))


def ttl_findings(audit: Audit, records: Dict[str, List[Dict[str, Any]]]) -> None:
    low, high = [], []
    for label, recs in records.items():
        for r in recs:
            if r["ttl"] < 60:
                low.append("%s %ds" % (label, r["ttl"]))
            elif label in ("NS", "MX") and r["ttl"] > 172800:
                high.append("%s %ds" % (label, r["ttl"]))
    if low:
        audit.info(A_ADDR, "TTL-001", "Very short TTL on " + short_list(sorted(set(low)), 4),
                   "Under 60 seconds multiplies DNS load. Fine briefly during a migration.", "Raise it to 300 or more afterwards.")
    if high:
        audit.info(A_ADDR, "TTL-002", "Very long TTL on " + short_list(sorted(set(high)), 4),
                   "A change will take days to reach everyone.", "Lower it before a planned change.")


def check_ds_against_dnskey(audit: Audit, ds: List[Dict[str, Any]], dnskey: List[Dict[str, Any]]) -> None:
    algs = {d["algorithm"] for d in ds}
    key_algs = {k["algorithm"] for k in dnskey}
    weak = sorted(WEAK_DNSSEC_ALGS[a] for a in algs | key_algs if a in WEAK_DNSSEC_ALGS)
    if weak:
        audit.warn(A_SEC, "SEC-003", "DNSSEC uses a weak algorithm: " + ", ".join(weak),
                   fix="Roll the key to ECDSAP256SHA256 (13) or ED25519 (15).")
    if any(d["digest_type"] in WEAK_DS_DIGESTS for d in ds) and all(d["digest_type"] in WEAK_DS_DIGESTS for d in ds):
        audit.warn(A_SEC, "SEC-004", "The only DS record uses a SHA-1 digest", fix="Publish a SHA-256 (type 2) DS at your registrar.")
    if ds and dnskey and not (algs & key_algs):
        audit.fail(A_SEC, "SEC-005", "DS algorithm does not match any DNSKEY",
                   "DS uses %s, zone keys use %s." % (sorted(algs), sorted(key_algs)),
                   "Validating resolvers will treat the domain as broken. Fix the DS at the registrar.")


# ---------------------------------------------------------------------------- live checks

def check_delegation(audit: Audit, res: Resolver, domain: str) -> Tuple[List[str], Optional[Dict[str, Any]]]:
    ns_names = sorted({str(n).lower().rstrip(".") for n in res.values(domain, "NS")})
    if not ns_names:
        audit.fail(A_DEL, "DEL-001", "No NS records found for " + domain,
                   "The resolver returned nothing, so the domain is not delegated or the zone is empty.",
                   "Check the name servers set at your registrar and that the zone exists there.")
        return [], None
    if len(ns_names) < 2:
        audit.fail(A_DEL, "DEL-002", "Only one name server", ns_names[0],
                   "Add a second name server on a different network. One server is a single point of failure.")
    else:
        audit.ok(A_DEL, "DEL-002", "%d name servers" % len(ns_names), ", ".join(ns_names))

    soas: Dict[str, Dict[str, Any]] = {}
    unreachable, lame, no_aa, no_v6 = [], [], [], []
    nets: set = set()
    for ns in ns_names:
        v4 = [str(a) for a in res.values(ns, "A")]
        if not res.values(ns, "AAAA"):
            no_v6.append(ns)
        if not v4:
            unreachable.append("%s (no address)" % ns)
            continue
        nets.add(".".join(v4[0].split(".")[:2]))
        try:
            reply = res.ask(domain, "SOA", server=v4[0], rd=False)
        except DnsError:
            unreachable.append("%s (%s, no answer)" % (ns, v4[0]))
            continue
        recs = [r for r in reply["answers"] if r["type"] == "SOA"]
        if reply["rcode"] != "NOERROR" or not recs:
            lame.append("%s (%s)" % (ns, reply["rcode"] if reply["rcode"] != "NOERROR" else "no SOA"))
            continue
        if not reply["aa"]:
            no_aa.append(ns)
        soas[ns] = recs[0]["data"]
    if unreachable:
        audit.fail(A_DEL, "DEL-003", "%d name server(s) do not answer" % len(unreachable), short_list(unreachable, 4),
                   "Remove or repair them. Resolvers waste time on dead servers and some give up.")
    if lame:
        audit.fail(A_DEL, "DEL-004", "%d lame delegation(s): the server does not know the zone" % len(lame), short_list(lame, 4),
                   "Make sure every listed name server really serves this zone, or remove it from the registrar.")
    if no_aa:
        audit.warn(A_DEL, "DEL-005", "Answers without the authoritative flag from " + short_list(no_aa, 3),
                   "These servers answer from cache instead of owning the zone.", "Point NS records only at authoritative servers.")
    if not (unreachable or lame or no_aa) and soas:
        audit.ok(A_DEL, "DEL-003", "Every name server answers authoritatively")
    serials = {ns: s["serial"] for ns, s in soas.items()}
    groups: Dict[str, Dict[str, int]] = {}
    for ns, serial in serials.items():
        groups.setdefault(provider_key(ns), {})[ns] = serial
    split = {k: g for k, g in groups.items() if len(set(g.values())) > 1}
    if split:
        detail = "; ".join(", ".join("%s=%d" % kv for kv in sorted(g.items())) for g in split.values())
        audit.warn(A_DEL, "DEL-006", "Name servers of one provider disagree about the zone version", detail,
                   "A zone transfer is failing or still in progress. Check NOTIFY and AXFR between your servers.")
    elif len(groups) > 1 and len({v for g in groups.values() for v in g.values()}) > 1:
        audit.info(A_DEL, "DEL-006", "Several DNS providers are used, so zone versions are not comparable",
                   ", ".join(sorted(groups)),
                   "Make sure every provider has the same records. This tool cannot compare them by serial number.")
    elif serials:
        audit.ok(A_DEL, "DEL-006", "All name servers carry the same zone version", serial_note(next(iter(serials.values()))))
    if len(ns_names) >= 2 and len(nets) == 1:
        audit.info(A_DEL, "DEL-007", "All name server IPv4 addresses share one /16 network (%s.x.x)" % next(iter(nets)),
                   "A single network outage could take all of them down. Anycast providers such as Cloudflare look like this by design.",
                   "If you run the servers yourself, put one in a different network.")
    if no_v6 and len(no_v6) == len(ns_names):
        audit.info(A_DEL, "DEL-008", "No name server has an IPv6 address", fix="Add AAAA records for your name servers so IPv6-only networks can resolve you.")
    first = next(iter(soas.values()), None)
    return ns_names, first


def check_soa(audit: Audit, soa: Optional[Dict[str, Any]]) -> None:
    if not soa:
        return
    audit.info(A_SOA, "SOA-001", "Primary name server %s, contact %s" % (soa["mname"], soa["rname"].replace(".", "@", 1)),
               serial_note(soa["serial"]))
    check_soa_values(audit, soa)


def check_tcp(audit: Audit, res: Resolver, domain: str, ns_names: List[str]) -> None:
    bad = []
    for ns in ns_names:
        v4 = [str(a) for a in res.values(ns, "A")]
        if not v4:
            continue
        try:
            exchange_tcp(build_query(domain, "SOA", rd=False), v4[0], res.timeout)
        except (OSError, DnsError):
            bad.append(ns)
    if bad:
        audit.warn(A_DEL, "DEL-009", "TCP port 53 is closed on " + short_list(bad, 4),
                   "Large answers and DNSSEC need TCP. Some resolvers fail without it.", "Open TCP 53 as well as UDP 53 on the name servers.")
    elif ns_names:
        audit.ok(A_DEL, "DEL-009", "Name servers answer over TCP as well as UDP")


def check_addresses(audit: Audit, res: Resolver, domain: str) -> None:
    a = res.records(domain, "A")
    aaaa = res.records(domain, "AAAA")
    cname = [r for r in res.ask(domain, "CNAME")["answers"] if r["type"] == "CNAME"]
    if not a and not aaaa:
        audit.warn(A_ADDR, "ADDR-001", "%s has no A or AAAA record" % domain, fix="Add an A record if the bare domain should open a website.")
    else:
        audit.ok(A_ADDR, "ADDR-001", "%s resolves" % domain, ", ".join(str(r["data"]) for r in a + aaaa))
    if cname:
        audit.warn(A_ADDR, "ADDR-002", "The zone apex is a CNAME (%s)" % cname[0]["data"],
                   "A CNAME at the apex cannot coexist with the SOA, NS and MX records the zone needs.",
                   "Use A/AAAA records, or your provider's ALIAS/ANAME/CNAME-flattening feature.")
    www = res.ask("www." + domain, "A")
    if www["rcode"] == "NXDOMAIN" or not www["answers"]:
        audit.info(A_ADDR, "ADDR-003", "www.%s does not resolve" % domain, fix="Add a www record or a redirect if visitors type it.")
    ttl_findings(audit, {"A": a, "AAAA": aaaa, "NS": res.records(domain, "NS"), "MX": res.records(domain, "MX")})


def check_mail(audit: Audit, res: Resolver, domain: str) -> None:
    mx = sorted(res.values(domain, "MX"))
    txt = [str(t) for t in res.values(domain, "TXT")]
    spf = spf_count(txt)
    if not mx:
        audit.info(A_MAIL, "MAIL-001", "No MX records", "Mail for this domain would fall back to its A record.")
        if spf == 0:
            audit.info(A_MAIL, "MAIL-002", "No SPF record on a domain that sends no mail",
                       fix='Publish "v=spf1 -all" so nobody can spoof it. Use mail-guard for the full mail check.')
        return
    audit.ok(A_MAIL, "MAIL-001", "%d mail server(s)" % len(mx), ", ".join("%d %s" % (p, h) for p, h in mx))
    dead = []
    for pref, host in mx:
        if host in ("", "."):
            continue
        if not res.values(host, "A") and not res.values(host, "AAAA"):
            dead.append(host)
        elif any(r["type"] == "CNAME" for r in res.ask(host, "A")["answers"]):
            audit.warn(A_MAIL, "MAIL-003", "MX target %s is a CNAME" % host,
                       "RFC 2181 forbids it and some mail servers refuse to deliver.", "Point the MX at a host with an A record.")
    if dead:
        audit.fail(A_MAIL, "MAIL-004", "MX host(s) that do not resolve: " + short_list(dead, 4),
                   fix="Fix the MX target names. Mail to this domain will bounce or queue.")
    if spf == 0:
        audit.warn(A_MAIL, "MAIL-002", "No SPF record", fix="Publish an SPF TXT record. Run mail-guard for a full SPF/DKIM/DMARC review.")
    elif spf > 1:
        audit.fail(A_MAIL, "MAIL-005", "%d SPF records (only one is allowed)" % spf,
                   fix="Merge them into one record. Receivers treat several as a permanent error.")


def check_dnssec_caa(audit: Audit, res: Resolver, domain: str, args: argparse.Namespace) -> None:
    caa = res.records(domain, "CAA")
    if caa:
        tags = sorted({"%s %s" % (r["data"]["tag"], r["data"]["value"]) for r in caa})
        audit.ok(A_SEC, "SEC-001", "CAA limits who may issue certificates", "; ".join(tags))
    else:
        audit.info(A_SEC, "SEC-001", "No CAA record", "Any certificate authority may issue for this domain.",
                   'Publish e.g. 0 issue "letsencrypt.org" to limit it to the CA you use.')
    if args.no_dnssec:
        return
    ds = [r["data"] for r in res.ask(domain, "DS", dnssec=True)["answers"] if r["type"] == "DS"]
    keys = [r["data"] for r in res.ask(domain, "DNSKEY", dnssec=True)["answers"] if r["type"] == "DNSKEY"]
    if not ds and not keys:
        audit.info(A_SEC, "SEC-002", "DNSSEC is not enabled", "Answers can be forged by anyone on the path to a resolver.",
                   "Enable DNSSEC at your DNS provider and publish the DS record at your registrar.")
        return
    if keys and not ds:
        audit.warn(A_SEC, "SEC-002", "The zone is signed but there is no DS record at the parent",
                   "Without a DS the signatures are never validated.", "Publish the DS record at your registrar.")
        return
    if ds and not keys:
        audit.fail(A_SEC, "SEC-002", "A DS record exists but the zone publishes no DNSKEY",
                   "Validating resolvers will return SERVFAIL for this domain.",
                   "Re-sign the zone or remove the DS at your registrar.")
        return
    reply = res.ask(domain, "A", dnssec=True)
    if reply["rcode"] == "SERVFAIL":
        audit.fail(A_SEC, "SEC-002", "DNSSEC validation fails: the resolver returned SERVFAIL",
                   "A broken chain makes the domain unreachable for users behind validating resolvers.",
                   "Check the DS at the registrar against the zone's DNSKEY, and signature expiry.")
    elif reply["ad"]:
        audit.ok(A_SEC, "SEC-002", "DNSSEC is enabled and validates (AD flag set by the resolver)")
    else:
        audit.info(A_SEC, "SEC-002", "DNSSEC records exist, but this resolver did not confirm validation",
                   "Your resolver may not validate. Try --resolver 1.1.1.1.")
    check_ds_against_dnskey(audit, ds, keys)


def run(args: argparse.Namespace) -> int:
    started = time.time()
    audit = Audit(split_list(args.ignore))
    try:
        domain = normalize_domain(args.domain)
    except ValueError as e:
        sys.stderr.write("dns-doctor: %s\n" % e)
        return 64
    if args.resolver:
        try:
            ipaddress.ip_address(args.resolver.partition("#")[0])
        except ValueError:
            sys.stderr.write("dns-doctor: --resolver must be an IP address\n")
            return 64
    res = Resolver(args.resolver, args.timeout)
    try:
        reply = res.ask(domain, "SOA")
        if reply["rcode"] == "NXDOMAIN":
            audit.fail(A_DEL, "DEL-000", "%s does not exist (NXDOMAIN)" % domain,
                       "The parent zone has no delegation for it.", "Register the domain or fix the spelling.")
        else:
            ns_names, soa = check_delegation(audit, res, domain)
            if ns_names:
                check_tcp(audit, res, domain, ns_names)
            check_soa(audit, soa)
            check_addresses(audit, res, domain)
            check_mail(audit, res, domain)
            check_dnssec_caa(audit, res, domain, args)
    except DnsError as e:
        audit.fail(A_DEL, "NET-001", "DNS lookup failed", str(e),
                   "Check this machine's network and /etc/resolv.conf, or pass --resolver 1.1.1.1.")
    report = build_report("dns-doctor", __version__, audit, qname(domain), started)
    return emit(report, args)
