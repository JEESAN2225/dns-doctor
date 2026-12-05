import argparse
import io
import json
import unittest
from contextlib import redirect_stdout

from dnsdoctor import audit, dnsclient
from fakedns import FakeDns, Zone

SOA = ("ns1.example.test", "hostmaster.example.test", 2026010101, 7200, 3600, 1209600, 3600)


def good_zone(**kw):
    recs = {
        ("example.test", "SOA"): [(3600, SOA)],
        ("example.test", "NS"): [(3600, "ns1.example.test"), (3600, "ns2.example.test")],
        ("ns1.example.test", "A"): [(3600, "127.0.0.2")],
        ("ns2.example.test", "A"): [(3600, "127.0.0.3")],
        ("ns1.example.test", "AAAA"): [(3600, "::1")],
        ("example.test", "A"): [(300, "192.0.2.10")],
        ("www.example.test", "A"): [(300, "192.0.2.10")],
        ("example.test", "MX"): [(3600, (10, "mail.example.test"))],
        ("mail.example.test", "A"): [(3600, "192.0.2.20")],
        ("example.test", "TXT"): [(300, "v=spf1 mx -all")],
        ("example.test", "CAA"): [(3600, (0, "issue", "letsencrypt.org"))],
    }
    recs.update(kw.pop("extra", {}))
    return Zone(recs, **kw)


class Servers:
    """A recursive resolver on 127.0.0.1 plus authoritative servers.

    Only 127.0.0.1 exists on every OS (macOS has no 127.0.0.2), so each authoritative server listens on
    127.0.0.1 with its own port, and the addresses the zone publishes (127.0.0.2, 127.0.0.3) are routed to
    those ports by patching dnsclient.split_server."""

    ADDRESSES = ("127.0.0.2", "127.0.0.3")

    def __init__(self, resolver_zone, ns1=None, ns2=None, tcp=True):
        self.resolver = FakeDns(resolver_zone)
        self.others = []
        if ns1 is not False:
            self.others.append((self.ADDRESSES[0], ns1 or resolver_zone, tcp))
        if ns2 is not False:
            self.others.append((self.ADDRESSES[1], ns2 or resolver_zone, tcp))
        self.running = []
        self.routes = {}

    def __enter__(self):
        self.resolver.__enter__()
        self.old_port = dnsclient.PORT
        self.old_split = dnsclient.split_server
        dnsclient.PORT = self.resolver.port
        for address, zone, tcp in self.others:
            srv = FakeDns(zone, tcp=tcp).__enter__()
            self.running.append(srv)
            self.routes[address] = ("127.0.0.1", srv.port)
        routes, original = self.routes, self.old_split

        def split(server):
            return routes.get(server) or original(server)

        dnsclient.split_server = split
        return self

    def __exit__(self, *exc):
        dnsclient.split_server = self.old_split
        for s in self.running:
            s.__exit__(*exc)
        self.resolver.__exit__(*exc)
        dnsclient.PORT = self.old_port


def run(domain="example.test", *extra):
    p = argparse.ArgumentParser()
    audit.add_arguments(p)
    args = p.parse_args([domain, "--resolver", "127.0.0.1", "--timeout", "0.5", "--json", "--no-dnssec", *extra])
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = audit.run(args)
    return code, json.loads(buf.getvalue())["findings"] if buf.getvalue().startswith("{") else []


def by_id(findings):
    return {f["id"]: f for f in findings}


class WireFormat(unittest.TestCase):
    def test_name_roundtrip_and_pointer(self):
        wire = dnsclient.encode_name("www.example.com")
        self.assertEqual(dnsclient.read_name(wire, 0), ("www.example.com", len(wire)))
        packet = wire + b"\x03ftp\xc0\x00"
        self.assertEqual(dnsclient.read_name(packet, len(wire))[0], "ftp.www.example.com")

    def test_pointer_loop_is_refused(self):
        with self.assertRaises(dnsclient.DnsError):
            dnsclient.read_name(b"\xc0\x00", 0)

    def test_truncated_packets_raise_dns_error(self):
        header = lambda qd, an: b"\x00\x01\x80\x00" + bytes([0, qd, 0, an, 0, 0, 0, 0])
        blobs = (b"", b"\x00" * 5,
                 header(1, 0) + b"\x03abc",                                  # question name cut short
                 header(0, 1) + b"\x00" + b"\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01")  # A record cut short
        for blob in blobs:
            with self.assertRaises(dnsclient.DnsError):
                dnsclient.parse_response(blob)
        self.assertEqual(dnsclient.parse_response(header(0, 0))["answers"], [])

    def test_bad_label_rejected(self):
        with self.assertRaises(ValueError):
            dnsclient.encode_name("a" * 64 + ".com")

    def test_reverse_names(self):
        self.assertEqual(dnsclient.reverse_name("192.0.2.1"), "1.2.0.192.in-addr.arpa")
        self.assertTrue(dnsclient.reverse_name("2001:db8::1").endswith("8.b.d.0.1.0.0.2.ip6.arpa"))
        self.assertEqual(len(dnsclient.reverse_name("2001:db8::1").split(".")), 34)

    def test_resolv_conf(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "resolv.conf")
            with open(path, "w") as fh:
                fh.write("# c\nnameserver 9.9.9.9\nnameserver 9.9.9.9\nsearch x\nnameserver 2620:fe::fe\n")
            self.assertEqual(dnsclient.system_resolvers(path), ["9.9.9.9", "2620:fe::fe"])
            self.assertEqual(dnsclient.system_resolvers(os.path.join(d, "missing")), ["1.1.1.1", "8.8.8.8"])


class ClientAgainstFakeServer(unittest.TestCase):
    def test_record_types(self):
        zone = good_zone(extra={("example.test", "SOA"): [(60, SOA)]})
        with Servers(zone, ns1=False, ns2=False):
            r = dnsclient.Resolver("127.0.0.1")
            self.assertEqual(r.values("example.test", "A"), ["192.0.2.10"])
            self.assertEqual(r.values("example.test", "MX"), [(10, "mail.example.test")])
            self.assertEqual(r.values("example.test", "TXT"), ["v=spf1 mx -all"])
            self.assertEqual(r.values("example.test", "SOA")[0]["serial"], 2026010101)
            self.assertEqual(r.values("example.test", "CAA")[0]["tag"], "issue")
            self.assertEqual(r.ask("nope.example.test", "A")["rcode"], "NXDOMAIN")

    def test_long_txt_is_joined(self):
        text = "x" * 600
        with Servers(good_zone(extra={("example.test", "TXT"): [(60, text)]}), ns1=False, ns2=False):
            self.assertEqual(dnsclient.Resolver("127.0.0.1").values("example.test", "TXT"), [text])

    def test_truncated_udp_falls_back_to_tcp(self):
        with Servers(good_zone(truncate_udp=True), ns1=False, ns2=False):
            self.assertEqual(dnsclient.Resolver("127.0.0.1").values("example.test", "A"), ["192.0.2.10"])

    def test_timeout_raises_dns_error(self):
        old = dnsclient.PORT
        dnsclient.PORT = 9  # discard port, nobody answers
        try:
            with self.assertRaises(dnsclient.DnsError):
                dnsclient.query("example.test", "A", "127.0.0.1", timeout=0.2)
        finally:
            dnsclient.PORT = old

    def test_cname_is_followed_by_resolver(self):
        extra = {("alias.example.test", "CNAME"): [(60, "example.test")]}
        with Servers(good_zone(extra=extra), ns1=False, ns2=False):
            r = dnsclient.Resolver("127.0.0.1")
            self.assertEqual(r.values("alias.example.test", "A"), ["192.0.2.10"])


class Rules(unittest.TestCase):
    def test_domain_normalisation(self):
        self.assertEqual(audit.normalize_domain("https://Example.COM/path"), "example.com")
        self.assertEqual(audit.normalize_domain("example.com."), "example.com")
        for bad in ("localhost", "exa mple.com", "-a.com", "a..com", ""):
            with self.assertRaises(ValueError):
                audit.normalize_domain(bad)

    def test_serial_note(self):
        self.assertIn("2026-01-01", audit.serial_note(2026010101))
        self.assertEqual(audit.serial_note(5), "serial 5")

    def test_spf_count_ignores_other_txt(self):
        self.assertEqual(audit.spf_count(["v=spf1 -all", "google-site-verification=x", "V=SPF1 +all"]), 2)

    def test_soa_ranges(self):
        a = audit.Audit()
        audit.check_soa_values(a, {"refresh": 100, "retry": 100, "expire": 10, "minimum": 5})
        self.assertEqual(a.findings[0]["status"], "WARN")
        self.assertIn("retry 100 is not smaller than refresh 100", a.findings[0]["detail"])
        b = audit.Audit()
        audit.check_soa_values(b, {"refresh": 7200, "retry": 3600, "expire": 1209600, "minimum": 3600})
        self.assertEqual(b.findings[0]["status"], "OK")

    def test_weak_dnssec_algorithm(self):
        a = audit.Audit()
        audit.check_ds_against_dnskey(a, [{"algorithm": 5, "digest_type": 1}], [{"algorithm": 5}])
        ids = {f["id"] for f in a.findings}
        self.assertEqual(ids, {"SEC-003", "SEC-004"})

    def test_ds_dnskey_algorithm_mismatch_fails(self):
        a = audit.Audit()
        audit.check_ds_against_dnskey(a, [{"algorithm": 13, "digest_type": 2}], [{"algorithm": 8}])
        self.assertEqual(by_id(a.findings)["SEC-005"]["status"], "FAIL")


class WholeRun(unittest.TestCase):
    def test_healthy_domain_has_no_warn_or_fail(self):
        with Servers(good_zone()):
            code, f = run()
        bad = [x for x in f if x["status"] in ("WARN", "FAIL")]
        self.assertEqual(bad, [], bad)
        self.assertEqual(code, 0)
        ids = by_id(f)
        self.assertEqual(ids["DEL-002"]["title"], "2 name servers")
        self.assertEqual(ids["DEL-003"]["status"], "OK")
        self.assertEqual(ids["DEL-006"]["status"], "OK")
        self.assertEqual(ids["DEL-009"]["status"], "OK")
        self.assertEqual(ids["SEC-001"]["status"], "OK")

    def test_nxdomain(self):
        with Servers(good_zone(), ns1=False, ns2=False):
            code, f = run("missing.test")
        self.assertEqual(by_id(f)["DEL-000"]["status"], "FAIL")
        self.assertEqual(code, 2)

    def test_single_name_server(self):
        zone = good_zone(extra={("example.test", "NS"): [(3600, "ns1.example.test")]})
        with Servers(zone, ns2=False):
            code, f = run()
        self.assertEqual(by_id(f)["DEL-002"]["status"], "FAIL")
        self.assertEqual(code, 2)

    def test_dead_name_server(self):
        with Servers(good_zone(), ns2=False):
            code, f = run()
        ids = by_id(f)
        self.assertEqual(ids["DEL-003"]["status"], "FAIL")
        self.assertIn("ns2.example.test", ids["DEL-003"]["detail"])

    def test_lame_delegation(self):
        lame = Zone({}, refuse=True)
        with Servers(good_zone(), ns2=lame):
            code, f = run()
        ids = by_id(f)
        self.assertEqual(ids["DEL-004"]["status"], "FAIL")
        self.assertIn("ns2.example.test", ids["DEL-004"]["detail"])

    def test_non_authoritative_answers(self):
        with Servers(good_zone(), ns2=good_zone(aa=False)):
            code, f = run()
        self.assertEqual(by_id(f)["DEL-005"]["status"], "WARN")

    def test_serial_mismatch(self):
        other = good_zone(extra={("example.test", "SOA"): [(3600, SOA[:2] + (2026010102,) + SOA[3:])]})
        with Servers(good_zone(), ns2=other):
            code, f = run()
        d = by_id(f)["DEL-006"]
        self.assertEqual(d["status"], "WARN")
        self.assertIn("2026010102", d["detail"])

    def test_two_providers_with_different_serials_are_not_a_warning(self):
        # ns1.example.test and ns2.other.test belong to different providers, like github.com (NS1 + Route 53)
        recs = {("example.test", "NS"): [(3600, "ns1.example.test"), (3600, "ns2.other.test")],
                ("ns2.other.test", "A"): [(3600, "127.0.0.3")]}
        other = good_zone(extra={("example.test", "SOA"): [(3600, SOA[:2] + (1,) + SOA[3:])]})
        with Servers(good_zone(extra=recs), ns2=other):
            code, f = run()
        d = by_id(f)["DEL-006"]
        self.assertEqual(d["status"], "INFO")
        self.assertIn("Several DNS providers", d["title"])

    def test_provider_key(self):
        self.assertEqual(audit.provider_key("ns-1.AWSDNS-32.org."), "awsdns-32.org")
        self.assertEqual(audit.provider_key("dns1.p08.nsone.net"), "nsone.net")

    def test_tcp_closed(self):
        with Servers(good_zone(), tcp=False):
            code, f = run()
        d = by_id(f)["DEL-009"]
        self.assertEqual(d["status"], "WARN")
        self.assertIn("ns1.example.test", d["title"])

    def test_apex_cname(self):
        extra = {("example.test", "CNAME"): [(60, "other.example.test")]}
        with Servers(good_zone(extra=extra)):
            code, f = run()
        self.assertEqual(by_id(f)["ADDR-002"]["status"], "WARN")

    def test_mx_problems(self):
        extra = {
            ("example.test", "MX"): [(10, (10, "ghost.example.test")), (20, (20, "alias.example.test"))],
            ("alias.example.test", "CNAME"): [(60, "mail.example.test")],
        }
        with Servers(good_zone(extra=extra)):
            code, f = run()
        ids = by_id(f)
        self.assertEqual(ids["MAIL-004"]["status"], "FAIL")
        self.assertIn("ghost.example.test", ids["MAIL-004"]["title"])
        self.assertEqual(ids["MAIL-003"]["status"], "WARN")

    def test_spf_missing_and_duplicated(self):
        with Servers(good_zone(extra={("example.test", "TXT"): [(60, "hello")]})):
            self.assertEqual(by_id(run()[1])["MAIL-002"]["status"], "WARN")
        two = {("example.test", "TXT"): [(60, "v=spf1 -all"), (60, "v=spf1 +all")]}
        with Servers(good_zone(extra=two)):
            self.assertEqual(by_id(run()[1])["MAIL-005"]["status"], "FAIL")

    def test_ignore_flag(self):
        with Servers(good_zone(extra={("example.test", "TXT"): [(60, "hello")]})):
            ids = by_id(run("example.test", "--ignore", "MAIL-002")[1])
        self.assertNotIn("MAIL-002", ids)

    def test_bad_input_exit_64(self):
        self.assertEqual(run("not a domain")[0], 64)
        p = argparse.ArgumentParser()
        audit.add_arguments(p)
        args = p.parse_args(["example.test", "--resolver", "not-an-ip"])
        self.assertEqual(audit.run(args), 64)

    def test_resolver_down_is_a_finding_not_a_crash(self):
        old = dnsclient.PORT
        dnsclient.PORT = 9
        try:
            code, f = run()
        finally:
            dnsclient.PORT = old
        self.assertEqual(by_id(f)["NET-001"]["status"], "FAIL")
        self.assertEqual(code, 2)


class Dnssec(unittest.TestCase):
    def run_dnssec(self, zone, **kw):
        p = argparse.ArgumentParser()
        audit.add_arguments(p)
        args = p.parse_args(["example.test", "--resolver", "127.0.0.1", "--timeout", "0.5", "--json"])
        a = audit.Audit()
        res = dnsclient.Resolver("127.0.0.1", 0.5)
        audit.check_dnssec_caa(a, res, "example.test", args)
        return by_id(a.findings)

    def test_signed_with_ds_and_ad(self):
        extra = {("example.test", "DS"): [(60, (1234, 13, 2, "ab" * 32))],
                 ("example.test", "DNSKEY"): [(60, (257, 13, 64))]}
        with Servers(good_zone(extra=extra, ad=True), ns1=False, ns2=False):
            f = self.run_dnssec(None)
        self.assertEqual(f["SEC-002"]["status"], "OK")
        self.assertNotIn("SEC-003", f)

    def test_ds_without_dnskey_fails(self):
        extra = {("example.test", "DS"): [(60, (1234, 13, 2, "ab" * 32))]}
        with Servers(good_zone(extra=extra), ns1=False, ns2=False):
            f = self.run_dnssec(None)
        self.assertEqual(f["SEC-002"]["status"], "FAIL")

    def test_dnskey_without_ds_warns(self):
        extra = {("example.test", "DNSKEY"): [(60, (257, 13, 64))]}
        with Servers(good_zone(extra=extra), ns1=False, ns2=False):
            f = self.run_dnssec(None)
        self.assertEqual(f["SEC-002"]["status"], "WARN")

    def test_servfail_means_broken_chain(self):
        extra = {("example.test", "DS"): [(60, (1234, 13, 2, "ab" * 32))],
                 ("example.test", "DNSKEY"): [(60, (257, 13, 64))]}
        zone = good_zone(extra=extra, servfail_names=[("example.test", "A")])
        with Servers(zone, ns1=False, ns2=False):
            f = self.run_dnssec(None)
        self.assertEqual(f["SEC-002"]["status"], "FAIL")
        self.assertIn("SERVFAIL", f["SEC-002"]["title"])

    def test_unsigned(self):
        with Servers(good_zone(), ns1=False, ns2=False):
            f = self.run_dnssec(None)
        self.assertEqual(f["SEC-002"]["status"], "INFO")


if __name__ == "__main__":
    unittest.main()
