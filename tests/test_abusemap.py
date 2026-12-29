"""Offline tests. Replies are shaped like the real services' answers."""
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import abusemap as a  # noqa: E402


def card(fn="", email=None, tel=None, etype=None):
    rows = [["version", {}, "text", "4.0"], ["fn", {}, "text", fn]]
    if tel:
        rows.append(["tel", {"type": "voice"}, "uri", "tel:" + tel])
    if email:
        rows.append(["email", {"type": etype} if etype else {}, "text", email])
    return ["vcard", rows]


def rdap_com(domain, related):
    return {"links": [{"rel": "related", "href": related}], "status": ["client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}],
            "entities": [{"roles": ["registrar"], "publicIds": [{"type": "IANA Registrar ID", "identifier": "1068"}],
                          "vcardArray": card("NameCheap, Inc."),
                          "entities": [{"roles": ["abuse"], "vcardArray": card("", "abuse@namecheap.com", "+1.6613102107")}]}]}


RDAP_UA = {"events": [{"eventAction": "registration", "eventDate": "2005-01-18T12:00:49+02:00"}], "status": [],
           "entities": [{"handle": "ua.imena", "roles": ["registrar"],
                         "vcardArray": card("Internet Invest LLC", "abuse@imena.ua", "+380442010102")},
                        {"roles": ["registrant"], "vcardArray": card("not published", "owner@shop.com.ua")}]}

WHOIS_COM = """   Domain Name: EVIL-LOGIN.COM
   Registrar WHOIS Server: whois.namecheap.com
   Creation Date: 2026-12-01T00:00:00Z
   Registrar: NameCheap, Inc.
   Registrar IANA ID: 1068
   Registrar Abuse Contact Email: abuse@namecheap.com
   Registrar Abuse Contact Phone: +1.6613102107
>>> Last update of whois database: 2026-12-29T13:50:34Z <<<
"""
WHOIS_UA = """% This is the Ukrainian Whois query server #I.
domain:           shop.com.ua
registrar:        ua.imena
created:          2005-01-18 12:00:49+02

% Registrar:
% ==========
registrar:        ua.imena
organization:     Internet Invest LLC
e-mail:           support@imena.ua
abuse-email:      abuse@imena.ua

% Registrant:
% ===========
e-mail:           owner@shop.com.ua
"""
NETS = {"104.16.1.1": (13335, "CLOUDFLARENET - Cloudflare, Inc., US", "Cloudflare, Inc.", "abuse@cloudflare.com"),
        "88.198.1.1": (24940, "HETZNER-AS, DE", "Hetzner Online GmbH", "abuse@hetzner.com"),
        "104.16.2.2": (13335, "CLOUDFLARENET - Cloudflare, Inc., US", "Evil Corp", "abuse@own-range.com"),
        "88.198.2.2": (64500, "EVIL-AS, US", "Evil Corp", "abuse@self-hosted.com"),
        "156.154.1.1": (12008, "ULTRADNS, US", "Example DNS Ltd", "abuse@example-dns.net")}
DNS = {("evil-login.com", "A"): ["104.16.1.1"], ("evil-login.com", "NS"): ["kate.ns.cloudflare.com."],
       ("kate.ns.cloudflare.com", "A"): ["104.16.1.1"], ("mail.evil-login.com", "A"): ["88.198.1.1"],
       ("shop.com.ua", "A"): ["88.198.1.1"], ("shop.com.ua", "NS"): ["ns1.example-dns.net."],
       ("ns1.example-dns.net", "A"): ["156.154.1.1"], ("bank.pages.dev", "A"): ["104.16.1.1"],
       ("own-range.com", "A"): ["104.16.2.2"], ("self-hosted.com", "A"): ["88.198.2.2"],
       ("iana.org", "A"): ["192.0.43.8"]}
MX = {"namecheap.com", "cloudflare.com", "hetzner.com", "imena.ua", "example-dns.net", "own-range.com", "self-hosted.com"}
PSL = "// ===BEGIN ICANN DOMAINS===\ncom\nua\ncom.ua\ndev\nnet\nuk\nco.uk\n*.ck\n!www.ck\n// ===END===\n" \
      + "".join("tld%04d\n" % i for i in range(1100)) + "// ===BEGIN PRIVATE DOMAINS===\npages.dev\n"
PAGE = "<html><title>Sign in <script>alert(1)</script></title><form><input name=p type='password'></form>"


def fake_http(url, **kw):
    u = urllib.parse.urlsplit(url)
    q = dict(urllib.parse.parse_qsl(u.query))

    def js(o):
        return 200, url, {}, json.dumps(o).encode()

    def nf():
        raise urllib.error.HTTPError(url, 404, "nf", {}, io.BytesIO())
    h = u.hostname
    if h == "publicsuffix.org":
        return 200, url, {}, PSL.encode()
    if url.endswith("/rdap/dns.json"):
        return js({"services": [[["com"], ["https://rdap.verisign.com/com/v1/"]], [["ua"], ["https://rdap.hostmaster.ua/"]]]})
    if url.endswith("/rdap/ipv4.json"):
        return js({"services": [[["104.0.0.0/8"], ["https://rdap.arin.net/registry/"]],
                                [["88.0.0.0/8", "156.0.0.0/8"], ["https://rdap.db.ripe.net/"]]]})
    if url.endswith("registrar-ids-1.csv"):
        return 200, url, {}, b'ID,Registrar Name,Status,RDAP Base URL,Reference\r\n1068,"NameCheap, Inc.",Accredited,https://rdap.namecheap.com/,\r\n'
    if h in ("rdap.verisign.com", "rdap.namecheap.com"):
        d = u.path.rsplit("/", 1)[1].lower()
        return js(rdap_com(d, "https://rdap.namecheap.com/domain/" + d)) if d in ("evil-login.com", "own-range.com", "self-hosted.com") else nf()
    if h == "rdap.hostmaster.ua":
        return js(RDAP_UA)
    if h == "who-dat.as93.net":
        raise urllib.error.URLError("down")
    if h in ("rdap.arin.net", "rdap.db.ripe.net"):
        n = NETS[u.path.rsplit("/", 1)[1]]
        return js({"name": "NET", "entities": [{"roles": ["registrant"], "vcardArray": card(n[2]),
                   "entities": [{"roles": ["abuse"], "vcardArray": card("Abuse", n[3])}]}]})
    if h == "stat.ripe.net":
        r = q["resource"]
        if "neighbours" in u.path:
            return js({"data": {"neighbours": [{"asn": i, "type": "left"} for i in range(1, 100)]}})
        return js({"data": {"abuse_contacts": [NETS[r][3]] if r in NETS else ["abuse@cloudflare.com"] if r == "AS13335" else []}})
    if h == "dns.google":
        n, t = q["name"], q["type"]
        code = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28}[t]
        ans = DNS.get((n, t), [])
        if t == "MX" and n in MX:
            ans = ["10 mx." + n + "."]
        if t == "TXT":
            for ip, v in NETS.items():
                rev = ".".join(reversed(ip.split(".")))
                if n == rev + ".origin.asn.cymru.com":
                    ans = ["%d | 1.0.0.0/8 | US | arin | 2014-03-28" % v[0]]
                if n == "AS%d.asn.cymru.com" % v[0]:
                    ans = ["%d | US | arin | 2010 | %s" % (v[0], v[1])]
                if n == rev + ".abuse-contacts.abusix.zone":
                    ans = [v[3]]
        return js({"Status": 0, "Answer": [{"type": code, "data": x} for x in ans]})
    if h in ("security.cloudflare-dns.com", "urlscan.io"):
        return js({"Answer": [], "results": []})
    if h in ("evil-login.com", "shop.com.ua", "bank.pages.dev"):
        return 200, url, {"Server": "nginx"}, PAGE.encode()
    raise urllib.error.URLError("unexpected " + url)


def fake_whois(server, query, timeout=10):
    if server == "whois.iana.org":
        if query in NETS:
            return "refer: whois.ripe.net\n"
        return {"com": "organisation: VeriSign\nwhois: whois.verisign-grs.com\n",
                "ua": "organisation: Hostmaster Ltd.\nwhois: whois.ua\n"}.get(query, "")
    if server in ("whois.verisign-grs.com", "whois.namecheap.com"):
        return WHOIS_COM if "evil-login.com" in query else 'No match for domain "X".\n'
    if server == "whois.ua":
        return WHOIS_UA
    if server == "whois.ripe.net":
        return "%% Abuse contact for 'x' is '%s'\nnetname: N\n" % NETS[query][3]
    raise OSError("unexpected " + server)


class Base(unittest.TestCase):
    def setUp(self):
        a._memo.clear()
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.ps = [mock.patch.object(a, "http_get", fake_http), mock.patch.object(a, "whois_raw", fake_whois),
                   mock.patch.object(a, "quad9_blocks", lambda h: False), mock.patch.object(a, "CACHE_DIR", d / "c"),
                   mock.patch.object(a, "OUT_DIR", d / "o"), mock.patch.dict(os.environ, {"ABUSEMAP_DEBUG": "1"})]
        for p in self.ps:
            p.start()

    def tearDown(self):
        for p in self.ps:
            p.stop()
        self.tmp.cleanup()

    def run_one(self, text):
        return a.analyze(next(iter(a.parse_text(text).values())))

    def rec(self, r, key):
        return next(x for x in r["recipients"] if x["key"] == key)


class Input(unittest.TestCase):
    def test_anything_pasted(self):
        got = a.parse_text('hxxps://evil[.]com/login, foo.co.uk;"bar.com" user@mail.net\n1.1.1.1 192.168.0.1 приклад.укр *.wild.com word')
        self.assertEqual(list(got), ["evil.com", "foo.co.uk", "bar.com", "mail.net", "1.1.1.1", "xn--80aikifvh.xn--j1amh", "wild.com"])
        self.assertEqual(got["evil.com"]["urls"], ["https://evil.com/login"])

    def test_same_host_merges(self):
        self.assertEqual(a.parse_text("https://x.com/a https://X.com/b x.com")["x.com"]["urls"], ["https://x.com/a", "https://x.com/b"])

    def test_files(self):
        with tempfile.TemporaryDirectory() as d:
            for enc in ("utf-8", "utf-8-sig", "utf-16"):
                p = Path(d) / "my list.txt"
                p.write_bytes("one.com\r\ntwo.com\r\n".encode(enc))
                self.assertEqual(list(a.collect_input([str(p)])), ["one.com", "two.com"])
            if os.name != "nt":
                self.assertEqual(a.as_existing_file(str(p).replace(" ", "\\ ") + " "), p)

    def test_csv_injection(self):
        self.assertEqual(a.csv_safe("=1+1"), "'=1+1")
        self.assertEqual(a.csv_safe("+1.661"), "+1.661")


class Lookup(Base):
    def test_suffixes(self):
        self.assertEqual(a.split_host("a.b.shop.com.ua"), ("shop.com.ua", None))
        self.assertEqual(a.split_host("bank.pages.dev"), ("pages.dev", "pages.dev"))
        self.assertEqual(a.split_host("x.y.foo.ck"), ("y.foo.ck", None))
        self.assertEqual(a.split_host("a.www.ck"), ("www.ck", None))

    def test_cloudflare_site(self):
        r = self.run_one("https://evil-login.com/login")
        reg = self.rec(r, "registrar")
        self.assertEqual((reg["emails"][0]["email"], reg["emails"][0]["level"]), ("abuse@namecheap.com", "confirmed"))
        self.assertEqual(reg["emails"][0]["n"], 4)
        cdn = self.rec(r, "cdn")
        self.assertIn("DNS-провайдер", cdn["role"])
        self.assertEqual(cdn["form"], "https://abuse.cloudflare.com/")
        self.assertEqual(self.rec(r, "hint")["emails"][0]["email"], "abuse@hetzner.com")
        self.assertEqual(r["category"], "phishing")
        self.assertTrue(self.rec(r, "icann"))

    def test_ua_site_uses_registrar_not_owner(self):
        r = self.run_one("shop.com.ua")
        mails = [e["email"] for x in r["recipients"] for e in x["emails"]]
        self.assertIn("abuse@imena.ua", mails)
        self.assertNotIn("owner@shop.com.ua", mails)
        self.assertEqual(self.rec(r, "registrar")["emails"][0]["level"], "confirmed")
        self.assertEqual(self.rec(r, "hosting")["emails"][0]["n"], 4)
        self.assertNotIn("icann", [x["key"] for x in r["recipients"]])
        self.assertEqual(r["category"], "general")   # old domain + login form is not proof
        dns = self.rec(r, "dns")["emails"]   # guess and lookup agree: listed once
        self.assertEqual([(e["email"], e["level"]) for e in dns], [("abuse@example-dns.net", "confirmed")])

    def test_platform_has_no_registrar(self):
        r = self.run_one("bank.pages.dev")
        self.assertEqual([x["key"] for x in r["recipients"] if x["step"] == 1][0], "platform")
        self.assertNotIn("registrar", [x["key"] for x in r["recipients"]])

    def test_never_leads_with_the_reported_sites_own_address(self):
        r = self.run_one("own-range.com")   # behind Cloudflare, on the customer's own IP range
        self.assertEqual([e["email"] for e in self.rec(r, "cdn")["emails"]], ["abuse@cloudflare.com"])
        x = self.rec(self.run_one("self-hosted.com"), "hosting")
        self.assertTrue(x["emails"][0]["own"])
        self.assertIn("власника", x["note"])
        self.assertNotIn("mailto:", a.rec_html(r, x, "u"))

    def test_unregistered(self):
        r = self.run_one("nothing-here.com")
        self.assertFalse(r["domain"]["registered"])
        self.assertEqual(r["recipients"], [])

    def test_mail_domain_check(self):
        self.assertTrue(a.mail_ok("abuse@hetzner.com"))
        self.assertFalse(a.mail_ok("abuse@no-mail.net"))

    def test_full_run(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            code = a.main(["evil-login.com", "shop.com.ua", "bank.pages.dev", "nothing-here.com", "report.zzz"])
        self.assertEqual(code, 0, out.getvalue())
        folder = next((Path(self.tmp.name) / "o").iterdir())
        page = (folder / "report.html").read_text("utf-8")
        self.assertNotIn("<script>alert(1)", page)
        self.assertIn("evil-login[.]com", page)
        self.assertEqual(len(json.loads((folder / "data.json").read_text("utf-8"))), 4)
        self.assertTrue((folder / "contacts.csv").read_bytes().startswith(b"\xef\xbb\xbf"))
        if os.environ.get("ABUSEMAP_KEEP"):
            Path(os.environ["ABUSEMAP_KEEP"]).write_text(page, "utf-8")


if __name__ == "__main__":
    unittest.main()
