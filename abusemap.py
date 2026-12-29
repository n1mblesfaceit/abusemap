#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""abusemap: finds where to report an abusive domain, and drafts the reports.

One word to run: abusemap
No third-party packages. Python 3.9+. It never sends anything by itself.
"""
import concurrent.futures as cf
import csv
import datetime as dt
import html
import io
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

VERSION = "1.0.1"
UA = "Mozilla/5.0 (compatible; abusemap/%s; +https://github.com/n1mblesfaceit/abusemap)" % VERSION
HOME = Path.home()
CACHE_DIR = HOME / ".abusemap"
OUT_DIR = HOME / "abusemap-results"
CACHE_DAYS = 7
DOMAIN_WORKERS = 6

EMAIL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+\-]*@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9\-]+")
HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9\-]{2,59})$")

# --------------------------------------------------------------------------
# Built-in directory: official report forms. Everything else is looked up live.
# --------------------------------------------------------------------------
FORMS = [
    # (match in e-mail domain / organisation name, form)
    (r"cloudflare", "https://abuse.cloudflare.com/"),
    (r"godaddy", "https://supportcenter.godaddy.com/AbuseReport"),
    (r"namecheap", "https://www.namecheap.com/support/knowledgebase/article.aspx/9196/"),
    (r"hostinger", "https://www.hostinger.com/report-abuse"),
    (r"tucows|enom", "https://tucowsdomains.com/abuse-form/"),
    (r"\bovh", "https://www.ovhcloud.com/en/abuse/"),
    (r"hetzner", "https://abuse.hetzner.com/"),
    (r"amazon|\baws\b", "https://aws.amazon.com/forms/report-abuse"),
    (r"google", "https://support.google.com/code/contact/cloud_platform_report"),
    (r"microsoft|azure", "https://msrc.microsoft.com/report"),
    (r"akamai", "https://www.akamai.com/legal/abuse"),
    (r"vercel", "https://vercel.com/abuse"),
]

CDN_ASN = {
    13335: "Cloudflare", 209242: "Cloudflare", 54113: "Fastly",
    20940: "Akamai", 16625: "Akamai", 19551: "Imperva", 30148: "Sucuri",
    57724: "DDoS-Guard", 59796: "StormWall",
}

# Sites on a shared platform: the platform removes the page, not a registrar.
PLATFORMS = {
    "pages.dev": ("Cloudflare Pages", "https://abuse.cloudflare.com/"),
    "workers.dev": ("Cloudflare Workers", "https://abuse.cloudflare.com/"),
    "r2.dev": ("Cloudflare R2", "https://abuse.cloudflare.com/"),
    "vercel.app": ("Vercel", "https://vercel.com/abuse"),
    "github.io": ("GitHub Pages", "https://github.com/contact/report-abuse"),
    "web.app": ("Google Firebase", "https://support.google.com/code/contact/cloud_platform_report"),
    "firebaseapp.com": ("Google Firebase", "https://support.google.com/code/contact/cloud_platform_report"),
    "azurewebsites.net": ("Microsoft Azure", "https://msrc.microsoft.com/report"),
    "windows.net": ("Microsoft Azure", "https://msrc.microsoft.com/report"),
    "amazonaws.com": ("Amazon AWS", "https://aws.amazon.com/forms/report-abuse"),
    "hostingersite.com": ("Hostinger", "https://www.hostinger.com/report-abuse"),
}

FALLBACK_SLD = {
    "ua": "com net org in kiev kyiv lviv od kh dp zp gov edu co biz pp".split(),
    "uk": "co org me ltd plc net".split(), "au": "com net org".split(),
    "br": "com net org".split(), "tr": "com net org".split(),
    "pl": "com net org".split(), "in": "co net org".split(),
    "za": "co org".split(), "nz": "co net org".split(), "jp": "co ne or".split(),
    "kr": "co or".split(), "cn": "com net org".split(), "mx": "com org".split(),
    "ru": "com org net msk spb".split(),
}


# --------------------------------------------------------------------------
# Network helpers
# --------------------------------------------------------------------------
def _ssl_context():
    ctx = ssl.create_default_context()
    # python.org builds on macOS ship without CA files until a separate script
    # is run; the system bundle fixes that. Verification always stays on.
    if sys.platform == "darwin" and os.path.exists("/etc/ssl/cert.pem"):
        try:
            ctx.load_verify_locations("/etc/ssl/cert.pem")
        except (ssl.SSLError, OSError):
            pass
    return ctx


_CTX = _ssl_context()
_locks_guard = threading.Lock()
_host_sem = {}
_memo = {}


def _sem(host, limit):
    with _locks_guard:
        return _host_sem.setdefault(host, threading.BoundedSemaphore(limit))


def memo(key, fn):
    """Run fn once per key, also when many threads ask at the same time."""
    with _locks_guard:
        fut = _memo.get(key)
        owner = fut is None
        if owner:
            fut = _memo[key] = cf.Future()
    if owner:
        try:
            fut.set_result(fn())
        except Exception as e:  # noqa: BLE001 - stored and re-raised for every caller
            fut.set_exception(e)
    return fut.result()


class _PublicOnly(urllib.request.HTTPRedirectHandler):
    """A reported site must not bounce our request into the user's own network."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urllib.parse.urlsplit(newurl).hostname or ""
        try:
            addrs = {a[4][0].split("%")[0] for a in socket.getaddrinfo(host, None)}
        except OSError:
            addrs = set()
        if not addrs or not all(is_global_ip(a) for a in addrs):
            raise urllib.error.URLError("redirect to a private address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(req, timeout, untrusted):
    if not untrusted:
        return urllib.request.urlopen(req, timeout=timeout, context=_CTX)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_CTX), _PublicOnly())
    return opener.open(req, timeout=timeout)


def http_get(url, accept="*/*", timeout=12, limit=6_000_000, tries=3, untrusted=False):
    """Returns (status, final_url, headers, body bytes). Raises on failure."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("bad url")
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    for attempt in range(tries):
        try:
            with _sem(parts.hostname, 4):
                with _open(req, timeout, untrusted) as r:
                    return r.status, r.geturl(), r.headers, r.read(limit)
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < tries - 1:
                wait = e.headers.get("Retry-After", "") if e.headers else ""
                time.sleep(min(int(wait), 20) if wait.isdigit() else 1.5 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, OSError):
            if attempt < min(tries, 2) - 1:
                time.sleep(0.7)
                continue
            raise


def get_json(url, accept="application/json", **kw):
    return json.loads(http_get(url, accept=accept, **kw)[3].decode("utf-8", "replace"))


def cached_text(name, url):
    """Reference list kept for CACHE_DAYS; an old copy is better than none."""
    def load():
        path = CACHE_DIR / name
        try:
            if time.time() - path.stat().st_mtime < CACHE_DAYS * 86400:
                return path.read_text("utf-8")
        except OSError:
            pass
        try:
            text = http_get(url)[3].decode("utf-8", "replace")
            try:
                CACHE_DIR.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(".tmp%d" % os.getpid())
                tmp.write_text(text, "utf-8")
                os.replace(tmp, path)
            except OSError:
                pass
            return text
        except Exception:  # noqa: BLE001
            try:
                return path.read_text("utf-8")
            except OSError:
                return ""
    return memo(("ref", name), load)


def whois_raw(server, query, timeout=10):
    """Plain WHOIS, TCP port 43."""
    with _sem("w43:" + server, 2):
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall((query + "\r\n").encode("utf-8"))
            chunks, size = [], 0
            while size < 500_000:
                b = s.recv(8192)
                if not b:
                    break
                chunks.append(b)
                size += len(b)
    data = b"".join(chunks)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def dns(name, rtype):
    """DNS over HTTPS: same behaviour on every system. Google, then Cloudflare."""
    code = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}[rtype]

    def ask():
        q = urllib.parse.urlencode({"name": name, "type": rtype})
        err = None
        for base in ("https://dns.google/resolve?", "https://cloudflare-dns.com/dns-query?"):
            try:
                j = get_json(base + q, accept="application/dns-json", tries=2)
                if j.get("Status") in (0, 3):
                    out = [a["data"] for a in j.get("Answer", []) if a.get("type") == code]
                    if rtype == "TXT":
                        out = ["".join(re.findall(r'"([^"]*)"', x)) if x.startswith('"') else x for x in out]
                    return [x.rstrip(".") if rtype in ("NS", "CNAME", "MX") else x for x in out]
                err = RuntimeError("DNS status %s" % j.get("Status"))
            except Exception as e:  # noqa: BLE001
                err = e
        raise err
    return memo(("dns", name, rtype), ask)


def dns_safe(name, rtype):
    try:
        return dns(name, rtype)
    except Exception:  # noqa: BLE001
        return []


def is_global_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Input: anything the user pastes
# --------------------------------------------------------------------------
def parse_token(tok):
    """'hxxps://evil[.]com/login' -> {'host':'evil.com','url':'https://evil.com/login'}"""
    t = tok.strip().strip("'\"`<>()[]{},;").strip()
    if not t:
        return None
    t = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", t, flags=re.I)
    t = re.sub(r"^hxxp", "http", t, flags=re.I).replace("[:]", ":").replace("[://]", "://")
    had_scheme = "://" in t
    if "@" in t and not had_scheme:
        t = t.rsplit("@", 1)[1]
    try:
        p = urllib.parse.urlsplit(t if had_scheme else "http://" + t)
        host = (p.hostname or "").rstrip(".").lower()
    except ValueError:
        return None
    if p.scheme.lower() not in ("http", "https"):
        return None
    if host.startswith("*."):
        host = host[2:]
    try:
        ip = ipaddress.ip_address(host)
        return {"host": str(ip), "url": t if had_scheme else None, "is_ip": True} if ip.is_global else None
    except ValueError:
        pass
    try:
        host = host.encode("ascii").decode()
    except UnicodeEncodeError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not HOST_RE.match(host):
        return None
    has_path = (p.path not in ("", "/")) or p.query
    url = None
    if had_scheme or has_path:
        url = urllib.parse.urlunsplit((p.scheme.lower(), host + (":%d" % p.port if p.port else ""),
                                       p.path or "/", p.query, ""))
    return {"host": host, "url": url, "is_ip": False}


def parse_text(text):
    """Every domain in a blob of text, list or CSV. Same host: URLs are merged."""
    items = {}
    for tok in re.split(r"[\s,;|\"<>]+", text):
        it = parse_token(tok)
        if not it:
            continue
        cur = items.setdefault(it["host"], {"host": it["host"], "urls": [], "is_ip": it["is_ip"]})
        if it["url"] and it["url"] not in cur["urls"]:
            cur["urls"].append(it["url"])
    return items


def read_list_file(path):
    data = Path(path).read_bytes()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")   # Notepad / PowerShell ">" output
    return data.decode("utf-8-sig", "replace")


def as_existing_file(s):
    s = s.strip().strip("'\"")
    for cand in (s, s.replace("\\ ", " ")):   # path dropped into a macOS terminal
        try:
            p = Path(cand).expanduser()
            if cand and p.is_file():
                return p
        except (OSError, ValueError, RuntimeError):
            pass
    return None


def merge_items(dst, src):
    for host, it in src.items():
        cur = dst.setdefault(host, it)
        if cur is not it:
            cur["urls"] += [u for u in it["urls"] if u not in cur["urls"]]


def collect_input(argv):
    items = {}
    if argv:
        for a in argv:
            f = as_existing_file(a)
            if f:
                merge_items(items, parse_text(read_list_file(f)))
                continue
            got = parse_text(a)
            if not got:
                print("  Пропускаю, це не домен і не файл: %s" % a)
            merge_items(items, got)
        return items
    if not sys.stdin.isatty():
        return parse_text(sys.stdin.read())
    print("\nabusemap %s\n" % VERSION)
    print("Вставте домени: один або цілий список. Можна посилання або файл .txt/.csv")
    print("(файл просто перетягніть у це вікно). Потім натисніть Enter двічі.\n")
    while True:
        try:
            line = input("> ")
        except EOFError:
            break
        if not line.strip():
            if items:
                break
            continue
        f = as_existing_file(line)
        got = parse_text(read_list_file(f)) if f else parse_text(line)
        if not got:
            print("  Не бачу тут домену, спробуйте ще раз.")
        elif f:
            print("  З файлу: %d" % len(got))
        merge_items(items, got)
    return items


# --------------------------------------------------------------------------
# Which part of the name is the registered domain (Public Suffix List)
# --------------------------------------------------------------------------
def load_psl():
    def parse():
        text = cached_text("psl.dat", "https://publicsuffix.org/list/public_suffix_list.dat")
        icann, private = set(), set()
        target = icann
        for line in text.splitlines():
            if "===BEGIN PRIVATE DOMAINS===" in line:
                target = private
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0]
            pre = "!" if rule.startswith("!") else ""
            try:
                body = ".".join(x if x == "*" else x.encode("idna").decode() for x in rule.lstrip("!").split("."))
            except UnicodeError:
                continue
            target.add(pre + body)
        if len(icann) < 1000:   # list unavailable: small built-in one
            icann = {"%s.%s" % (s, t) for t, ss in FALLBACK_SLD.items() for s in ss}
            private = set(PLATFORMS)
        return icann, private
    return memo("psl", parse)


def _suffix_len(labels, rules):
    best = 0
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        n = len(labels) - i
        if "!" + name in rules:
            return n - 1
        if name in rules or (i + 1 <= len(labels) - 1 and "*." + ".".join(labels[i + 1:]) in rules):
            best = max(best, n)
    return best


def split_host(host):
    """-> (registered domain, platform suffix or None)"""
    icann, private = load_psl()
    labels = host.split(".")
    n = max(_suffix_len(labels, icann), 1)
    registered = ".".join(labels[-(n + 1):])
    p = _suffix_len(labels, private)
    platform = None
    if p and p > n and len(labels) > p:
        platform = ".".join(labels[-p:])
    else:
        for suffix in PLATFORMS:
            if host.endswith("." + suffix):
                platform = suffix
    return registered, platform


# --------------------------------------------------------------------------
# RDAP parsing
# --------------------------------------------------------------------------
def vcard(entity):
    out = {"fn": "", "emails": [], "abuse_emails": [], "phones": []}
    card = entity.get("vcardArray")
    rows = card[1] if isinstance(card, list) and len(card) > 1 and isinstance(card[1], list) else []
    for row in rows:
        if not isinstance(row, list) or len(row) < 4:
            continue
        key, params, val = row[0], row[1] if isinstance(row[1], dict) else {}, row[3]
        if isinstance(val, list):
            val = " ".join(str(v) for v in val if v)
        val = str(val or "").strip()
        if key == "fn" and val:
            out["fn"] = val
        elif key == "org" and val and not out["fn"]:
            out["fn"] = val
        elif key == "email":
            found = [e.lower() for e in EMAIL_RE.findall(val)]
            out["emails"] += found
            if "abuse" in str(params.get("type", "")).lower():
                out["abuse_emails"] += found
        elif key == "tel" and val and "fax" not in str(params.get("type", "")).lower():
            out["phones"].append(re.sub(r"^tel:", "", val))
    return out


def walk_entities(obj, depth=0):
    if depth > 6 or not isinstance(obj, dict):
        return
    for e in obj.get("entities") or []:
        if isinstance(e, dict):
            yield e
            yield from walk_entities(e, depth + 1)


def new_source(service, operator, counts=True):
    return {"service": service, "operator": operator, "counts": counts, "ok": False, "error": "",
            "registrar": "", "iana_id": "", "emails": [], "phones": [], "created": "",
            "status": [], "note": "", "related": "", "whois_server": "", "not_found": False}


def parse_rdap_domain(j, src):
    src["ok"] = True
    for ev in j.get("events") or []:
        if ev.get("eventAction") == "registration":
            src["created"] = str(ev.get("eventDate", ""))[:10]
    src["status"] = [str(s) for s in j.get("status") or []]
    for link in j.get("links") or []:
        if link.get("rel") == "related" and "/domain/" in str(link.get("href", "")):
            src["related"] = link["href"]
    fallback = []
    for e in j.get("entities") or []:
        if "registrar" not in (e.get("roles") or []):
            continue
        card = vcard(e)
        src["registrar"] = src["registrar"] or card["fn"] or str(e.get("handle") or "")
        for pid in e.get("publicIds") or []:
            if "iana" in str(pid.get("type", "")).lower():
                src["iana_id"] = str(pid.get("identifier", ""))
        for sub in walk_entities(e):
            if "abuse" in (sub.get("roles") or []):
                c = vcard(sub)
                src["emails"] += c["emails"]
                src["phones"] += c["phones"]
        fallback.append(card)
    if not src["emails"]:
        # Some ccTLDs (.ua for one) put the contact on the registrar itself.
        for c in fallback:
            src["emails"] += c["emails"]
            src["phones"] += c["phones"]
        if src["emails"] and not all("abuse" in e for e in src["emails"]):
            src["note"] = "загальний контакт реєстратора"
    src["emails"] = uniq(src["emails"])
    src["phones"] = uniq(src["phones"])
    return src


def uniq(seq):
    return list(dict.fromkeys(x for x in seq if x))


def human_error(e):
    if isinstance(e, urllib.error.HTTPError):
        return {404: "запису немає", 429: "ліміт запитів", 403: "доступ закрито"}.get(e.code, "HTTP %d" % e.code)
    if isinstance(e, (socket.timeout, TimeoutError)) or "timed out" in str(e):
        return "немає відповіді"
    if isinstance(e, json.JSONDecodeError):
        return "незрозуміла відповідь"
    return "недоступний"


# --------------------------------------------------------------------------
# WHOIS parsing
# --------------------------------------------------------------------------
NOT_FOUND_RE = re.compile(r"^\W*(no match|not found|no entries found|no data found|domain not found|"
                          r"no object found|status:\s*(free|available)|the queried object does not exist)", re.I | re.M)


def whois_field(text, *names):
    for n in names:
        m = re.search(r"^[ \t]*%s[ \t]*:[ \t]*(\S.*?)[ \t]*$" % n, text, re.I | re.M)
        if m:
            return m.group(1).strip()
    return ""


def parse_whois_domain(text, src):
    if NOT_FOUND_RE.search(text[:3000]) and not whois_field(text, "registrar", "Registrar IANA ID"):
        src["error"], src["not_found"] = "запису немає", True
        return src
    src["registrar"] = whois_field(text, "Registrar", "Registrar Name", "Sponsoring Registrar", "Registrar Organization")
    if not src["registrar"]:
        m = re.search(r"^[ \t]*Registrar:[ \t]*\r?\n[ \t]+(\S.*)$", text, re.I | re.M)   # .uk layout
        src["registrar"] = m.group(1).strip() if m else ""
    src["registrar"] = re.sub(r"\s*\[Tag = .*\]$", "", src["registrar"])
    src["iana_id"] = whois_field(text, "Registrar IANA ID", "Sponsoring Registrar IANA ID")
    src["whois_server"] = whois_field(text, "Registrar WHOIS Server", "Whois Server").lower()
    src["created"] = whois_field(text, "Creation Date", "Created On", "created", "Registered on",
                                 "Registration Time", "Domain Registration Date")[:20]
    if re.match(r"\d{4}-\d\d-\d\d", src["created"]):
        src["created"] = src["created"][:10]
    emails, phones = [], []
    for line in text.splitlines():
        if re.match(r"^\s*[%#>]", line) and "abuse contact for" not in line.lower():
            continue
        key = line.split(":", 1)[0].lower()
        if "abuse" in key:
            emails += [e.lower() for e in EMAIL_RE.findall(line)]
            if "phone" in key and ":" in line:
                phones.append(line.split(":", 1)[1].strip())
    # .ua and similar: a "% Registrar:" block followed by its own e-mail.
    if not emails:
        m = re.search(r"^%\s*Registrar:\s*$(.*?)(?=^%\s*(?:Registrant|Administrative|Technical)|\Z)",
                      text, re.I | re.M | re.S)
        if m:
            block = m.group(1)
            emails = [e.lower() for e in EMAIL_RE.findall(block)]
            org = whois_field(block, "organization", "organisation")
            if org:
                src["registrar"] = org
            if emails and not all("abuse" in e for e in emails):
                src["note"] = "загальний контакт реєстратора"
    src["emails"], src["phones"] = uniq(emails), uniq(phones)
    src["ok"] = bool(src["registrar"] or src["emails"] or src["iana_id"] or src["created"])
    if not src["ok"]:
        src["error"] = "немає потрібних даних"
    return src


# --------------------------------------------------------------------------
# Domain lookups: several services, compared with each other
# --------------------------------------------------------------------------
def rdap_bases(kind):
    text = cached_text("rdap-%s.json" % kind, "https://data.iana.org/rdap/%s.json" % kind)
    try:
        return json.loads(text)["services"]
    except (ValueError, KeyError):
        return []


def pick_https(urls):
    return next((u for u in urls if u.startswith("https://")), urls[0] if urls else "")


def rdap_base_for_tld(tld):
    for tlds, urls in rdap_bases("dns"):
        if tld in tlds:
            return pick_https(urls)
    return ""


def iana_registrars():
    def load():
        text = cached_text("registrars.csv", "https://www.iana.org/assignments/registrar-ids/registrar-ids-1.csv")
        out = {}
        for row in csv.DictReader(io.StringIO(text)):
            low = {str(k).strip().lower(): (v or "").strip() if isinstance(v, str) else "" for k, v in row.items()}
            if low.get("id"):
                out[low["id"]] = {"name": low.get("registrar name", ""), "status": low.get("status", ""),
                                  "rdap": low.get("rdap base url", "")}
        return out
    return memo("registrars", load)


def iana_tld(tld):
    def load():
        try:
            t = whois_raw("whois.iana.org", tld)
        except Exception:  # noqa: BLE001
            return {"whois": "", "org": ""}
        return {"whois": whois_field(t, "whois").lower(), "org": whois_field(t, "organisation")}
    return memo(("tld", tld), load)


def src_rdap(service, operator, url):
    s = new_source(service, operator)
    try:
        return parse_rdap_domain(get_json(url, accept="application/rdap+json, application/json"), s)
    except Exception as e:  # noqa: BLE001
        s["error"] = human_error(e)
        s["not_found"] = isinstance(e, urllib.error.HTTPError) and e.code == 404
        return s


def src_whois(service, operator, server, domain):
    s = new_source(service, operator)
    q = {"whois.verisign-grs.com": "domain " + domain, "whois.denic.de": "-T dn,ace " + domain,
         "whois.jprs.jp": domain + "/e"}.get(server, domain)
    try:
        return parse_whois_domain(whois_raw(server, q), s)
    except Exception as e:  # noqa: BLE001
        s["error"] = human_error(e)
        return s


def src_whodat(domain):
    s = new_source("who-dat (сторонній агрегатор)", "mirror", counts=False)
    try:
        j = get_json("https://who-dat.as93.net/" + domain, tries=2)
        r = j.get("registrar") or {}
        s["registrar"], s["iana_id"] = r.get("name") or "", str(r.get("ianaId") or "")
        s["emails"] = [e.lower() for e in EMAIL_RE.findall(r.get("abuseEmail") or "")]
        s["phones"] = uniq([re.sub(r"^tel:", "", r.get("abusePhone") or "")])
        s["created"] = str((j.get("dates") or {}).get("created") or "")[:10]
        s["ok"] = bool(s["registrar"])
        s["error"] = "" if s["ok"] else "немає даних"
    except Exception as e:  # noqa: BLE001
        s["error"] = human_error(e)
    return s


def lookup_domain(domain):
    tld = domain.rsplit(".", 1)[-1]
    base = rdap_base_for_tld(tld)
    tldinfo = iana_tld(tld)
    with cf.ThreadPoolExecutor(3) as ex:
        f_rdap = ex.submit(src_rdap, "RDAP реєстру", "registry",
                           (base.rstrip("/") if base else "https://rdap.org") + "/domain/" + domain)
        f_who = ex.submit(src_whois, "WHOIS реєстру", "registry", tldinfo["whois"], domain) if tldinfo["whois"] else None
        f_dat = ex.submit(src_whodat, domain)
        rdap, whodat = f_rdap.result(), f_dat.result()
        who = f_who.result() if f_who else None
    sources = [rdap]
    if who:
        sources.append(who)
    iana_id = rdap["iana_id"] or (who or {}).get("iana_id") or whodat["iana_id"]
    official = iana_registrars().get(iana_id) if iana_id else None

    related = rdap["related"]
    if not related and official and official["rdap"]:
        related = official["rdap"].rstrip("/") + "/domain/" + domain
    rs = (who or {}).get("whois_server", "")
    rs = re.sub(r"^\w+://", "", rs).strip("/")
    jobs = []
    with cf.ThreadPoolExecutor(2) as ex:
        if related:
            jobs.append(ex.submit(src_rdap, "RDAP реєстратора", "registrar", related))
        if rs and HOST_RE.match(rs) and rs != tldinfo["whois"]:
            jobs.append(ex.submit(src_whois, "WHOIS реєстратора", "registrar", rs, domain))
    sources += [j.result() for j in jobs]
    sources.append(whodat)

    if official:
        s = new_source("Список реєстраторів IANA", "iana", counts=False)
        s.update(ok=True, registrar=official["name"], iana_id=iana_id,
                 note="" if official["status"] == "Accredited" else "статус: " + official["status"])
        sources.append(s)

    ids = uniq(s["iana_id"] for s in sources if s["ok"])
    names = [s["registrar"] for s in sources if s["ok"] and s["registrar"]]
    registered = any(s["ok"] for s in sources) or not any(s["not_found"] for s in sources)
    return {
        "domain": domain, "tld": tld, "registry": tldinfo["org"], "sources": sources,
        "registrar": (official or {}).get("name") or (names[0] if names else ""),
        "iana_id": iana_id, "conflict": len(ids) > 1, "registered": registered,
        "created": next((s["created"] for s in sources if s["created"]), ""),
        "status": rdap["status"], "emails": consensus(sources),
        "phones": uniq(p for s in sources if s["counts"] for p in s["phones"]),
    }


def consensus(sources):
    """E-mails ranked by how many separate services gave each one."""
    by = {}
    for s in sources:
        for e in s["emails"]:
            by.setdefault(e, []).append(s)
    out = []
    for e, ss in by.items():
        real = [s for s in ss if s["counts"]]
        out.append({
            "email": e, "sources": [s["service"] for s in ss], "n": len(real),
            "own": False, "level": "confirmed" if len(real) >= 2 else "single",
            "generic": all(s["note"].startswith("загальний") for s in ss),
        })
    out.sort(key=lambda x: (-x["n"], "abuse" not in x["email"], x["email"]))
    return out


# --------------------------------------------------------------------------
# IP lookups: RIR RDAP, RIR WHOIS, RIPEstat, Abusix, Team Cymru
# --------------------------------------------------------------------------
def rdap_base_for_ip(ip):
    addr = ipaddress.ip_address(ip)
    best, blen = "", -1
    for nets, urls in rdap_bases("ipv%d" % addr.version):
        for n in nets:
            net = ipaddress.ip_network(n)
            if addr in net and net.prefixlen > blen:
                best, blen = pick_https(urls), net.prefixlen
    return best


def reverse_name(ip):
    r = ipaddress.ip_address(ip).reverse_pointer
    return re.sub(r"\.(in-addr|ip6)\.arpa$", "", r)


def ip_rdap(ip):
    s = new_source("RDAP реєстру IP", "rir")
    try:
        base = rdap_base_for_ip(ip) or "https://rdap.org/"
        j = get_json(base.rstrip("/") + "/ip/" + ip, accept="application/rdap+json, application/json")
        s["ok"] = True
        typed = []
        for e in walk_entities(j):
            c = vcard(e)
            roles = e.get("roles") or []
            if "abuse" in roles:
                s["emails"] += c["emails"]
                s["phones"] += c["phones"]
            typed += c["abuse_emails"]
            if "registrant" in roles and c["fn"] and not s["registrar"] and " " in c["fn"]:
                s["registrar"] = c["fn"]
        s["emails"] = uniq(s["emails"] or typed)
        s["phones"] = uniq(s["phones"])
        s["registrar"] = s["registrar"] or str(j.get("name") or "")
    except Exception as e:  # noqa: BLE001
        s["error"] = human_error(e)
    return s


def ip_whois(ip):
    s = new_source("WHOIS реєстру IP", "rir")
    try:
        server = whois_field(whois_raw("whois.iana.org", ip), "refer", "whois").lower()
        if not HOST_RE.match(server):
            raise OSError("no server")
        text = whois_raw(server, ("n + " + ip) if server == "whois.arin.net" else ip)
        ref = re.search(r"^ReferralServer:\s*r?whois://([\w.\-]+)(?::43)?\s*$", text, re.M | re.I)
        if ref and ref.group(1).lower() != server:
            text = whois_raw(ref.group(1), ip) + "\n" + text
        found = [m.group(1) for m in re.finditer(r"Abuse contact for .*? is '([^']+)'", text, re.I)]
        found = [e.lower() for f in found for e in EMAIL_RE.findall(f)]
        if not found:
            found = [e.lower() for line in text.splitlines()
                     if re.match(r"\s*(OrgAbuseEmail|abuse-mailbox|abuse-email|abuse-c-email)\s*:", line, re.I)
                     for e in EMAIL_RE.findall(line)]
        s["emails"] = uniq(found)
        s["registrar"] = whois_field(text, "OrgName", "org-name", "owner", "netname")
        s["ok"] = bool(s["emails"] or s["registrar"])
        s["error"] = "" if s["ok"] else "немає потрібних даних"
    except Exception as e:  # noqa: BLE001
        s["error"] = human_error(e)
    return s


def ripestat_abuse(resource):
    s = new_source("RIPEstat", "ripestat")
    try:
        j = get_json("https://stat.ripe.net/data/abuse-contact-finder/data.json?sourceapp=abusemap&resource="
                     + urllib.parse.quote(resource))
        s["emails"] = uniq(e.lower() for x in j["data"].get("abuse_contacts") or [] for e in EMAIL_RE.findall(str(x)))
        s["ok"] = bool(s["emails"])
        s["error"] = "" if s["ok"] else "контакту немає"
    except Exception as e:  # noqa: BLE001
        s["error"] = human_error(e)
    return s


def abusix(ip):
    s = new_source("Abusix", "abusix")
    try:
        txt = dns(reverse_name(ip) + ".abuse-contacts.abusix.zone", "TXT")
        s["emails"] = uniq(e.lower() for t in txt for e in EMAIL_RE.findall(t))
        s["ok"] = bool(s["emails"])
        s["error"] = "" if s["ok"] else "контакту немає"
    except Exception as e:  # noqa: BLE001
        s["error"] = human_error(e)
    return s


def asn_of(ip):
    zone = "origin6" if ":" in ip else "origin"
    for t in dns_safe("%s.%s.asn.cymru.com" % (reverse_name(ip), zone), "TXT"):
        m = re.match(r"\s*(\d+)", t)
        if m:
            cc = [x.strip() for x in t.split("|")]
            return int(m.group(1)), cc[2] if len(cc) > 2 else ""
    try:
        j = get_json("https://stat.ripe.net/data/network-info/data.json?sourceapp=abusemap&resource=" + ip)
        return int(j["data"]["asns"][0]), ""
    except Exception:  # noqa: BLE001
        return 0, ""


def as_name(asn):
    for t in dns_safe("AS%d.asn.cymru.com" % asn, "TXT"):
        parts = [x.strip() for x in t.split("|")]
        if len(parts) >= 5:
            name = re.sub(r",\s*[A-Z]{2}$", "", parts[4])
            return name.split(" - ", 1)[-1]
    return ""


def lookup_ip(ip):
    def run():
        with cf.ThreadPoolExecutor(5) as ex:
            fs = [ex.submit(f, ip) for f in (ip_rdap, ip_whois, ripestat_abuse, abusix)]
            f_as = ex.submit(asn_of, ip)
            sources = [f.result() for f in fs]
            asn, cc = f_as.result()
        name = as_name(asn) if asn else ""
        org = next((s["registrar"] for s in sources if s["registrar"]), "")
        return {"ip": ip, "asn": asn, "as_name": name, "country": cc, "org": org or name,
                "cdn": CDN_ASN.get(asn, ""), "sources": sources, "emails": consensus(sources),
                "phones": uniq(p for s in sources for p in s["phones"])}
    return memo(("ip", ip), run)


def cdn_emails(info):
    """The CDN's own address. Customers may bring their own IP range, and then the
    IP registries name the customer, who can be the very person being reported."""
    word = re.sub(r"[^a-z]", "", info["cdn"].lower())
    own = [e for e in info["emails"] if word in re.sub(r"[^a-z]", "", e["email"].rsplit("@", 1)[1])]
    if own:
        return own
    asn = next((a for a, n in CDN_ASN.items() if n == info["cdn"]), 0)
    found = consensus([ripestat_abuse("AS%d" % asn)]) if asn else []
    if not found and info["cdn"] == "Cloudflare":
        found = [{"email": "abuse@cloudflare.com", "sources": ["вбудований довідник"], "n": 1,
                  "level": "single", "generic": False}]
    return found


def upstreams(asn):
    """Transit providers, only for small networks where the list means something."""
    def run():
        try:
            j = get_json("https://stat.ripe.net/data/asn-neighbours/data.json?sourceapp=abusemap&resource=AS%d" % asn)
            left = [n["asn"] for n in j["data"]["neighbours"] if n.get("type") == "left"]
        except Exception:  # noqa: BLE001
            return []
        if not 1 <= len(left) <= 5:
            return []
        out = []
        for a in left[:3]:
            s = ripestat_abuse("AS%d" % a)
            if s["emails"]:
                out.append({"asn": a, "name": as_name(a) or "AS%d" % a, "emails": consensus([s])})
        return out
    return memo(("up", asn), run)


# --------------------------------------------------------------------------
# Signals: used only to choose the report type automatically
# --------------------------------------------------------------------------
def quad9_blocks(host):
    """Quad9 answers NXDOMAIN for names on its threat lists."""
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(x)]) + x.encode() for x in host.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(4)
            s.sendto(q, ("9.9.9.9", 53))
            r = s.recv(2048)
        return len(r) > 3 and r[:2] == q[:2] and (r[3] & 15) == 3
    except OSError:
        return False


def cf_blocks(host):
    """Cloudflare 1.1.1.2 answers 0.0.0.0 for names it lists as malicious."""
    try:
        j = get_json("https://security.cloudflare-dns.com/dns-query?type=A&name=" + host,
                     accept="application/dns-json", tries=1)
        return any(a.get("data") == "0.0.0.0" for a in j.get("Answer", []))
    except Exception:  # noqa: BLE001
        return False


def urlscan(host):
    try:
        j = get_json("https://urlscan.io/api/v1/search/?size=1&q=page.domain:" + host, tries=1)
        r = (j.get("results") or [None])[0]
        if r and re.match(r"^[0-9a-f\-]{36}$", str(r.get("_id", ""))):
            return "https://urlscan.io/result/%s/" % r["_id"]
    except Exception:  # noqa: BLE001
        pass
    return ""


def fetch_page(host, urls):
    """Reads the HTML as plain text. Scripts are never run, nothing is submitted."""
    out = {"ok": False, "url": "", "title": "", "password": False, "card": False, "server": "", "error": "", "status": 0}
    for u in urls[:1] or ["https://%s/" % host, "http://%s/" % host]:
        try:
            st, final, h, body = http_get(u, accept="text/html", timeout=10, limit=600_000, tries=1, untrusted=True)
        except urllib.error.HTTPError as e:
            out.update(status=e.code, error="HTTP %d" % e.code, server=(e.headers.get("Server") or "") if e.headers else "")
            continue
        except Exception as e:  # noqa: BLE001
            out["error"] = human_error(e)
            continue
        t = body.decode("utf-8", "replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", t, re.I | re.S)
        out.update(ok=True, url=final, status=st, error="", server=h.get("Server") or "",
                   title=re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:120] if m else "",
                   password=bool(re.search(r"<input[^>]+type\s*=\s*[\"']?password", t, re.I)),
                   card=bool(re.search(r"autocomplete\s*=\s*[\"']?cc-|name\s*=\s*[\"']?(card_?number|cvv|cvc)\b", t, re.I)))
        break
    return out


def age_days(created):
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)", created or "")
    if not m:
        return None
    try:
        return (dt.date.today() - dt.date(*map(int, m.groups()))).days
    except ValueError:
        return None


def choose_category(page, blocked, days):
    """The type is a suggestion with its reason written next to it."""
    young = days is not None and days < 180
    form = "поле для пароля" if page["password"] else "поле для картки" if page["card"] else ""
    if form and (blocked or young):
        why = [form] + (["у списках загроз: " + ", ".join(blocked)] if blocked else [])
        if young:
            why.append("домену %d дн." % days)
        return "phishing", "Фішинг", "; ".join(why)
    if blocked:
        return "threat", "Фішинг або шкідливе ПЗ", "у списках загроз: " + ", ".join(blocked)
    return "general", "Не визначено: опишіть порушення", "автоматичних ознак недостатньо"


# --------------------------------------------------------------------------
# Putting it together
# --------------------------------------------------------------------------
def form_for(*texts):
    hay = " ".join(t for t in texts if t).lower()
    for pat, url in FORMS:
        if re.search(pat, hay):
            return url
    return ""


def mail_ok(email):
    """True / False / None: does the address's domain accept mail at all."""
    d = email.rsplit("@", 1)[1]
    try:
        mx = dns(d, "MX")
        if mx:
            return mx != ["0"] and mx != ["0 "]
        return bool(dns(d, "A"))
    except Exception:  # noqa: BLE001
        return None


def recipient(step, role, key, org="", emails=None, phones=None, form="", note="", draft=True):
    return {"step": step, "role": role, "key": key, "org": org, "emails": [dict(e) for e in emails or []],
            "phones": list(phones or [])[:3], "form": form, "note": note, "draft": draft}


def guess_email(domain):
    return {"email": "abuse@" + domain, "sources": ["стандартна адреса, RFC 2142"], "n": 0,
            "level": "guess", "generic": False}


def origin_hints(domain):
    """Possible real server behind a proxy. Always shown as a guess."""
    found = {}
    names = ["mail", "webmail", "cpanel", "ftp", "direct", "server"]
    with cf.ThreadPoolExecutor(6) as ex:
        wild = dns_safe("abusemap-%d.%s" % (random.randrange(10 ** 8), domain), "A")
        for n, ips in zip(names, ex.map(lambda x: dns_safe(x + "." + domain, "A"), names)):
            for ip in ips:
                if ip not in wild:
                    found.setdefault(ip, "%s.%s" % (n, domain))
    for t in dns_safe(domain, "TXT"):
        if t.lower().startswith("v=spf1"):
            for ip in re.findall(r"ip4:(\d+\.\d+\.\d+\.\d+)(?:/32)?(?=\s|$)", t):
                found.setdefault(ip, "SPF")
    out = []
    for ip, where in list(found.items())[:4]:
        if is_global_ip(ip):
            info = lookup_ip(ip)
            if not info["cdn"]:
                out.append(dict(info, where=where))
    return out


def analyze(item):
    host = item["host"]
    r = {"host": host, "urls": item["urls"], "is_ip": item["is_ip"], "warnings": [], "recipients": [],
         "domain": None, "ips": [], "ns": [], "hints": [], "platform": "", "registered_name": host}
    platform = None
    if item["is_ip"]:
        ips = [host]
    else:
        reg, platform = split_host(host)
        r["registered_name"] = reg
        ips = dns_safe(host, "A") + dns_safe(host, "AAAA")[:1]
        if not ips and host == reg:
            ips = dns_safe("www." + host, "A")
    ips = [i for i in uniq(ips) if is_global_ip(i)][:3]

    with cf.ThreadPoolExecutor(8) as ex:
        f_dom = ex.submit(lookup_domain, r["registered_name"]) if not item["is_ip"] and not platform else None
        f_ips = [ex.submit(lookup_ip, i) for i in ips]
        f_page = ex.submit(fetch_page, host, item["urls"]) if ips else None
        f_q9 = ex.submit(quad9_blocks, host) if ips and not item["is_ip"] else None
        f_cf = ex.submit(cf_blocks, host) if ips and not item["is_ip"] else None
        f_us = ex.submit(urlscan, host) if not item["is_ip"] else None
        dom = f_dom.result() if f_dom else None
        r["domain"], r["ips"] = dom, [dict(f.result()) for f in f_ips]
        page = f_page.result() if f_page else {"ok": False, "url": "", "title": "", "password": False, "card": False,
                                              "server": "", "error": "немає IP-адреси", "status": 0}
        blocked = [n for n, f in (("Quad9", f_q9), ("Cloudflare 1.1.1.2", f_cf)) if f and f.result()]
        r["urlscan"] = f_us.result() if f_us else ""
    r["page"], r["blocked"] = page, blocked
    days = age_days(dom["created"]) if dom else None
    r["age_days"] = days
    r["category"], r["category_name"], r["category_why"] = choose_category(page, blocked, days)

    if page["server"].lower() == "cloudflare":
        for i in r["ips"]:
            i["cdn"] = i["cdn"] or "Cloudflare"
    cdn = next((i["cdn"] for i in r["ips"] if i["cdn"]), "")
    r["cdn"] = cdn
    rec = r["recipients"]

    if dom and not dom["registered"]:
        r["warnings"].append("Домен не зареєстрований або його вже видалено. Скаржитися нема на що.")
        return finish(r)
    if not ips:
        r["warnings"].append("Сайт зараз не має IP-адреси: він вимкнений, заблокований або ще не запущений. "
                             "Актуальними лишаються реєстратор і DNS.")

    # Step 1: those who can act right now
    if platform:
        known = next((v for k, v in PLATFORMS.items() if platform == k or platform.endswith("." + k)), None)
        r["platform"] = known[0] if known else platform
        rec.append(recipient(1, "Платформа", "platform", r["platform"],
                             [] if known else [guess_email(r["registered_name"])], form=known[1] if known else "",
                             note="Сторінка живе на чужому домені %s, тому її видаляє платформа, "
                                  "а не реєстратор." % platform))
    if dom:
        emails = list(dom["emails"])
        note = ""
        if dom["conflict"]:
            note = "Джерела називають різних реєстраторів: домен могли щойно перенести. Перевірте перед відправкою."
        elif emails and emails[0]["generic"]:
            note = "Це загальна пошта реєстратора: окремої abuse-адреси джерела не дали."
        elif not emails:
            note = "Abuse-адресу не знайдено в жодному джерелі. Шукайте сторінку Report abuse на сайті реєстратора."
        rec.append(recipient(1, "Реєстратор", "registrar", dom["registrar"], emails, dom["phones"],
                             form_for(dom["registrar"], *[e["email"].rsplit("@", 1)[1] for e in emails[:1]]), note))
    seen = set()
    for i in r["ips"]:
        key = i["cdn"] or (i["emails"][0]["email"] if i["emails"] else i["org"])
        if key in seen:
            continue
        seen.add(key)
        if i["cdn"]:
            note = ("Це проксі, а не хостинг. У відповідь на повну скаргу Cloudflare повідомляє, хто справжній хостер: "
                    "після цього напишіть і йому." if i["cdn"] == "Cloudflare" else
                    "Це проксі/CDN. Попросіть у скарзі назвати справжнього хостера.")
            rec.append(recipient(1, "CDN / проксі", "cdn", i["cdn"], cdn_emails(i), [], form_for(i["cdn"]), note))
        else:
            rec.append(recipient(1, "Хостинг", "hosting", i["org"], i["emails"], i["phones"],
                                 form_for(i["org"], i["as_name"], *[e["email"].rsplit("@", 1)[1] for e in i["emails"][:1]]),
                                 "" if i["emails"] else "Джерела не дали abuse-адреси для цієї мережі."))

    # Step 2: escalation
    if cdn and not platform and not item["is_ip"]:
        r["hints"] = origin_hints(r["registered_name"])
        for h in r["hints"][:2]:
            rec.append(recipient(2, "Можливий справжній хостинг", "hint", h["org"], h["emails"], h["phones"], "",
                                 "Припущення: IP %s знайдено через %s. Це може бути лише поштовий сервер. "
                                 "Спершу дочекайтеся відповіді CDN." % (h["ip"], h["where"]), draft=False))
    if dom:
        groups = {}
        for ns in dns_safe(r["registered_name"], "NS")[:8]:
            groups.setdefault(split_host(ns.lower())[0], []).append(ns.lower())
        r["ns"] = [n for v in groups.values() for n in v]
        for prov, hosts in list(groups.items())[:3]:
            ip = next(iter(dns_safe(hosts[0], "A")), "")
            info = lookup_ip(ip) if ip and is_global_ip(ip) else None
            own = prov == r["registered_name"]
            emails = [] if own else [guess_email(prov)]
            if info:
                net = {e["email"] for e in info["emails"]}
                emails = [e for e in emails if e["email"] not in net and "cloudflare" not in prov] + info["emails"]
            rec.append(recipient(2, "DNS-провайдер", "dns", prov, emails, [], form_for(prov),
                                 "Сервери імен: %s. Адреси з реєстрів IP належать мережі, де вони стоять." % ", ".join(hosts[:4])))
        for i in r["ips"][:1]:
            if i["asn"] and not i["cdn"]:
                for u in upstreams(i["asn"]):
                    rec.append(recipient(2, "Вищий провайдер", "upstream", "%s (AS%d)" % (u["name"], u["asn"]), u["emails"],
                                         note="Писати, лише якщо хостинг ігнорує скарги. Додайте номери попередніх звернень.",
                                         draft=False))
        gtld = len(dom["tld"]) != 2 and not (dom["tld"].startswith("xn--") and not dom["iana_id"])
        rec.append(recipient(2, "Реєстр зони .%s" % dom["tld"], "registry", dom["registry"] or "див. сторінку IANA",
                             form="https://www.iana.org/domains/root/db/%s.html" % dom["tld"],
                             note="Якщо реєстратор не реагує. За посиланням: сайт реєстру та його контакти.", draft=False))
        if gtld:
            rec.append(recipient(3, "ICANN Compliance", "icann", "ICANN", form="https://www.icann.org/compliance/complaint",
                                 note="Тільки після скарги реєстратору. Додайте її копію та дату. "
                                      "Підходить для фішингу, malware, ботнетів і фармінгу.", draft=False))
    return finish(r)


def finish(r):
    """Merge equal contacts, check mail domains, add the search/browser steps."""
    merged, by_mail = [], {}
    for x in r["recipients"]:
        for e in x["emails"]:
            # Never lead with an address that belongs to the reported site itself.
            dom = e["email"].rsplit("@", 1)[1]
            e["own"] = not r["platform"] and (dom == r["registered_name"] or dom.endswith("." + r["registered_name"]))
        x["emails"].sort(key=lambda e: e["own"])
        if x["emails"] and x["emails"][0]["own"]:
            x["note"] = (x["note"] + " Знайдена адреса належить самому сайту: скарга потрапить до його власника.").strip()
        top = x["emails"][0]["email"] if x["emails"] and x["emails"][0]["level"] != "guess" else ""
        if top and top in by_mail and x["key"] in ("dns", "hosting", "cdn"):
            y = by_mail[top]
            if x["role"] not in y["role"]:
                y["role"] += " + " + x["role"]
            y["form"] = y["form"] or x["form"]
            continue
        if top:
            by_mail[top] = x
        merged.append(x)
    for x in merged:
        x["emails"] = x["emails"][:4]
        for e in x["emails"]:
            e["mx"] = mail_ok(e["email"])
        x["emails"].sort(key=lambda e: (e["own"], e["mx"] is False))
    r["recipients"] = sorted(merged, key=lambda x: x["step"])
    return r


GOOGLE = [
    ("Google Safe Browsing", "https://support.google.com/websearch/contact/safe_browsing",
     "Фішинг і шкідливе ПЗ. Дає червоне попередження в Chrome, Firefox і Safari."),
    ("Google Search: спам", "https://developers.google.com/search/help/report-quality-issues",
     "Спам та обман у пошуку. Впливає опосередковано."),
    ("Google: юридична скарга", "https://support.google.com/legal/answer/3110420",
     "Авторське право, торгова марка, порушення закону. Прибирає з пошуку конкретні URL, а не весь домен."),
]
OTHERS = [
    ("Microsoft SmartScreen (Edge, Bing)", "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site-guest", "Фішинг і шкідливе ПЗ."),
    ("Netcraft", "https://report.netcraft.com/report", "Перевіряють і передають далі у блок-списки."),
    ("APWG", "mailto:reportphishing@apwg.org", "Фішинг, спільна база індустрії."),
    ("CERT-UA", "mailto:incidents@cert.gov.ua", "Якщо атака стосується України."),
    ("Кіберполіція України", "https://ticket.cyberpolice.gov.ua/", "Якщо є постраждалі або збитки."),
]

ASKS = {
    "registrar": "Please investigate and, if the abuse is confirmed, suspend the domain name (clientHold).",
    "hosting": "Please investigate and, if the abuse is confirmed, disable the content on your network.",
    "cdn": "Please act on this content, forward the report to the hosting provider, and tell us who the hosting provider is.",
    "platform": "Please investigate and, if the abuse is confirmed, remove the site and the account behind it.",
    "dns": "Please investigate and, if the abuse is confirmed, stop providing DNS service for this domain.",
}
CAT_EN = {"phishing": "suspected phishing", "threat": "suspected phishing or malware", "general": "abuse"}


def defang(u):
    return re.sub(r"^http", "hxxp", u).replace(".", "[.]")


def make_draft(r, x):
    target = r["host"]
    url = r["urls"][0] if r["urls"] else (r["page"]["url"] if r["page"]["ok"] else "")
    lines = ["Hello,", "", "I am reporting %s involving %s." % (CAT_EN[r["category"]], defang(target)), ""]
    lines.append("What happens on the site: [ADD 1-2 SENTENCES: who is harmed and how, which brand is copied]")
    lines += ["", "Details:"]
    for u in (r["urls"][:10] or ([url] if url else [])):
        lines.append("- URL: " + defang(u))
    if r["ips"]:
        lines.append("- IP: " + ", ".join(i["ip"] for i in r["ips"]))
    d = r["domain"]
    if d and d["registrar"]:
        lines.append("- Registrar: %s%s" % (d["registrar"], " (IANA ID %s)" % d["iana_id"] if d["iana_id"] else ""))
    if d and d["created"]:
        lines.append("- Domain created: " + d["created"])
    if r["page"]["password"]:
        lines.append("- The page asks for a password")
    if r["page"]["card"]:
        lines.append("- The page asks for payment card data")
    if r["blocked"]:
        lines.append("- Blocked as malicious by: " + ", ".join(r["blocked"]))
    if r["urlscan"]:
        lines.append("- Public scan: " + r["urlscan"])
    lines.append("- Checked: " + dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    lines += ["- Evidence: [ATTACH A SCREENSHOT]", "", ASKS[x["key"]],
              "Please confirm receipt and send me a case number.", "", "Regards,", "[YOUR NAME, ORGANISATION]"]
    return "Abuse report: %s (%s)" % (defang(target), CAT_EN[r["category"]]), "\n".join(lines)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
LEVEL = {"confirmed": "підтверджено", "single": "одне джерело", "guess": "припущення"}
E = lambda s: html.escape(str(s if s is not None else ""), quote=True)  # noqa: E731

CSS = """
:root{--bg:#f6f7f8;--card:#fff;--ink:#15202b;--mut:#5b6875;--line:#dde2e7;--acc:#0b5cad;--ok:#1a7a43;--okb:#e3f4e9;
--one:#8a5a00;--oneb:#fdf1d7;--gs:#6b7280;--gsb:#eceef1;--bad:#b3261e;--badb:#fde7e5}
@media(prefers-color-scheme:dark){:root{--bg:#12171c;--card:#1b2229;--ink:#e8edf2;--mut:#9aa8b5;--line:#303a44;--acc:#7db8f5;
--ok:#7fd6a0;--okb:#17382a;--one:#f0c36a;--oneb:#3d3015;--gs:#b4bdc7;--gsb:#2b343d;--bad:#ff9d94;--badb:#45201d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1040px;margin:0 auto;padding:28px 18px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:21px;margin:0;overflow-wrap:anywhere}
h3{font-size:16px;margin:26px 0 8px}p{margin:6px 0}a{color:var(--acc)}.mut{color:var(--mut)}.sm{font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:18px 20px;margin:18px 0}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14.5px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:13px}.tag{display:inline-block;font-size:12.5px;padding:1px 7px;border-radius:4px;white-space:nowrap}
.confirmed{color:var(--ok);background:var(--okb)}.single{color:var(--one);background:var(--oneb)}.guess{color:var(--gs);background:var(--gsb)}.bad{color:var(--bad);background:var(--badb)}
.warn{background:var(--badb);color:var(--bad);padding:10px 14px;border-radius:6px;margin:12px 0}
.rec{border:1px solid var(--line);border-radius:6px;padding:12px 14px;margin:10px 0}.rec b{font-size:16px}.mail{margin:5px 0;overflow-wrap:anywhere}
summary{cursor:pointer;color:var(--acc);margin-top:8px}summary.top{color:var(--ink);margin:0}
textarea{width:100%;height:330px;margin-top:8px;font:13.5px/1.45 ui-monospace,Consolas,monospace;background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:10px}
button,.btn{font:inherit;font-size:14px;padding:6px 12px;border:1px solid var(--acc);border-radius:6px;background:transparent;color:var(--acc);cursor:pointer;text-decoration:none;display:inline-block;margin:6px 6px 0 0}
dl{display:grid;grid-template-columns:minmax(130px,210px) 1fr;gap:5px 14px;margin:8px 0}dt{color:var(--mut)}dd{margin:0;overflow-wrap:anywhere}
@media(max-width:560px){dl{grid-template-columns:1fr;gap:0}dd{margin-bottom:8px}}
"""
JS = """
document.addEventListener('click',function(e){var b=e.target.closest('[data-copy]');if(!b)return;
var t=document.getElementById(b.dataset.copy);var s=t.value!==undefined?t.value:t.textContent;
function done(){var o=b.textContent;b.textContent='Скопійовано';setTimeout(function(){b.textContent=o},1500)}
if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(s).then(done)}
else{var a=document.createElement('textarea');a.value=s;document.body.appendChild(a);a.select();document.execCommand('copy');a.remove();done()}});
"""


def tag(cls, text):
    return '<span class="tag %s">%s</span>' % (cls, E(text))


def mail_html(e):
    s = '<div class="mail"><strong>%s</strong> %s <span class="mut sm">%s</span>' % (
        E(e["email"]), tag(e["level"], LEVEL[e["level"]] + (": %d" % e["n"] if e["n"] > 1 else "")), E(", ".join(e["sources"])))
    if e.get("own"):
        s += " " + tag("bad", "адреса самого сайту")
    if e.get("mx") is False:
        s += " " + tag("bad", "домен не приймає пошту")
    return s + "</div>"


def rec_html(r, x, uid):
    h = ['<div class="rec"><b>%s</b>%s' % (E(x["role"]), " · " + E(x["org"]) if x["org"] else "")]
    h += [mail_html(e) for e in x["emails"]]
    if x["phones"]:
        h.append('<div class="mail mut sm">Тел.: %s</div>' % E(", ".join(x["phones"])))
    if x["note"]:
        h.append('<p class="mut sm">%s</p>' % E(x["note"]))
    if x["form"]:
        h.append('<a class="btn" href="%s" target="_blank" rel="noopener noreferrer">%s</a>' % (
            E(x["form"]), "Сторінка реєстру" if x["key"] == "registry" else "Відкрити форму"))
    if x["draft"] and x["key"] in ASKS:
        subj, body = make_draft(r, x)
        good = [e["email"] for e in x["emails"] if e.get("mx") is not False and not e.get("own")]
        if good:
            q = "mailto:%s?subject=%s&body=%s" % (urllib.parse.quote(good[0], safe="@"), urllib.parse.quote(subj),
                                                 urllib.parse.quote(body.replace("\n", "\r\n")))
            if len(q) > 1900:   # longer links fail silently on Windows
                q = q.split("&body=")[0]
            h.append('<a class="btn" href="%s">Написати листа</a>' % E(q))
        h.append('<details><summary>Чернетка скарги</summary><textarea id="%s" readonly>Subject: %s\n\n%s</textarea>'
                 '<button data-copy="%s">Копіювати</button></details>' % (uid, E(subj), E(body), uid))
    return "".join(h) + "</div>"


def src_rows(sources):
    out = []
    for s in sources:
        res = tag("confirmed", "відповів") if s["ok"] else tag("guess", s["error"] or "немає даних")
        out.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            E(s["service"]), res, E(s["registrar"] + (" (ID %s)" % s["iana_id"] if s["iana_id"] else "")),
            E(", ".join(s["emails"]) or "—")))
    return "".join(out)


def domain_html(r, n, many):
    if r.get("fatal"):
        return '<section class="card" id="d%d"><h2>%s</h2><div class="warn">%s</div></section>' % (n, E(r["host"]), E(r["fatal"]))
    d, p = r["domain"], r["page"]
    h = ['<section class="card" id="d%d"><details%s><summary class="top"><h2 style="display:inline">%s</h2></summary>'
         % (n, "" if many else " open", E(r["host"]))]
    h += ['<div class="warn">%s</div>' % E(w) for w in r["warnings"]]
    titles = {1: "1. Надіслати зараз", 2: "2. Якщо кілька днів немає реакції", 3: "3. Остання інстанція"}
    for step in (1, 2, 3):
        xs = [x for x in r["recipients"] if x["step"] == step]
        if step == 2 and not (d and not d["registered"]):
            h.append("<h3>Паралельно: прибрати з Google та браузерів</h3><div class='scroll'><table>")
            for name, url, note in GOOGLE + OTHERS:
                label = url.replace("mailto:", "") if url.startswith("mailto:") else "Відкрити форму"
                h.append('<tr><td>%s</td><td><a href="%s" target="_blank" rel="noopener noreferrer">%s</a></td>'
                         '<td class="mut">%s</td></tr>' % (E(name), E(url), E(label), E(note)))
            h.append("</table></div>")
        if xs:
            h.append("<h3>%s</h3>" % titles[step])
            h += [rec_html(r, x, "t%d_%d_%d" % (n, step, k)) for k, x in enumerate(xs)]
    auto = [("Ціль", "IP-адреса" if r["is_ip"] else "сторінка на платформі " + r["platform"] if r["platform"] else "домен " + r["registered_name"]),
            ("Тип порушення", "%s (%s)" % (r["category_name"], r["category_why"])),
            ("URL у скарзі", ", ".join(r["urls"]) or p["url"] or "немає: сайт не відповів")]
    if d:
        auto += [("Реєстратор", "%s%s" % (d["registrar"] or "не визначено", ", IANA ID " + d["iana_id"] if d["iana_id"] else "")),
                 ("Дата реєстрації", (d["created"] or "невідома") + (" (%d дн.)" % r["age_days"] if r["age_days"] is not None else "")),
                 ("Статуси", ", ".join(d["status"]) or "невідомі")]
    auto += [("Сервер", "; ".join("%s, AS%d %s %s" % (i["ip"], i["asn"], i["as_name"] or i["org"], i["country"]) for i in r["ips"]) or "немає"),
             ("За проксі / CDN", r["cdn"] or "ні"), ("Сервери імен", ", ".join(r["ns"]) or "—"),
             ("Відповідь сайту", ("«%s»" % p["title"] if p["title"] else "HTTP %d" % p["status"]) if p["ok"] else p["error"]),
             ("Списки загроз", ", ".join(r["blocked"]) or "Quad9 і Cloudflare 1.1.1.2: немає")]
    h.append("<h3>Параметри, вибрані автоматично</h3><dl>%s</dl>" % "".join("<dt>%s</dt><dd>%s</dd>" % (E(a), E(b)) for a, b in auto))
    if r["urlscan"]:
        h.append('<p><a href="%s" target="_blank" rel="noopener noreferrer">Публічний скан на urlscan.io</a></p>' % E(r["urlscan"]))
    h.append("<details><summary>Що відповів кожен сервіс</summary><div class='scroll'><table>"
             "<tr><th>Сервіс</th><th>Стан</th><th>Організація</th><th>Abuse-адреса</th></tr>")
    if d:
        h.append(src_rows(d["sources"]))
    for i in r["ips"]:
        h.append('<tr><th colspan="4">IP %s</th></tr>%s' % (E(i["ip"]), src_rows(i["sources"])))
    h.append("</table></div></details></details></section>")
    return "".join(h)


def best(r, *keys):
    for x in r["recipients"]:
        if x["key"] in keys:
            if x["emails"]:
                return x["org"], x["emails"][0]
            return x["org"], None
    return "", None


def summary_cell(r, *keys):
    org, e = best(r, *keys)
    if not org and not e:
        return "—"
    return E(org) + ("<br>%s %s" % (E(e["email"]), tag("bad", "адреса самого сайту") if e.get("own") else tag(e["level"], LEVEL[e["level"]])) if e else "")


def render_html(results, stamp):
    many = len(results) > 1
    h = ['<!DOCTYPE html><html lang="uk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
         '<meta name="referrer" content="no-referrer"><title>abusemap: %s</title><style>%s</style></head><body><main>'
         % (E(results[0]["host"] if not many else "%d доменів" % len(results)), CSS)]
    h.append('<h1>Куди скаржитися</h1><p class="mut">abusemap %s · %s · перевірено: %d</p>' % (VERSION, E(stamp), len(results)))
    h.append('<p class="sm">%s ту саму адресу дали щонайменше дві служби. %s знайдено лише в одній. %s стандартна адреса, '
             'якої ніхто не підтвердив.</p>' % (tag("confirmed", "підтверджено"), tag("single", "одне джерело"), tag("guess", "припущення")))
    h.append('<p class="sm mut">Програма нічого не надсилає. Перед відправкою заповніть місця у [ДУЖКАХ] та додайте знімок екрана: '
             'скарги без доказів зазвичай відхиляють.</p>')
    if many:
        h.append('<div class="card scroll"><table><tr><th>Домен</th><th>Реєстратор</th><th>Хостинг / CDN</th><th>Тип</th></tr>')
        for n, r in enumerate(results):
            if r.get("fatal"):
                h.append('<tr><td>%s</td><td colspan="3">%s</td></tr>' % (E(r["host"]), E(r["fatal"])))
                continue
            h.append('<tr><td><a href="#d%d" onclick="document.querySelector(\'#d%d details\').open=true">%s</a></td><td>%s</td><td>%s</td><td>%s</td></tr>'
                     % (n, n, E(r["host"]), summary_cell(r, "registrar", "platform"), summary_cell(r, "hosting", "cdn"),
                        E(r["category_name"].split(":")[0])))
        h.append("</table></div>")
    h += [domain_html(r, n, many) for n, r in enumerate(results)]
    h.append("</main><script>%s</script></body></html>" % JS)
    return "".join(h)


def csv_safe(v):
    v = str(v)
    if v[:1] in "=+-@\t\r" and not re.match(r"^\+[\d.\-() ]+$", v):
        return "'" + v
    return v


def write_csv(path, results):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:   # BOM: Excel reads Cyrillic
        w = csv.writer(f)
        w.writerow(["Домен", "Крок", "Кому", "Організація", "Email", "Надійність", "Джерела", "Форма", "Телефон", "Тип порушення"])
        for r in results:
            if r.get("fatal"):
                w.writerow([r["host"], "", "", "", "", r["fatal"]])
                continue
            for x in r["recipients"]:
                for e in x["emails"] or [None]:
                    w.writerow([csv_safe(v) for v in (
                        r["host"], x["step"], x["role"], x["org"], e["email"] if e else "",
                        ("адреса самого сайту" if e.get("own") else LEVEL[e["level"]]) if e else "",
                        ", ".join(e["sources"]) if e else "", x["form"], ", ".join(x["phones"]), r["category_name"])])


def print_summary(r):
    if r.get("fatal"):
        print("  %-32s %s" % (r["host"], r["fatal"]))
        return
    print("\n  " + r["host"])
    for w in r["warnings"]:
        print("    ! " + w)
    for x in r["recipients"]:
        if x["step"] != 1:
            continue
        e = x["emails"][0] if x["emails"] else None
        where = "%s (%s)" % (e["email"], "адреса самого сайту" if e.get("own") else LEVEL[e["level"]]) if e else x["form"] or "адресу не знайдено"
        print("    %-14s %s -> %s" % (x["role"], x["org"], where))


def safe_analyze(item):
    try:
        return analyze(item)
    except Exception as e:  # noqa: BLE001 - one bad domain must not stop the list
        if os.environ.get("ABUSEMAP_DEBUG"):
            raise
        return {"host": item["host"], "fatal": "Не вдалося перевірити: %s" % (human_error(e))}


def online():
    try:
        dns("iana.org", "A")
        return True
    except Exception:  # noqa: BLE001
        return False


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-h", "--help", "/?", "help"):
        print("Просто наберіть: abusemap\nАбо одразу: abusemap evil.com інший.com   чи   abusemap список.txt")
        return 0
    if argv and argv[0] in ("-v", "--version"):
        print("abusemap " + VERSION)
        return 0
    items = list(collect_input(argv).values())
    if not items:
        print("Не знайшов жодного домену.")
        return 1
    if not online():
        print("Немає доступу до інтернету (або мережа блокує dns.google і cloudflare-dns.com).")
        return 2
    icann = load_psl()[0]
    if len(icann) > 1000:   # full list available: drop things like "report.csv"
        for it in [i for i in items if not i["is_ip"] and i["host"].rsplit(".", 1)[1] not in icann]:
            print("  Пропускаю, такої зони не існує: %s" % it["host"])
            items.remove(it)
        if not items:
            return 1
    total = len(items)
    print("\nПеревіряю: %d" % total)
    results = [None] * total
    done = 0
    with cf.ThreadPoolExecutor(DOMAIN_WORKERS) as ex:
        futs = {ex.submit(safe_analyze, it): n for n, it in enumerate(items)}
        try:
            for f in cf.as_completed(futs):
                results[futs[f]] = f.result()
                done += 1
                print("  [%d/%d] %s" % (done, total, items[futs[f]]["host"]), flush=True)
        except KeyboardInterrupt:
            for f in futs:
                f.cancel()
            results = [x for x in results if x]
            print("\nЗупинено. Зберігаю те, що вже готово.")
            if not results:
                return 130
    if total <= 10:
        for r in results:
            print_summary(r)
    now = dt.datetime.now()
    folder = OUT_DIR / now.strftime("%Y-%m-%d_%H-%M-%S")
    folder.mkdir(parents=True, exist_ok=True)
    report = folder / "report.html"
    report.write_text(render_html(results, now.strftime("%Y-%m-%d %H:%M")), "utf-8")
    write_csv(folder / "contacts.csv", results)
    (folder / "data.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), "utf-8")
    print("\nГотово. Звіт: %s" % report)
    print("Таблиця для Excel: %s" % (folder / "contacts.csv"))
    if sys.stdout.isatty() and not os.environ.get("ABUSEMAP_NO_OPEN"):
        try:
            webbrowser.open(report.as_uri())
        except Exception:  # noqa: BLE001
            pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
