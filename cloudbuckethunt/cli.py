"""CloudBucketHunt — storage buckets of an organisation on AWS S3, Google Cloud Storage and Azure Blob Storage: names
generated from company keywords and domains (or taken from CNAMEs SubdomainHunt found), then for each one whether it
exists, is private, lists publicly, and what the listing exposes (backups, dumps, keys, configs). Anonymous requests
only. The write test (--check-write) uploads one marker object and deletes it again: use it only on buckets the client
confirmed are theirs."""
from __future__ import annotations

import concurrent.futures as cf
import re
import xml.etree.ElementTree as ET

from . import __version__
from . import _core as core
from . import _recon as recon
from . import _sensitive as sensitive
from . import _web as web

SUFFIXES = ["", "backup", "backups", "bak", "dev", "development", "prod", "production", "stage", "staging", "test", "qa", "uat",
            "static", "assets", "media", "images", "img", "files", "uploads", "upload", "public", "private", "data", "db",
            "database", "logs", "log", "archive", "archives", "docs", "documents", "cdn", "www", "web", "website", "app",
            "api", "internal", "export", "exports", "reports", "config", "configs", "terraform", "tfstate", "builds", "artifacts",
            "releases", "downloads", "share", "shared", "storage", "temp", "tmp", "old", "secure", "hr", "finance", "marketing"]
SEPARATORS = ["-", ".", ""]
AZURE_CONTAINERS = ["public", "backup", "backups", "data", "files", "images", "media", "assets", "static", "uploads", "logs", "web",
                    "$web", "documents", "docs", "export", "exports", "archive", "dev", "test", "prod", "share", "content", "downloads"]
SENSITIVE_EXT = re.compile(r"\.(?:sql|sql\.gz|dump|bak|backup|old|zip|tar|tar\.gz|tgz|7z|rar|env|pem|key|pfx|p12|kdbx|csv|xlsx?|"
                           r"tfstate|ovpn|mdb|sqlite|db|log|json|ya?ml|conf|config|ini)$", re.I)
COLUMNS = [("provider", "PROVIDER"), ("bucket", "BUCKET"), ("state", "STATE"), ("objects", "OBJECTS"), ("sensitive", "SENSITIVE"), ("url", "URL")]
S3_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
AZ_ACCOUNT = re.compile(r"^[a-z0-9]{3,24}$")


def base_words(targets: list, rows: list) -> list:
    words = []
    for t in targets:
        t = t.strip().lower()
        if not t:
            continue
        if "." in t and not web.is_ip(t):
            reg = recon.registrable(t)
            label = reg.split(".")[0]
            words += [label, reg.replace(".", "-")]
        else:
            words.append(re.sub(r"[^a-z0-9-]+", "-", t).strip("-"))
    return list(dict.fromkeys(w for w in words if w))


def candidates(words: list, suffixes: list) -> list:
    out = []
    for w in words:
        for suf in suffixes:
            if not suf:
                out.append(w)
                continue
            for sep in SEPARATORS:
                out += [w + sep + suf, suf + sep + w]
    return list(dict.fromkeys(n for n in out if S3_NAME.match(n) and ".." not in n))


def from_cnames(rows: list) -> list:
    """(provider, bucket) pairs from CNAME targets in a SubdomainHunt / TakeoverCheck report."""
    out = []
    for r in rows:
        for c in (r.get("cnames") or ([r["cname"]] if r.get("cname") else [])):
            c = str(c).lower().rstrip(".")
            m = re.match(r"^(.+?)\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$", c) or re.match(r"^(.+?)\.s3-website[.-][a-z0-9-]+\.amazonaws\.com$", c)
            if m:
                out.append(("s3", m.group(1)))
            m = re.match(r"^([a-z0-9]+)\.blob\.core\.windows\.net$", c)
            if m:
                out.append(("azure", m.group(1)))
            if c.endswith(".storage.googleapis.com"):
                out.append(("gcs", c[:-len(".storage.googleapis.com")]))
    return out


def keys_of(body: bytes) -> list:
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return []
    keys = []
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag in ("Key", "Name") and el.text and el is not root:
            keys.append(el.text)
    return keys


def sensitive_keys(keys: list) -> list:
    out = []
    for k in keys:
        name = k.rstrip("/").split("/")[-1]
        why = sensitive.classify(name) or ("data file" if SENSITIVE_EXT.search(name) else None)
        if why:
            out.append({"key": k, "why": why})
    return out


class Hunter:
    def __init__(self, args):
        self.args = args
        self.hdr = web.headers_from(args)

    def get(self, url, method="GET", body=b""):
        return web.try_fetch(url, method=method, body=body, headers=dict(self.hdr), timeout=self.args.timeout, follow=0, limit=4 << 20)

    def s3(self, name: str):
        url = "https://%s.s3.amazonaws.com/" % name if "." not in name else "https://s3.amazonaws.com/%s/" % name
        r = self.get(url)
        if r is None:
            return None
        code = re.search(rb"<Code>([^<]+)</Code>", r.body)
        code = code.group(1).decode() if code else ""
        region = r.header("x-amz-bucket-region") or ""
        if r.status in (301, 307) or code in ("PermanentRedirect", "TemporaryRedirect", "AuthorizationHeaderMalformed"):
            if region and not self.args.no_follow_region:
                url = "https://%s.s3.%s.amazonaws.com/" % (name, region)
                r2 = self.get(url)
                if r2 is not None:
                    r, code = r2, (re.search(rb"<Code>([^<]+)</Code>", r2.body) or [b"", b""])[1]
                    code = code.decode() if isinstance(code, bytes) else code
        if code == "NoSuchBucket" or (r.status == 404 and not code):
            return None
        return self.judge("s3", name, url, r, code, region)

    def gcs(self, name: str):
        url = "https://storage.googleapis.com/%s/" % name
        r = self.get(url)
        if r is None:
            return None
        code = re.search(rb"<Code>([^<]+)</Code>", r.body)
        code = code.group(1).decode() if code else ""
        if r.status == 404 or code == "NoSuchBucket":
            return None
        return self.judge("gcs", name, url, r, code, "")

    def azure(self, account: str):
        if not AZ_ACCOUNT.match(account):
            return []
        host = "%s.blob.core.windows.net" % account
        if not web.resolve_host(host):
            return []
        out = [{"provider": "azure", "bucket": account, "state": "account exists", "objects": "", "sensitive": "", "url": "https://%s/" % host,
                "host": host, "keys": [], "sensitive_keys": []}]
        for cont in self.args.containers or AZURE_CONTAINERS:
            url = "https://%s/%s?restype=container&comp=list&maxresults=%d" % (host, cont, self.args.max_keys)
            r = self.get(url)
            if r is None or r.status != 200 or b"EnumerationResults" not in r.body:
                continue
            keys = keys_of(r.body)[:self.args.max_keys]
            sk = sensitive_keys(keys)
            out.append({"provider": "azure", "bucket": "%s/%s" % (account, cont), "state": "PUBLIC LIST", "objects": len(keys),
                        "sensitive": len(sk), "url": url.split("&maxresults")[0], "host": host, "keys": keys[:50], "sensitive_keys": sk[:50]})
        return out

    def judge(self, prov, name, url, r, code, region):
        row = {"provider": prov, "bucket": name, "state": "", "objects": "", "sensitive": "", "url": url, "host": web.parse_url(url).host,
               "region": region, "keys": [], "sensitive_keys": []}
        if r.status == 200 and (b"ListBucketResult" in r.body or b"<Contents>" in r.body):
            keys = keys_of(r.body)
            keys = [k for k in keys if k != name][:self.args.max_keys]
            sk = sensitive_keys(keys)
            row.update(state="PUBLIC LIST", objects=len(keys), sensitive=len(sk), keys=keys[:50], sensitive_keys=sk[:50])
        elif r.status == 403 or code in ("AccessDenied", "AllAccessDisabled"):
            row["state"] = "exists (private)" if code != "AllAccessDisabled" else "exists (disabled)"
        elif r.status == 200:
            row["state"] = "exists (website / object)"
        else:
            row["state"] = "exists (HTTP %d %s)" % (r.status, code)
        return row

    def write_test(self, row):
        """PUT one marker object and DELETE it; only with --check-write."""
        if row["provider"] not in ("s3", "gcs") or not row["state"].startswith(("PUBLIC", "exists")):
            return
        key = "cloudbuckethunt-write-test-%s.txt" % web.rand_token(10)
        url = row["url"].rstrip("/") + "/" + key
        r = self.get(url, method="PUT", body=b"cloudbuckethunt write test - safe to delete\n")
        if r is not None and r.status in (200, 201, 204):
            d = self.get(url, method="DELETE")
            row["write"] = "PUBLIC WRITE" + ("" if d is not None and d.status in (200, 202, 204) else " (marker %s left behind!)" % key)
            row["state"] += ", PUBLIC WRITE"


def findings_for(rows: list) -> list:
    out = []
    for r in rows:
        host = r["host"]
        if "write" in r:
            out.append(core.Finding(
                host, 443, "bucket-public-write", "Anyone can write to %s bucket %s" % (r["provider"].upper(), r["bucket"]), "critical",
                "An anonymous PUT of a marker object succeeded (%s). Attackers can plant malware, replace site files served from the bucket, "
                "or fill it up." % r["write"], {"url": r["url"], "write": r["write"]},
                "Remove public write from the bucket policy / ACL; turn on Block Public Access."))
        if r["state"].startswith("PUBLIC LIST"):
            sk = r["sensitive_keys"]
            sev = "high" if sk else "medium"
            out.append(core.Finding(
                host, 443, "bucket-public-list", "%s bucket %s lists publicly (%s objects%s)" % (
                    r["provider"].upper(), r["bucket"], r["objects"], ", %d sensitive" % len(sk) if sk else ""), sev,
                "An anonymous request lists the contents of %s.%s" % (r["url"], " Sensitive-looking objects: %s." % ", ".join(
                    "%s (%s)" % (s["key"], s["why"]) for s in sk[:12]) if sk else ""),
                {"url": r["url"], "objects": r["objects"], "sample": r["keys"][:20], "sensitive": sk[:30]},
                "Make the bucket private (Block Public Access / uniform access / container access level private); serve public "
                "files through a CDN with object-level access; rotate any secret found in it."))
    priv = [r for r in rows if r["state"].startswith("exists") or r["state"] == "account exists"]
    if rows:
        out.append(core.Finding(
            "cloud storage", None, "bucket-inventory", "%d bucket(s) / account(s) found, %d public" % (
                len(rows), len([r for r in rows if r["state"].startswith("PUBLIC")])), "info",
            "Existing but not listable: %s." % (", ".join("%s:%s" % (r["provider"], r["bucket"]) for r in priv[:40]) or "none"),
            {"buckets": [{"provider": r["provider"], "bucket": r["bucket"], "state": r["state"]} for r in rows]},
            "Confirm ownership with the client; private buckets can still allow anonymous reads of known object names."))
    return out


async def run(args) -> int:
    web.setup(args)
    if args.check_write:
        core.info("--check-write uploads and deletes a marker object: use it only on buckets the client confirmed are theirs", args.quiet)
    rows_in = []
    if args.from_results:
        for f in args.from_results:
            try:
                import json
                with open(f, encoding="utf-8") as fh:
                    rows_in += json.load(fh).get("results", [])
            except (OSError, ValueError) as e:
                raise core.TargetError("%s: %s" % (f, e))
    targets = list(args.targets or []) + [l for f in (args.input_list or []) for l in core.read_lines(f)]
    words = base_words(targets, rows_in)
    sufs = SUFFIXES if not args.wordlist else [""] + core.read_lines(args.wordlist)
    names = candidates(words, sufs)
    if args.names:
        names += [n.strip().lower() for n in core.read_lines(args.names) if n.strip()]
    direct = from_cnames(rows_in)
    if not names and not direct:
        raise core.TargetError("give company keywords or domains, --names FILE, or --from a SubdomainHunt report")
    providers = [p for p in args.providers.split(",") if p]
    jobs = [(p, n) for n in names for p in providers] + direct
    jobs = list(dict.fromkeys(jobs))
    excl = web.exclusions(args)
    jobs = [(p, n) for p, n in jobs if n not in excl]
    core.info("%d bucket candidate(s) × provider" % len(jobs), args.quiet)
    h = Hunter(args)

    def one(job):
        p, n = job
        try:
            if p == "s3":
                r = h.s3(n)
                return [r] if r else []
            if p == "gcs":
                r = h.gcs(n)
                return [r] if r else []
            if p == "azure":
                return h.azure(n.replace("-", "").replace(".", ""))
        except (OSError, ValueError) as e:
            core.debug("%s %s: %s" % (p, n, e))
        return []

    import asyncio

    def go():
        res = []
        with cf.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
            for got in ex.map(one, jobs):
                res += got
        if args.check_write:
            for r in res:
                h.write_test(r)
        return res
    rows = await asyncio.to_thread(go)
    seen, uniq = set(), []
    for r in rows:
        if (r["provider"], r["bucket"]) not in seen:
            seen.add((r["provider"], r["bucket"]))
            uniq.append(r)
    report = core.Report("cloudbuckethunt", __version__, targets=len(jobs))
    report.results = uniq
    report.findings = findings_for(uniq)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("cloudbuckethunt", "Find an organisation's AWS S3 / Google Cloud Storage / Azure Blob buckets from keywords and "
                         "domains, and check which exist, which list publicly and what sensitive objects they expose.", __version__,
                         epilog="examples:\n  cloudbuckethunt examplecorp example.com -o buckets.json\n"
                                "  cloudbuckethunt --from subdomainhunt.json examplecorp\n"
                                "  cloudbuckethunt --names buckets.txt --providers s3 --check-write   # client-owned buckets only")
    web.add_web_args(p)
    g = p.add_argument_group("buckets")
    g.add_argument("--providers", default="s3,gcs,azure", help="comma-separated: s3, gcs, azure (default all)")
    g.add_argument("-w", "--wordlist", metavar="FILE", help="suffixes to combine with the keywords (default: %d built in)" % len(SUFFIXES))
    g.add_argument("--names", metavar="FILE", help="exact bucket / account names to check")
    g.add_argument("--containers", action="append", metavar="NAME", help="Azure container names to try (default: %d common ones)" % len(AZURE_CONTAINERS))
    g.add_argument("--max-keys", type=int, default=1000, help="objects read from a public listing (default 1000)")
    g.add_argument("--no-follow-region", action="store_true", help="do not retry S3 buckets at their own region endpoint")
    g.add_argument("--check-write", action="store_true", help="try an anonymous PUT of a marker object (deleted afterwards) — client-owned buckets only")
    p.set_defaults(timeout=8.0, concurrency=24, no_targets_ok=lambda a: bool(a.names or a.from_results))
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
