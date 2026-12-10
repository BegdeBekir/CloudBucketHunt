"""CloudBucketHunt against fake S3 / GCS / Azure answers (no network)."""
import json

from fake_recon import FakeResp

from cloudbuckethunt import _web as web
from cloudbuckethunt import cli

LIST = ('<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>acme-backup</Name>'
        '<Contents><Key>db/prod.sql.gz</Key></Contents><Contents><Key>keys/id_rsa</Key></Contents><Contents><Key>index.html</Key></Contents>'
        '</ListBucketResult>')
AZ = '<?xml version="1.0"?><EnumerationResults><Blobs><Blob><Name>vpn/users.ovpn</Name></Blob></Blobs></EnumerationResults>'
PUTS = []


def fake_get(self, url, method="GET", body=b""):
    if method == "PUT":
        PUTS.append(url)
        return FakeResp(200 if "acme-backup.s3" in url else 403)
    if method == "DELETE":
        return FakeResp(204)
    if url == "https://acme-backup.s3.amazonaws.com/":
        return FakeResp(200, LIST, {"Server": "AmazonS3"})
    if url == "https://acme-dev.s3.amazonaws.com/":
        return FakeResp(403, "<Error><Code>AccessDenied</Code></Error>")
    if url == "https://acme-eu.s3.amazonaws.com/":
        return FakeResp(301, "<Error><Code>PermanentRedirect</Code></Error>", {"x-amz-bucket-region": "eu-west-1"})
    if url == "https://acme-eu.s3.eu-west-1.amazonaws.com/":
        return FakeResp(403, "<Error><Code>AccessDenied</Code></Error>")
    if url.startswith("https://acme.blob.core.windows.net/backup?"):
        return FakeResp(200, AZ)
    if "s3.amazonaws.com" in url or "storage.googleapis.com" in url:
        return FakeResp(404, "<Error><Code>NoSuchBucket</Code></Error>")
    return FakeResp(404, "<Error><Code>ResourceNotFound</Code></Error>")


def run(monkeypatch, tmp_path, args):
    monkeypatch.setattr(cli.Hunter, "get", fake_get)
    monkeypatch.setattr(web, "resolve_host", lambda h, timeout=3.0: ["20.60.1.1"] if h == "acme.blob.core.windows.net" else [])
    out = tmp_path / "o.json"
    assert cli.main(args + ["-q", "-o", str(out), "--format", "json"]) == 0
    return json.loads(out.read_text())


def test_names():
    assert cli.base_words(["acme.co.uk", "Acme Corp"], []) == ["acme", "acme-co-uk", "acme-corp"]
    c = cli.candidates(["acme"], ["", "backup"])
    assert {"acme", "acme-backup", "backup-acme", "acme.backup", "acmebackup"} <= set(c)
    assert cli.from_cnames([{"cnames": ["files.s3.amazonaws.com"]}, {"cname": "acct.blob.core.windows.net"}]) == [("s3", "files"), ("azure", "acct")]
    assert cli.sensitive_keys(["a/b/id_rsa", "x.png"]) == [{"key": "a/b/id_rsa", "why": "SSH private key"}]


def test_hunt(monkeypatch, tmp_path):
    w = tmp_path / "w.txt"
    w.write_text("backup\ndev\neu\n")
    doc = run(monkeypatch, tmp_path, ["acme", "-w", str(w), "--containers", "backup"])
    rows = {(r["provider"], r["bucket"]): r for r in doc["results"]}
    assert rows[("s3", "acme-backup")]["state"] == "PUBLIC LIST" and rows[("s3", "acme-backup")]["sensitive"] == 2
    assert rows[("s3", "acme-dev")]["state"] == "exists (private)"
    assert rows[("s3", "acme-eu")]["state"] == "exists (private)"           # found through the region redirect
    assert rows[("azure", "acme/backup")]["state"] == "PUBLIC LIST"
    checks = [(f["check"], f["severity"]) for f in doc["findings"]]
    assert ("bucket-public-list", "high") in checks
    assert not [c for c in checks if c[0] == "bucket-public-write"]
    assert not PUTS                                                          # no write test without --check-write


def test_write_test_opt_in(monkeypatch, tmp_path):
    w = tmp_path / "w.txt"
    w.write_text("backup\n")
    doc = run(monkeypatch, tmp_path, ["acme", "-w", str(w), "--providers", "s3", "--check-write"])
    assert any(f["check"] == "bucket-public-write" and f["severity"] == "critical" for f in doc["findings"])
    assert PUTS and all("cloudbuckethunt-write-test-" in u for u in PUTS)
