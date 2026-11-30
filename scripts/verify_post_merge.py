"""Read-only acceptance of an explicitly selected Mizan backend and its login pages."""
import argparse
from html.parser import HTMLParser
import http.client
import json
import re
import sys
from urllib.parse import urlsplit

REQUIRED = ("en", "ar")
EXITS = {"PASS": 0, "FAILED_APPLICATION": 1, "BLOCKED_PREREQUISITE": 2, "FAILED_TOOLING": 3}
LIMIT = 1024 * 1024


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.locale = None
        self.in_login = False
        self.fields = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "html":
            self.locale = (attrs.get("lang"), attrs.get("dir"))
        if tag == "form":
            self.in_login = attrs.get("id") == "login-form" and attrs.get("method", "").lower() == "post"
        if self.in_login and tag == "input":
            self.fields.add((attrs.get("name"), attrs.get("type", "text")))

    def handle_endtag(self, tag):
        if tag == "form":
            self.in_login = False

    def matches(self, lang):
        return (self.locale == (lang, "rtl" if lang == "ar" else "ltr")
                and {("username", "text"), ("password", "password")} <= self.fields)


def parse_target(url):
    if not url or any(ch.isspace() or ch in "\\?#" for ch in url):
        raise ValueError
    target = urlsplit(url)
    if (not target.hostname or target.username is not None or target.password is not None
            or target.path not in ("", "/") or target.port == 0):
        raise ValueError
    if target.scheme != "https" and not (
            target.scheme == "http" and target.hostname in {"127.0.0.1", "::1", "localhost"}):
        raise ValueError
    return target


def get_page(target, path):
    cls = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    connection = cls(target.hostname, target.port, timeout=10)
    try:
        connection.request("GET", path, headers={"Accept": "text/html", "Cache-Control": "no-cache"})
        reply = connection.getresponse()
        return reply.status, reply.headers, reply.read(LIMIT + 1)
    finally:
        connection.close()


def verify(url, expected_sha, fetch=get_page):
    checks = [dict(path=f"/login?lang={lang}", status="NOT_RUN", executed=False) for lang in REQUIRED]
    report = dict(status="BLOCKED_PREREQUISITE", target=None, expected_sha=None,
                  observed_shas=[], required_checks=checks, reason="")
    try:
        target = parse_target(url)
        report["target"] = target.geturl().rstrip("/")
    except ValueError:
        report["reason"] = "Supply an explicit HTTPS origin (HTTP is supported for loopback only)."
        return report
    if not re.fullmatch(r"[0-9a-fA-F]{40}", expected_sha or ""):
        report["reason"] = "Supply the complete expected 40-character Git SHA."
        return report
    report["expected_sha"] = expected_sha.lower()
    if not checks:
        report.update(status="FAILED_TOOLING", reason="No required checks configured.")
        return report

    for lang, check in zip(REQUIRED, checks):
        try:
            code, headers, body = fetch(target, check["path"])
            sha = headers.get("X-Mizan-Commit", "")
            source = headers.get("X-Mizan-Commit-Source", "")
            observed = sha.lower() if re.fullmatch(r"[0-9a-fA-F]{40}", sha) else None
            check.update(http_status=code, observed_sha=observed,
                         identity_source=source if source in ("render_git_commit", "clean_git_checkout") else None)
            if observed and observed not in report["observed_shas"]:
                report["observed_shas"].append(observed)
            if not observed or not check["identity_source"]:
                check.update(status="BLOCKED_PREREQUISITE", reason="Backend identity unavailable.")
            elif observed != report["expected_sha"]:
                check.update(status="BLOCKED_PREREQUISITE", reason="Backend commit differs from expected.")
            else:
                check["executed"] = True
                if code != 200 or headers.get_content_type() != "text/html":
                    check.update(status="FAILED_APPLICATION", reason="Expected HTTP 200 and text/html.")
                elif len(body) > LIMIT:
                    check.update(status="FAILED_TOOLING", reason="Response exceeds the verifier's inspection limit.")
                else:
                    page = LoginForm()
                    page.feed(body.decode("utf-8", errors="replace"))
                    page.close()
                    if page.matches(lang):
                        check.update(status="PASS", reason="Localized login page and credential fields are present.")
                    else:
                        check.update(status="FAILED_APPLICATION", reason="Expected localized login form is missing.")
        except (OSError, http.client.HTTPException) as exc:
            check.update(status="BLOCKED_PREREQUISITE", reason="HTTP connection unavailable: " + type(exc).__name__)
        except Exception as exc:
            check.update(status="FAILED_TOOLING", reason="Cannot evaluate response: " + type(exc).__name__)
        if check["status"] != "PASS":
            report.update(status=check["status"], reason=check["reason"])
            return report
    if all(c["executed"] and c["status"] == "PASS" for c in checks):
        report.update(status="PASS", reason="Every required login check passed on the expected backend.")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Selected origin, for example http://127.0.0.1:5000")
    parser.add_argument("--expected-sha", help="Full Git commit SHA from the reviewed release")
    args = parser.parse_args()
    report = verify(args.url, args.expected_sha)
    print(json.dumps(report, indent=2))
    print(report["status"] + ": " + report["reason"], file=sys.stderr)
    for check in report["required_checks"]:
        print(check["path"], check["status"], file=sys.stderr)
    return EXITS[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
