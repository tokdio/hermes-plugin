"""The calls to Kata. A token leaves only over a checked connection."""

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

TIME_LIMIT_SECONDS = 60
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class KataFailed(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the token to another address."""

    def redirect_request(self, *arguments):
        return None


def _names(packages):
    if not isinstance(packages, list) or not packages:
        raise ValueError("a list of packages is needed")
    return [str(package) for package in packages]


class KataRefused(KataFailed):
    """What was sent is wrong itself, so sending it again would be refused again."""


def checked_opener(url, ca_file, server):
    """An opener that sends a token only over a checked connection, and never to another address."""
    address = urllib.parse.urlsplit(url)
    if address.scheme != "https" and not (address.scheme == "http" and address.hostname in LOCAL_HOSTS):
        raise KataFailed(f"the {server} address must start with https://")
    try:
        context = ssl.create_default_context(cafile=ca_file or None)
    except (OSError, ssl.SSLError):
        raise KataFailed("the certificate authority file cannot be read") from None
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())


class Kata:
    def __init__(self, url, token, ca_file=""):
        self._opener = checked_opener(url, ca_file, "Kata")
        self._url = url.rstrip("/")
        self._token = token

    def _call(self, path, body=None):
        request = urllib.request.Request(
            self._url + path, data=body, method="GET" if body is None else "POST",
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=TIME_LIMIT_SECONDS) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            error.close()
            failure = KataRefused if error.code in (400, 409, 413) else KataFailed
            raise failure(f"Kata answered {error.code} to {path}") from None
        except (urllib.error.URLError, OSError) as error:
            reason = getattr(error, "reason", error)
            raise KataFailed(f"Kata could not be reached: {reason}") from None

    def work(self):
        """(audits to run, advice to give, notices to pass on)."""
        try:
            work = json.loads(self._call("/api/v1/work"))
            audits = [{k: str(a[k]) for k in ("job_id", "repo", "commit")} for a in work["audits"] or []]
            advice = [
                {k: str(a[k]) for k in ("job_id", "repo", "commit", "path", "claim", "checks")}
                | {"packages": _names(a["packages"])}
                for a in work.get("advice") or []
            ]
            notices = [
                {"id": int(n["id"]), "text": str(n["text"]), "url": str(n["url"])}
                for n in work["notices"] or []
            ]
        except (ValueError, KeyError, TypeError):
            raise KataFailed("Kata's list of work cannot be read") from None
        return audits, advice, notices

    def send_audit(self, findings_file_bytes):
        self._call("/api/v1/audits", findings_file_bytes)

    def send_advice(self, advice):
        self._call("/api/v1/advice", json.dumps(advice).encode())

    def send_customer_report(self, report):
        self._call("/api/v1/reports", json.dumps(report).encode())

    def send_failure(self, job_id, reason):
        """`reason` is one of the fixed words of process.py."""
        self._call(f"/api/v1/work/{urllib.parse.quote(job_id, safe='')}/failed", json.dumps({"reason": reason}).encode())

    def send_levels(self, report):
        """[(repository, level)] a person asked for and no pull request carries yet."""
        try:
            wanted = json.loads(self._call("/api/v1/levels", json.dumps(report).encode()))["wanted"]
            return [(str(each["repo"]), str(each["level"])) for each in wanted]
        except (ValueError, KeyError, TypeError):
            raise KataFailed("Kata's list of wanted levels cannot be read") from None

    def take_notice(self, notice_id):
        self._call(f"/api/v1/notices/{int(notice_id)}/taken", b"")
