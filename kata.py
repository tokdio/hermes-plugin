"""The calls to Kata. A token leaves only over a checked connection."""

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

TIME_LIMIT_SECONDS = 60
READABLE_TIME_LIMIT_SECONDS = 15
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
BEGIN_PATH = "/api/v1/hermes/requests"
TOKEN_PATH = "/api/v1/hermes/token"
_CODE = re.compile(r"[A-Z]{4}-[A-Z]{4}")


class KataFailed(Exception):
    pass


class KataTokenRefused(KataFailed):
    """Kata does not take this token: disconnected, or wrong."""


class KataPending(KataFailed):
    """The person has not pressed Connect in Kata yet."""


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

    def _call(self, path, body=None, time_limit=TIME_LIMIT_SECONDS):
        request = urllib.request.Request(
            self._url + path, data=body, method="GET" if body is None else "POST",
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=time_limit) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            error.close()
            failure = KataRefused if error.code in (400, 409, 413) else KataFailed
            if error.code in (401, 403):
                failure = KataTokenRefused
            raise failure(f"Kata answered {error.code} to {path}") from None
        except (urllib.error.URLError, OSError) as error:
            reason = getattr(error, "reason", error)
            raise KataFailed(f"Kata could not be reached: {reason}") from None

    def check(self):
        """Prove Kata takes the kept token without taking any work.

        Notice 0 does not exist: once the token is accepted Kata answers 404, and nothing is changed.
        """
        path = "/api/v1/notices/0/taken"
        request = urllib.request.Request(
            self._url + path, data=b"", method="POST",
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=TIME_LIMIT_SECONDS):
                return
        except urllib.error.HTTPError as error:
            error.close()
            if error.code == 404:
                return
            if error.code in (401, 403):
                raise KataRefused("Kata refused the kept token; run hermes tokdio connect again") from None
            failure = KataRefused if error.code in (400, 409, 413) else KataFailed
            raise failure(f"Kata answered {error.code} to {path}") from None
        except (urllib.error.URLError, OSError) as error:
            reason = getattr(error, "reason", error)
            raise KataFailed(f"Kata could not be reached: {reason}") from None

    def repositories(self):
        """The repositories Kata may ask this Hermes to audit. Asking takes no work."""
        try:
            listed = json.loads(self._call("/api/v1/repositories"))["repositories"]
            return [each for each in listed if isinstance(each, str)]
        except (ValueError, KeyError, TypeError):
            raise KataFailed("Kata's list of repositories cannot be read") from None

    def send_readable(self, can_read):
        """Which of its repositories this computer can read: {"owner/name": True or False}."""
        listed = [{"repo": repository, "can_read": readable} for repository, readable in can_read.items()]
        self._call("/api/v1/repositories/readable", json.dumps({"repositories": listed}).encode(), READABLE_TIME_LIMIT_SECONDS)

    def work(self):
        """(audits to run, advice to give, notices to pass on, connected accounts)."""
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
            listed = work.get("accounts")
            accounts = [each for each in listed if isinstance(each, str)] if isinstance(listed, list) else []
        except (ValueError, KeyError, TypeError):
            raise KataFailed("Kata's list of work cannot be read") from None
        return audits, advice, notices, accounts

    def work_for_scanner(self):
        """The audits Kata hands to its own scanner, with the one-repository token for each."""
        try:
            work = json.loads(self._call("/api/v1/work"))
            return [
                {
                    "job_id": str(a["job_id"]), "repo": str(a["repo"]), "commit": str(a["commit"]),
                    "access_token": str(a.get("access_token", "")),
                }
                for a in work["audits"] or []
            ]
        except (ValueError, KeyError, TypeError):
            raise KataFailed("Kata's list of work cannot be read") from None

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


def _call_without_token(url, path, body, ca_file):
    """A call before any token exists. It sends only what is in body, and never follows a redirect."""
    opener = checked_opener(url, ca_file, "Kata")
    request = urllib.request.Request(
        url.rstrip("/") + path, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with opener.open(request, timeout=TIME_LIMIT_SECONDS) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        try:
            content = error.read()
        except OSError:
            content = b""
        finally:
            error.close()
        return error.code, content
    except (urllib.error.URLError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise KataFailed(f"Kata could not be reached: {reason}") from None


def _answer(content):
    try:
        answer = json.loads(content)
    except (ValueError, TypeError):
        return {}
    return answer if isinstance(answer, dict) else {}


def begin_connection(url, name, ca_file=""):
    """Start a connection and return only the fields Hermes needs. Anything else Kata sends stays out."""
    status, content = _call_without_token(url, BEGIN_PATH, {"name": name}, ca_file)
    if status != 200:
        if status == 422:
            raise KataFailed("Kata did not accept the name of this computer")
        if status == 429:
            raise KataFailed("Kata refused for now: too many requests; try again later")
        raise KataFailed(f"Kata answered {status} to the start of a connection")
    answer = _answer(content)
    try:
        start = {
            "secret": str(answer["secret"]), "code": str(answer["code"]),
            "expires_in": int(answer["expires_in"]), "interval": int(answer["interval"]),
        }
    except (KeyError, TypeError, ValueError):
        raise KataFailed("Kata's answer to the start of a connection cannot be read") from None
    # The code goes to a terminal and into a link, and it comes from a server.
    if not start["secret"] or not _CODE.fullmatch(start["code"]):
        raise KataFailed("Kata's answer to the start of a connection cannot be read")
    return start


def fetch_connection_token(url, secret, ca_file=""):
    """The token once a person approved; KataPending while waiting; KataRefused when it cannot work."""
    status, content = _call_without_token(url, TOKEN_PATH, {"secret": secret}, ca_file)
    answer = _answer(content)
    if status == 200:
        token = answer.get("token")
        if not isinstance(token, str) or not token:
            raise KataFailed("Kata's token answer cannot be read")
        return token
    error = str(answer.get("error") or "")
    if status == 400 and error == "authorization_pending":
        raise KataPending("Kata waits for a person to press Connect")
    if status == 400 and error == "invalid_grant":
        raise KataRefused("Kata did not take the code: it may have expired or been used")
    if status == 409 and error == "name_in_use":
        raise KataRefused("Kata already has a Hermes with that name; disconnect it or connect with --name")
    if status == 429:  # Others on the same network ask too. The code goes on until it is too old.
        raise KataPending("Kata asks to wait: too many requests from this network")
    raise KataFailed(f"Kata answered {status} to the request for a token")
