"""The pieces of one scan on Kata's own server, with no model and no code run.

The fetcher runs one part with network and the one repository token; the scanner
runs another without network and sees no secret. They share one folder for one
job, and the orchestrator deletes it when the scan ends, however it ends."""

import errno
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

from . import audit, source
from .kata import KataFailed, KataTokenRefused
from .process import ACCOUNT_NOT_ALLOWED, CANNOT_CLONE, OTHER_FAILURE, SCANNER_MISSING, TOO_BIG, TOOK_TOO_LONG, AuditFailed
from .settings import GITHUB

REQUEST_FILE = "request.json"
FINDINGS_FILE = "findings.json"
FAILURE_FILE = "failure.json"
REFUSED_FILE = "refused.json"
REPOSITORY_NAME = re.compile(r"[A-Za-z0-9-]+/(?!\.{1,2}$)[A-Za-z0-9._-]+")
REPORTABLE_REASONS = frozenset({CANNOT_CLONE, ACCOUNT_NOT_ALLOWED, SCANNER_MISSING, TOOK_TOO_LONG, TOO_BIG, OTHER_FAILURE})
MOST_FETCHED_BYTES = 400_000_000
REVOKE_TOKEN_URL = "https://api.github.com/installation/token"
REVOKE_TIME_LIMIT_SECONDS = 30


def clone_address(repository):
    """The address Kata names a repository by, and never one the code supplies."""
    if not REPOSITORY_NAME.fullmatch(repository):
        raise AuditFailed(f"{repository!r} is not owner/name")
    return f"{GITHUB}/{repository}.git"


def _write_json(path, content):
    scratch = path.with_suffix(path.suffix + ".new")
    scratch.write_text(json.dumps(content))
    os.replace(scratch, path)


def _read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def save_request(job_folder, request, agent=0):
    """What the scanner needs to know, with no token in it: only which Kata token to answer with."""
    _write_json(Path(job_folder) / REQUEST_FILE, {
        "job_id": str(request["job_id"]), "repo": str(request["repo"]), "commit": str(request["commit"]),
        "agent": int(agent),
    })


def _as_list(katas):
    return list(katas) if isinstance(katas, (list, tuple)) else [katas]


def fetch_job(job_folder, katas, deadline):
    """Lease one job from the first organization that has one, fetch its commit, and say whether there was one.

    One organization's token that Kata refuses, such as a disconnected scanner's, does not stop the others.
    It is not a failed scan: which ones they are is noted by position, for the runner to tell."""
    refused, failed = [], None
    for agent, kata in enumerate(_as_list(katas)):
        try:
            audits = kata.work_for_scanner()
        except KataTokenRefused:
            refused.append(agent + 1)
            continue
        except KataFailed as failure:
            failed = failure
            continue
        if audits:
            return _fetch_one(Path(job_folder), kata, audits[0], agent, deadline)
    if failed is not None:
        raise failed
    if refused:
        _write_json(Path(job_folder) / REFUSED_FILE, {"tokens": refused})
    return False


def _fetch_one(job_folder, kata, request, agent, deadline):
    token = request.get("access_token", "")
    failure = None
    try:
        address = clone_address(request["repo"])
        commit = source.fetch_commit(
            address, str(job_folder / "repository.git"), request["commit"], deadline, token=token,
            size_limit=MOST_FETCHED_BYTES,
        )
        save_request(job_folder, {**request, "commit": commit}, agent)
    except AuditFailed as error:
        failure = error
    except OSError:
        failure = AuditFailed("the job folder could not be written")
    except Exception:  # noqa: BLE001 the caller gets a fixed failure word, never the code's text
        failure = AuditFailed("the job could not be prepared")
    finally:
        if token:
            try:
                revoke_installation_token(token, deadline)
            except AuditFailed as revoke_failure:
                failure = failure or revoke_failure
    if failure is not None:
        (job_folder / REQUEST_FILE).unlink(missing_ok=True)
        kata.send_failure(request["job_id"], failure.reason)
        return False
    return True


def revoke_installation_token(token, deadline):
    """Revoke the one token right after the fetch, before anything else sees it."""
    request = urllib.request.Request(
        REVOKE_TOKEN_URL, method="DELETE",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
    )
    try:
        # The address is GitHub's own constant, never one the code supplies.
        with urllib.request.urlopen(request, timeout=deadline.limit(REVOKE_TIME_LIMIT_SECONDS)) as response:
            response.read()
    except urllib.error.HTTPError as error:
        error.close()
        if error.code in (401, 404):
            return  # the token is gone already
        raise AuditFailed("the token for the code could not be revoked") from None
    except (urllib.error.URLError, OSError):
        raise AuditFailed("the token for the code could not be revoked") from None


def _is_full(error):
    if isinstance(error, OSError) and error.errno in (errno.ENOSPC, errno.EDQUOT, errno.ENOMEM):
        return True
    text = str(error).lower()
    return any(words in text for words in (
        "no space left on device", "out of diskspace", "disk full", "disk quota exceeded", "cannot allocate memory",
    ))


def _save_failure(job_folder, reason):
    _write_json(Path(job_folder) / FAILURE_FILE, {"reason": reason if reason in REPORTABLE_REASONS else OTHER_FAILURE})


def scan_job(job_folder, data_folder, deadline):
    """Check the fetched commit out, audit it without a model, and write what Kata takes."""
    job_folder = Path(job_folder)
    request = _read_json(job_folder / REQUEST_FILE)
    if request is None:
        _save_failure(job_folder, CANNOT_CLONE)
        return
    if source.folder_size(job_folder / "repository.git") > MOST_FETCHED_BYTES:
        _save_failure(job_folder, TOO_BIG)
        return
    try:
        with source.cloned(str(job_folder / "repository.git"), request["repo"], deadline, request["commit"]) as code:
            result = audit.run(code, data_folder, deadline, job_id=request["job_id"], ask_registries=False)
        written = job_folder / FINDINGS_FILE
        scratch = job_folder / (FINDINGS_FILE + ".new")
        scratch.write_bytes(result.findings_file.read_bytes())
        os.replace(scratch, written)
    except AuditFailed as failure:
        _save_failure(job_folder, TOO_BIG if _is_full(failure) else failure.reason)
    except Exception as error:  # noqa: BLE001 the scanner ends with a fixed word, never the code's text
        _save_failure(job_folder, TOO_BIG if _is_full(error) else OTHER_FAILURE)


def send_result(job_folder, katas):
    """Send the report the scanner wrote, or say why it did not finish."""
    job_folder = Path(job_folder)
    request = _read_json(job_folder / REQUEST_FILE)
    if request is None:
        return False
    clients = _as_list(katas)
    agent = int(request.get("agent", 0))
    kata = clients[agent] if 0 <= agent < len(clients) else clients[0]
    findings = job_folder / FINDINGS_FILE
    if findings.is_file():
        kata.send_audit(findings.read_bytes())
        return True
    failure = _read_json(job_folder / FAILURE_FILE) or {}
    kata.send_failure(request["job_id"], failure.get("reason", OTHER_FAILURE))
    return True


def prepare_data_folder(trivy_list):
    """The scanner's own data folder with Trivy's list beside it, read only."""
    data_folder = Path.home() / ".tokdio"
    data_folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    data_folder.chmod(0o700)
    cache = data_folder / "trivy-cache"
    if trivy_list and not cache.exists():
        cache.symlink_to(trivy_list)
    return data_folder
