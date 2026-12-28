"""Would it run elsewhere, and would I know if it broke? What no committed file shows. Each
answer is a person's: a service may do it without leaving a trace here, and the finding says so.

The three questions here are for an app known by its framework. `person_deletion` and `leaving` ask
their own by their own signs, and all of them make one step."""

import re

from . import codetext, leaving, person_deletion
from .checked import Checked
from .data_rules import PACKAGE_LISTS
from .findings import finding
from .person_deletion import first_path

NO_CLEAN_BUILD, NO_ERROR_ALERTS, NO_BACKUP = "running/no-clean-build", "running/no-error-alerts", "running/no-backup"
# A package list with one of these belongs to an app that people use, not to a library or a tool.
_APP = re.compile(
    r"""["'](next|express|fastify|hono|koa|@nestjs/core|@remix-run/\w+|react-router|nuxt|@sveltejs/kit|react-native|expo|rails|"""
    r"""sinatra|laravel/framework|django|flask|fastapi)(\[[^"']*+)?([=<>~ ][^"']*+)?["']|^(django|flask|fastapi)\b|gin-gonic/gin|"""
    r"""labstack/echo|gofiber/fiber|go-chi/chi|^(axum|actix-web)\b""", re.IGNORECASE | re.MULTILINE
)
_SENDS_ALERTS = re.compile(
    r"sentry|bugsnag|rollbar|honeybadger|airbrake|appsignal|datadog|dd-trace|new_?relic|opentelemetry|glitchtip|highlight\.run|"
    r"logrocket|raygun|scout_apm|skylight|elastic-apm|crashlytics|applicationinsights|logtail|exception_notif|signoz|posthog",
    re.IGNORECASE,
)
_BUILDS = re.compile(
    r"(^|/)([^/]*Dockerfile[^/]*|Containerfile|Procfile|vercel\.json|netlify\.toml|fly\.toml|render\.yaml|railway\.\w+|nixpacks\.toml|"
    r"app\.yaml|wrangler\.\w+|eas\.json|flake\.nix|deploy(\.[\w-]+)?\.yml|cloudbuild\.yaml|firebase\.json|apphosting\.yaml|amplify\.yml|"
    r"\.gitlab-ci\.yml|Jenkinsfile|codemagic\.yaml|bitbucket-pipelines\.yml|azure-pipelines\.yml|\.travis\.yml|\.goreleaser\.\w+)$"
    r"|(^|/)\.(github/workflows|forgejo/workflows|gitea/workflows|circleci|buildkite|woodpecker)/"
)
# Kamal's file, or a compose file whose name says production. A plain compose file is mostly for the laptop.
RUNS_THE_APP = re.compile(r"(^|/)(config/deploy(\.[\w-]+)?\.yml|(docker-)?compose[\w.-]*prod[\w.-]*\.ya?ml)$")
_OWN_DATABASE = re.compile(r"^[ \t]*image:[ \t]*[\"']?[\w./-]*(postgres|postgis|pgvector|timescale|mysql|mariadb|mongo)", re.MULTILINE)
_BACKUP = re.compile(r"backup|back-up|pg_dump|mysqldump|mongodump|litestream|wal-g|pgbackrest|restic|\bborg\b", re.IGNORECASE)
_TELLS_OF_A_BACKUP = (".yml", ".yaml", ".toml", ".sh", ".md", ".rake", ".service", ".timer", ".j2", ".tf")
_NOT_ABOUT_THIS_APP = re.compile(r"(^|/)(content|blog|posts|\.planning|\.beads|openspec)/")


def look(code, deadline):
    package_lists, apps, deploy_files, own_databases, not_read = {}, [], [], [], []
    has_build = has_alerts = has_backup = False

    def is_wanted(path):
        name = path.rsplit("/", 1)[-1]
        return name in PACKAGE_LISTS or _BUILDS.search(path) or RUNS_THE_APP.search(path) or (
            path.endswith(_TELLS_OF_A_BACKUP) and "lock" not in name
        )

    for path, text in codetext.texts(codetext.own_files(code.folder, is_wanted), not_read, deadline):
        if codetext.is_test(path) or _NOT_ABOUT_THIS_APP.search(path):
            continue
        has_build = has_build or _BUILDS.search(path) is not None
        has_backup = has_backup or _BACKUP.search(text) is not None
        if path.rsplit("/", 1)[-1] in PACKAGE_LISTS:
            package_lists[path] = text
            has_alerts = has_alerts or _SENDS_ALERTS.search(text) is not None
            if _APP.search(text):
                apps.append(path)
        if RUNS_THE_APP.search(path):
            deploy_files.append(path)
            if _OWN_DATABASE.search(text):
                own_databases.append(path)
    others = [look(code, package_lists, deadline) for look in (person_deletion.look, leaving.look)]
    not_read_by_others = [path for other in others for path in other.not_read]
    is_app = bool(apps or own_databases)
    if not is_app and all(other.result == "nothing-to-scan" for other in others):
        every_unread = sorted({*not_read, *not_read_by_others})
        return Checked(result="nothing-to-scan", note="no app that people use was recognised", not_read=every_unread)
    if is_app:
        for _, text in codetext.written_texts(code.folder, not_read, deadline):
            has_alerts = has_alerts or _SENDS_ALERTS.search(text) is not None
            has_backup = has_backup or _BACKUP.search(text) is not None
    found, read = [], {}
    # What was not read may hold just what is missing here.
    if is_app and not not_read:
        if apps and not has_build:
            found.append(_no_clean_build(first_path(apps)))
        if apps and not has_alerts:
            found.append(_no_error_alerts(first_path(apps)))
        if own_databases and not has_backup:
            found.append(_no_backup(first_path(own_databases)))
        lists = list(package_lists)
        read = {NO_CLEAN_BUILD: lists, NO_ERROR_ALERTS: lists, NO_BACKUP: deploy_files}
    if not not_read and not not_read_by_others:
        for other in others:
            found += other.findings
            read.update(other.read)
    every_unread = sorted({*not_read, *not_read_by_others})
    note = "A file could not be read, so nobody can say that something is missing" if every_unread else ""
    return Checked(found, read, every_unread, note=note)


def _no_clean_build(path):
    return finding(
        "code", NO_CLEAN_BUILD, "the app", path, 0, "low", "Nothing here shows that a clean copy can be built", audit="checks",
        why="If the app was only ever built in your own folder, it may need something that is there and nowhere else. A service such "
            "as Vercel may build it without leaving a file here.",
        what_to_do="If a service builds each version from the repository, say that this is done. If not, ask your coding agent for one "
                   "command that builds the app from a fresh copy, and run it once on another machine.",
    )


def _no_error_alerts(path):
    return finding(
        "code", NO_ERROR_ALERTS, "the app", path, 0, "medium", "Nothing here tells you when the app breaks", audit="checks",
        why="No error reporting service was found in the packages or the code. You would hear of an error from a customer, or never. "
            "The service that runs the app may send alerts without leaving a trace here.",
        what_to_do="Sign up with a service that reports errors, let your coding agent connect it, and cause one error on purpose "
                   "to see that the message reaches you. Then say that this is done.",
    )


def _no_backup(path):
    return finding(
        "code", NO_BACKUP, "the database", path, 0, "medium", "Nothing here shows a backup of your database", audit="checks",
        why="This file runs the database on a server of your own, so nobody else keeps a copy. If that server is lost, your "
            "customers' data is lost. A backup set up on the server itself is not seen here.",
        what_to_do="Set up a daily copy to another place. Then restore one copy into an empty database, because a backup nobody "
                   "restored may not work. After that, say that this is done.",
    )
