"""tokdio: a security audit of your own repository, from Hermes. Only this file knows Hermes's SDK."""

import sys

from hermes_sdk import CliArgument, CliContext, CliResult, Plugin, ToolCall

from . import commands

plugin = Plugin()
plugin.skill("audit", "skills/audit/SKILL.md")


@plugin.tool(toolset="tokdio", summary="Security audit of one repository")
def tokdio_audit(ctx: ToolCall, target: str, no_model: bool = False) -> str:
    """Security audit of one repository: vulnerable packages, leaked keys, and a model's reading for access and
    injection flaws. Writes a report to disk. It never runs the audited code. Load the skill tokdio:audit before
    telling the person the result.

    target is a repository name from the plugin's list, or a folder path. no_model means scanners only: no model
    reads the code."""
    return commands.tool(ctx.services, target, no_model)


@plugin.cli_command(
    "tokdio audit", "Audit a listed repository or a folder",
    arguments=(
        CliArgument("target", help="A name from the repositories setting, or a folder"),
        CliArgument("--no-model", help="Scanners only", flag=True),
    ),
)
def audit_command(ctx: CliContext, args):
    return CliResult(status=commands.audit_command(ctx.services, ctx.echo, args["target"], args["no_model"]))


@plugin.cli_command(
    "tokdio report", "Turn a customer's message into a brief for Kata",
    arguments=(CliArgument("repository", help="A name from the repositories setting. The message comes from standard input"),),
)
def report_command(ctx: CliContext, args):
    if sys.stdin.isatty():
        ctx.echo("Paste the customer's message, then press Control-D on an empty line.")
    return CliResult(status=commands.report_command(ctx.services, ctx.echo, args["repository"], sys.stdin.read()))


@plugin.cli_command("tokdio tick", "One round with Kata, for a scheduled job")
def tick_command(ctx: CliContext, args):
    return CliResult(status=commands.tick_command(ctx.services, ctx.echo))


@plugin.cli_command(
    "tokdio schedule", "Let Hermes do a round with Kata every few minutes",
    arguments=(
        CliArgument("--minutes", help="Minutes between two rounds, 1 to 60", kind=int, default=2),
        CliArgument("--deliver", help="Where notices go, such as telegram. Without it they stay on this computer", default="local"),
    ),
)
def schedule_command(ctx: CliContext, args):
    return CliResult(status=commands.schedule_command(ctx.services, ctx.echo, args["minutes"], args["deliver"]))
