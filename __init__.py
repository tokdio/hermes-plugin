"""tokdio: a security audit of your own repository, from Hermes. Only this file knows Hermes's SDK."""

from hermes_sdk import CliArgument, CliContext, CliResult, Plugin, ToolCall

from . import advice, commands, customer_reports, reading

plugin = Plugin()
plugin.skill("audit", "skills/audit/SKILL.md")
plugin.auxiliary_task(
    reading.LLM_TASK, display_name="Tokdio audit reading",
    description="Reads repository code to explain and rank security audit findings.",
    defaults={"timeout": 300},
)
plugin.auxiliary_task(
    advice.LLM_TASK, display_name="Tokdio merge advice",
    description="Explains the risk of merging a patch that closes known package holes.",
    defaults={"timeout": 300},
)
plugin.auxiliary_task(
    customer_reports.LLM_TASK, display_name="Tokdio customer brief",
    description="Turns a customer's fault report into a short brief for Kata.",
    defaults={"timeout": 300},
)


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
    if ctx.interactive:
        ctx.echo("Paste the customer's message, then press Control-D on an empty line.")
    if ctx.ui is None:
        ctx.echo("tokdio: no result, this command needs terminal input.", style="error")
        return CliResult(status=1)
    try:
        message = ctx.ui.read_input(raw=True, max_bytes=customer_reports.MOST_LETTERS_OF_MESSAGE * 4)
    except (RuntimeError, ValueError) as failure:
        ctx.echo(f"tokdio: no result, the message was not read. {failure}", style="error")
        return CliResult(status=1)
    return CliResult(status=commands.report_command(ctx.services, ctx.echo, args["repository"], message))


@plugin.cli_command(
    "tokdio connect", "Connect this Hermes to Kata with a short code",
    arguments=(
        CliArgument("--kata", help="Kata address. Without it, the one already set, or https://kata.tokdio.com", default=""),
        CliArgument("--name", help="Name of this computer, hermes by default", default=""),
    ),
)
def connect_command(ctx: CliContext, args):
    return CliResult(status=commands.connect_command(ctx.services, ctx.echo, args["kata"], args["name"], ui=ctx.ui))


@plugin.cli_command("tokdio doctor", "Check and repair what keeps this Hermes from doing Kata's work")
def doctor_command(ctx: CliContext, args):
    return CliResult(status=commands.doctor_command(ctx.services, ctx.echo, ui=ctx.ui))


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
