"""tokdio: a security audit of your own repository, from Hermes."""

from functools import partial
from pathlib import Path

from . import commands


def _data_folder():
    from plugins.plugin_storage import plugin_data_dir

    return plugin_data_dir("tokdio")


def register(ctx):
    ctx.register_tool(
        name="tokdio_audit", toolset="tokdio", schema=commands.TOOL_SCHEMA,
        handler=lambda arguments, **_: commands.tool(ctx, _data_folder, arguments),
    )
    ctx.register_cli_command(
        name="tokdio", help="Security audit of a repository (tokdio)",
        setup_fn=commands.set_up_parser,
        handler_fn=partial(commands.command, ctx, _data_folder),
    )
    ctx.register_skill("audit", Path(__file__).parent / "skills" / "audit" / "SKILL.md")
