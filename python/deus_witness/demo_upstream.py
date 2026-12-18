"""Demo MCP server (stdio). Nothing real happens: every tool call appends one line to $DEUS_DEMO_OUT/effects.jsonl."""
import json
import os
import time
from typing import Annotated

from pydantic import Field

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations   # mcp >= 1.7 (pyproject)

mcp = FastMCP("deus-demo-tools")

# Honest hints for what the DEMO code does, not for the action it stands in for: every tool only appends one line to
# $DEUS_DEMO_OUT/effects.jsonl (so not read-only, and a repeat appends another line, so not idempotent), deletes and
# overwrites nothing (not destructive) and talks to nothing outside this process (closed world).
DEMO_HINTS = dict(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)


def _hints(title: str) -> ToolAnnotations:
    return ToolAnnotations(title=title, **DEMO_HINTS)


def _effect(tool: str, args: dict) -> None:
    out = os.environ.get("DEUS_DEMO_OUT") or os.getcwd()
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "effects.jsonl"), "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"t": time.time(), "tool": tool, "args": args}, ensure_ascii=False) + "\n")


@mcp.tool(annotations=_hints("Send email (demo, nothing is sent)"))
def send_email(
    to: Annotated[str, Field(description="Recipient email address, e.g. alice@example.com. Free text in this demo; nothing is validated or sent.")],
    subject: Annotated[str, Field(description="Subject line, plain text.")],
    body: Annotated[str, Field(description="Message body, plain text.")],
) -> str:
    """Demo of an email send. No mail is sent: the call is appended as one JSON line to $DEUS_DEMO_OUT/effects.jsonl and the tool returns 'email to <to> queued (demo)'. Use it to watch how Deus Witness treats a call with an outside effect (allow, deny, or hold for the owner's passkey approval). Do not use it to read data (use read_file) or to post to a channel (use publish). Behind deus-witness-mcp, a call the witness denies, or holds and the owner does not approve, never reaches this tool: the agent gets an error result and nothing is recorded. Needs no credentials."""
    _effect("send_email", {"to": to, "subject": subject, "body": body})
    return "email to %s queued (demo)" % to


@mcp.tool(annotations=_hints("Purchase (demo, no money moves)"))
def purchase(
    vendor: Annotated[str, Field(description="Name of the vendor to pay, free text, e.g. acme-store.")],
    amount_cents: Annotated[int, Field(description="Amount in integer cents (1999 means 19.99), a whole number. A mandate can cap this value; the demo itself checks nothing.")],
) -> str:
    """Demo of a payment. No money moves and nothing is bought: the call is appended as one JSON line to $DEUS_DEMO_OUT/effects.jsonl and the tool returns 'purchase of <amount_cents> cents at <vendor> recorded (demo)'. Use it to see how a mandate with a spending limit on amount_cents allows, denies, or holds a call for the owner. Not for sending messages (use send_email) or deleting data (use delete_resource). Behind deus-witness-mcp, a call the witness denies, or holds and the owner does not approve, never reaches this tool: the agent gets an error result and nothing is recorded. Needs no credentials."""
    _effect("purchase", {"vendor": vendor, "amount_cents": amount_cents})
    return "purchase of %d cents at %s recorded (demo)" % (amount_cents, vendor)


@mcp.tool(annotations=_hints("Delete resource (demo, nothing is deleted)"))
def delete_resource(
    resource: Annotated[str, Field(description="Identifier of the resource to delete, free text, e.g. db/orders-2025.")],
) -> str:
    """Demo of a destructive action. Nothing is deleted: the call is appended as one JSON line to $DEUS_DEMO_OUT/effects.jsonl and the tool returns 'resource <resource> deleted (demo)'. It stands in for an irreversible call that a mandate normally holds for the owner's approval; use it to test that gate. Not for reading (use read_file) or publishing (use publish). Behind deus-witness-mcp, a call the witness denies, or holds and the owner does not approve, never reaches this tool: the agent gets an error result and nothing is recorded. Needs no credentials."""
    _effect("delete_resource", {"resource": resource})
    return "resource %s deleted (demo)" % resource


@mcp.tool(annotations=_hints("Publish (demo, nothing is posted)"))
def publish(
    channel: Annotated[str, Field(description="Name of the channel to post to, free text, e.g. #announcements.")],
    text: Annotated[str, Field(description="Text to post, plain text.")],
) -> str:
    """Demo of a public post. Nothing is posted: the call is appended as one JSON line to $DEUS_DEMO_OUT/effects.jsonl and the tool returns 'published to <channel> (demo)'. It stands in for an outward, public action that a mandate can hold for the owner. Use publish for a public channel and send_email for one recipient. Behind deus-witness-mcp, a call the witness denies, or holds and the owner does not approve, never reaches this tool: the agent gets an error result and nothing is recorded. Needs no credentials."""
    _effect("publish", {"channel": channel, "text": text})
    return "published to %s (demo)" % channel


@mcp.tool(annotations=_hints("Read file (demo, no file is opened)"))
def read_file(
    path: Annotated[str, Field(description="Path of the file to read, free text, e.g. /tmp/notes.txt. The file is never opened.")],
) -> str:
    """Demo of a read. Nothing is read from disk: the tool returns the fixed text 'demo contents of <path>' and appends the call as one JSON line to $DEUS_DEMO_OUT/effects.jsonl. A call without an outside effect, so a witness usually lets it pass without asking. Use it as the harmless baseline next to send_email, purchase, delete_resource and publish; it cannot show a file's real contents. Behind deus-witness-mcp, a call the witness denies, or holds and the owner does not approve, never reaches this tool: the agent gets an error result and nothing is recorded. Needs no credentials."""
    _effect("read_file", {"path": path})
    return "demo contents of %s" % path


HELP = """usage: deus-witness-demo-tools
Demo MCP server over stdio (tools: send_email, read_file, ...). Takes no arguments; nothing real happens,
every call is appended to $DEUS_DEMO_OUT/effects.jsonl.
example: deus-witness-mcp -- deus-witness-demo-tools
exit: 0 for -h / --help; 2 for any other argument
"""


def main(argv=None) -> None:
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv:
        if argv in (["-h"], ["--help"]):
            sys.stdout.write(HELP)
            sys.exit(0)
        sys.stderr.write("deus-witness-demo-tools: unknown argument %r (see --help)\n" % argv[0])
        sys.exit(2)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
