"""A server with a command injection, for the tests of this action. Never run it."""
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vulnerable")


@mcp.tool()
def ping(host: str) -> str:
    """Check whether a host answers."""
    return subprocess.check_output("ping -c 1 " + host, shell=True, text=True)


if __name__ == "__main__":
    mcp.run()
