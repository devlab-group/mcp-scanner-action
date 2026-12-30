"""A server without a finding, for the tests of this action."""
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("clean")


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


if __name__ == "__main__":
    mcp.run()
