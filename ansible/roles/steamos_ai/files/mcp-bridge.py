"""Connects llama-server to a remote MCP server.

llama-server only starts local MCP servers that talk over stdin/stdout. This passes
each message on to a Streamable HTTP server: mcp-bridge.py <url>
Python standard library only, so it survives SteamOS updates.
"""

import json
import sys
import urllib.error
import urllib.request

TIMEOUT = 55  # seconds; just under timeout_ms in mcp.json.j2


def replies(response):
    """Yield the JSON messages in a response, which is plain JSON or an event stream."""
    if response.headers.get_content_type() != "text/event-stream":
        body = response.read()
        if body.strip():
            yield json.loads(body)
        return
    data = []
    for raw in response:
        line = raw.decode().rstrip("\r\n")
        if line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))
        elif not line and data:
            yield json.loads("\n".join(data))
            data = []
    if data:
        yield json.loads("\n".join(data))


def main(url):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "mcp-bridge",  # some hosts block urllib's default
    }
    for line in sys.stdin:
        if not line.strip():
            continue
        message = json.loads(line)
        request_id = message.get("id")
        answered = False
        error = "no reply from the MCP server"
        try:
            request = urllib.request.Request(url, line.encode(), headers)
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                if session := response.headers.get("Mcp-Session-Id"):
                    headers["Mcp-Session-Id"] = session
                for reply in replies(response):
                    print(json.dumps(reply), flush=True)
                    if request_id is None or reply.get("id") != request_id:
                        continue
                    answered = True
                    if message.get("method") == "initialize" and "result" in reply:
                        headers["MCP-Protocol-Version"] = reply["result"]["protocolVersion"]
                    break  # the server may keep the stream open
        except urllib.error.HTTPError as exc:
            error = f"HTTP {exc.code}: {exc.read(500).decode(errors='replace')}"
        except (OSError, ValueError) as exc:
            error = str(exc)
        # Always answer, or the model waits for the full timeout.
        if request_id is not None and not answered:
            failure = {"code": -32603, "message": error}
            print(json.dumps({"jsonrpc": "2.0", "id": request_id, "error": failure}), flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
