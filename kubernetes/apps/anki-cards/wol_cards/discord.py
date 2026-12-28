"""Post one short message to a Discord webhook."""
import json
import urllib.error
import urllib.request


def post(webhook, text):
    """Return True if Discord took the message. A failure here never stops the job."""
    if not webhook:
        return False
    body = {"content": text[:1990], "allowed_mentions": {"parse": []}, "flags": 4}   # 4 = no link previews
    request = urllib.request.Request(webhook, json.dumps(body).encode(), {
        "Content-Type": "application/json", "User-Agent": "wol-cards/1.0"})          # Discord refuses Python's default name
    try:
        with urllib.request.urlopen(request, timeout=30):
            return True
    except (OSError, ValueError) as e:           # the address is a secret, so it is never printed
        print(f"WARNING: Discord did not take the message: {getattr(e, 'code', type(e).__name__)}")
        return False
