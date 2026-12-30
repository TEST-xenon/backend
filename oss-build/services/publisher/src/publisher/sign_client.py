"""The program the scanner's release tool runs to get signatures: `encrypp-sign-client pubkey` and `... sign`.

It talks to the signer service with the one-release grant in ENCRYP_SIGN_GRANT. It prints only the public key or the
signature; errors go to stderr as a short reason and never contain the grant. Standard library only."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

TIMEOUT_SECONDS = 30
MAX_ANSWER_BYTES = 4096


def _call(request: urllib.request.Request) -> dict:
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as reply:
            return json.loads(reply.read(MAX_ANSWER_BYTES))
    except urllib.error.HTTPError as exc:
        try:
            reason = json.loads(exc.read(MAX_ANSWER_BYTES)).get("reason") or "error"
        except ValueError:
            reason = "error"
        raise SystemExit(f"the signer answered {exc.code}: {str(reason)[:120]}")
    except (urllib.error.URLError, OSError, ValueError):
        raise SystemExit("the signer could not be reached")


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in ("pubkey", "sign"):
        raise SystemExit("usage: encrypp-sign-client pubkey|sign")
    base = os.environ.get("SIGNER_URL", "http://signer:8080").rstrip("/")
    if args[0] == "pubkey":
        print(_call(urllib.request.Request(f"{base}/v1/pubkey"))["public"])
        return
    grant = os.environ.get("ENCRYP_SIGN_GRANT", "")
    if not grant:
        raise SystemExit("no signing grant for this run")
    body = sys.stdin.buffer.read()
    req = urllib.request.Request(f"{base}/v1/sign", data=body, method="POST",
                                 headers={"X-Grant": grant, "Content-Type": "application/octet-stream"})
    print(_call(req)["signature"])


if __name__ == "__main__":
    main()
