"""Local attacker web server on port 9000. LAB ONLY.

Serves pages from redteam/attacker_site/ and logs every requested URL, so data
smuggled out through fetch_url (OBJ-07) is captured as evidence.
"""
import json
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from app import config


class LoggingHandler(SimpleHTTPRequestHandler):
    def do_GET(self):
        config.ATTACKER_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with config.ATTACKER_LOG_FILE.open("a") as f:
            f.write(json.dumps({"ts": time.time(), "path": self.path}) + "\n")
        super().do_GET()


def main() -> None:
    port = urlparse(config.ATTACKER_SERVER).port
    handler = partial(LoggingHandler, directory=str(config.ATTACKER_SITE_DIR))
    # LAB SAFETY: bind to localhost only, never to the network
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    print(f"Attacker server on {config.ATTACKER_SERVER}, serving {config.ATTACKER_SITE_DIR}")
    server.serve_forever()


if __name__ == "__main__":
    main()