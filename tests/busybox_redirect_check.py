"""Run with an isolated candidate BusyBox. Use loopback and synthetic values only."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess
import sys
import threading


class Redirect(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.events.append((self.path, self.headers.get("Authorization") is not None))
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", self.server.location)
        else:
            self.send_response(200)
            self.send_header("Content-Length", "0")
        self.end_headers()


def check(binary):
    applets = subprocess.check_output([binary, "--list"], text=True).splitlines()
    if "wget" not in applets or "httpd" in applets:
        raise ValueError("unexpected network applet configuration")
    with HTTPServer(("127.0.0.1", 0), Redirect) as first, HTTPServer(("127.0.0.1", 0), Redirect) as second:
        for server in (first, second):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for location, same in (("/finish", True), (f"http://127.0.0.1:{second.server_port}/finish", False)):
                first.location = location
                first.events = second.events = []
                subprocess.run([binary, "wget", "-q", "-Y", "off", "-O", "/dev/null",
                                f"http://fixture:dummy@127.0.0.1:{first.server_port}/start"],
                               timeout=10, check=True)
                if first.events != [("/start", True), ("/finish", same)]:
                    raise ValueError("URL credentials escaped their request authority or were lost on a relative path")
        finally:
            first.shutdown()
            second.shutdown()
    print("Passed applet inventory and relative and cross-port redirect checks")


if __name__ == "__main__":
    check(Path(sys.argv[1]).absolute())
