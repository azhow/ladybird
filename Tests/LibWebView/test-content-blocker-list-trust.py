#!/usr/bin/env python3
#
# Copyright (c) 2026-present, the Ladybird developers.
#
# SPDX-License-Identifier: BSD-2-Clause

# Some of uBlock Origin's scriptlets can do more than others, such as set any value on a page, so uBlock Origin lets only
# its own lists use them. A browser with lists from every place a list comes from must let only uBlock Origin's own
# lists inject those scriptlets, and let every list inject the others.

import argparse
import http.server
import json
import queue
import runpy
import subprocess
import sys
import tempfile
import threading
import time

from pathlib import Path

helpers = runpy.run_path(str(Path(__file__).with_name("test-webdriver-delete-session.py")))

TIMEOUT_SECONDS = 60
MARKER = "content-blocker-list-trust:"

# The page reports which scriptlets ran, which leave their marks before the page's own scripts run.
PAGE = b"""<!doctype html><script>
const marks = (window.contentBlockerMarks ?? []).sort();
console.log("%MARKER%" + marks.join(" "));
</script>""".replace(b"%MARKER%", MARKER.encode())

# uBlock Origin's resources, as Ghostery publishes them, with a scriptlet that only trusted lists may inject.
RESOURCES = {
    "redirects": [],
    "scriptlets": [
        {
            "name": "trusted-mark.js",
            "aliases": [],
            "body": "function trustedMark(source) { (window.contentBlockerMarks ??= []).push('trusted' + source); }",
            "dependencies": [],
            "requiresTrust": True,
        },
        {
            "name": "plain-mark.js",
            "aliases": [],
            "body": "function plainMark(source) { (window.contentBlockerMarks ??= []).push('plain' + source); }",
            "dependencies": [],
        },
    ],
}

SOURCES = {
    # uBlock Origin's own list.
    "ublockFilters": "Ublock",
    # Another list of the browser's own.
    "easyList": "Easylist",
    # A list that someone subscribed to.
    "customSubscription": "Subscription",
}


def rules_for(source):
    return f"127.0.0.1##+js(trusted-mark, {source})\n127.0.0.1##+js(plain-mark, {source})\n"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, format, *args):
        pass


def read_marks(process):
    lines = queue.Queue()

    def forward():
        for line in process.stderr:
            lines.put(line.decode("utf-8", errors="replace"))
        lines.put(None)

    threading.Thread(target=forward, daemon=True).start()
    output = []
    deadline = time.monotonic() + TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            line = lines.get(timeout=deadline - time.monotonic())
        except queue.Empty:
            break
        if line is None:
            break
        output.append(line)
        if MARKER in line:
            return line[line.index(MARKER) + len(MARKER) :].split('"', 1)[0].split()
    sys.stderr.write("".join(output))
    raise AssertionError("the page never reported its marks")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("ladybird_binary")
    ladybird_binary = parser.parse_args().ladybird_binary
    server = helpers["LocalHTTPServer"](("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix="ladybird-content-blocker-trust-") as directory:
            profile = Path(directory)
            lists = profile / "data" / "ContentBlocking" / "Lists"
            lists.mkdir(parents=True)
            for identifier, source in SOURCES.items():
                (lists / f"{identifier}.txt").write_text(rules_for(source))
            (profile / "config").mkdir()
            (profile / "config" / "Settings.json").write_text(
                json.dumps(
                    {
                        "firstRunComplete": True,
                        "backgroundNetworking": {"enabled": False},
                        "contentBlockers": {
                            "enabled": True,
                            "defaultListsRevision": 1,
                            "builtInLists": {"ublockFilters": True, "easyList": True},
                            "customSubscriptions": [
                                {
                                    "identifier": "customSubscription",
                                    "url": "https://example.com/filters.txt",
                                    "enabled": True,
                                }
                            ],
                            "customFilters": rules_for("Custom"),
                        },
                    }
                )
            )
            command_line_list = profile / "command-line-list.txt"
            command_line_list.write_text(rules_for("Commandline"))
            resources = profile / "resources.json"
            resources.write_text(json.dumps(RESOURCES))

            process = subprocess.Popen(
                [
                    ladybird_binary,
                    "--headless=manual",
                    f"--profile-path={profile}",
                    f"--content-blocker-list={command_line_list}",
                    f"--content-blocker-resources={resources}",
                    f"http://127.0.0.1:{server.server_port}/",
                ],
                stderr=subprocess.PIPE,
            )
            try:
                marks = read_marks(process)
            finally:
                process.kill()
                process.wait()
    finally:
        server.shutdown()

    sources = ["Ublock", "Easylist", "Subscription", "Custom", "Commandline"]
    expected = sorted(["trustedUblock"] + [f"plain{source}" for source in sources])
    if marks != expected:
        print(f"FAIL: the scriptlets that ran were {marks}, not {expected}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
