#!/usr/bin/env python3
#
# Copyright (c) 2026-present, the Ladybird developers.
#
# SPDX-License-Identifier: BSD-2-Clause

# Turning content blocking off for a site turns off everything the content blocker does to its pages: the requests it
# blocks, the Content-Security-Policy that `$csp` rules add, the elements that cosmetic and procedural filters hide or
# remove, and the scriptlets it injects. It stays off for the site when the browser starts again, and turning it back
# on brings everything back.

import http.server
import json
import runpy
import sys
import tempfile
import threading

from pathlib import Path

helpers = runpy.run_path(str(Path(__file__).with_name("test-webdriver-delete-session.py")))
request = helpers["request"]

GIF = bytes.fromhex("47494638396101000100800000ffffff00000021f90401000000002c00000000010001000002024401003b")

PAGE = b"""<!doctype html>
<div class="cosmetic-ad">ad</div>
<div class="card">Sponsored</div>
<img id="ad-image" src="/ad.gif">
"""

RULES = "\n".join(
    [
        "||127.0.0.1^*/ad.gif",
        "||127.0.0.1^*/page$csp=connect-src 'none'",
        "127.0.0.1##.cosmetic-ad",
        "127.0.0.1##.card:has-text(Sponsored):remove()",
        "127.0.0.1##+js(plain-mark)",
    ]
)

RESOURCES = {
    "redirects": [],
    "scriptlets": [
        {
            "name": "plain-mark.js",
            "aliases": [],
            "body": "function plainMark() { window.contentBlockerScriptletRan = true; }",
            "dependencies": [],
        },
    ],
}

# What each part of the content blocker did to the page: true where it did what it does.
PROBE = """
const done = arguments[arguments.length - 1];
const image = document.getElementById('ad-image');
const imageLoaded = new Promise(resolve => {
    if (image.complete) resolve(image.naturalWidth > 0);
    image.onload = () => resolve(true);
    image.onerror = () => resolve(false);
});
Promise.all([
    imageLoaded,
    fetch('/connect').then(() => true, () => false),
]).then(([imageLoaded, fetched]) => done({
    network: !imageLoaded,
    csp: !fetched,
    cosmetic: getComputedStyle(document.querySelector('.cosmetic-ad')).display === 'none',
    procedural: document.querySelector('.card') === null,
    scriptlet: window.contentBlockerScriptletRan === true,
}));
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/page":
            body, content_type = PAGE, "text/html"
        elif self.path == "/ad.gif":
            body, content_type = GIF, "image/gif"
        elif self.path == "/connect":
            body, content_type = b"ok", "text/plain"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def with_session(webdriver_binary, directory, body):
    process, port = helpers["launch_webdriver"](webdriver_binary, "--headless", "--profile-path", directory)
    session = None
    try:
        session = helpers["create_session"](port)

        def command(path, data):
            status, payload, raw = request(port, "POST", f"/session/{session}/{path}", data)
            assert status == 200, raw
            return payload["value"]

        command("timeouts", {"script": 30000})
        return body(command)
    finally:
        if session:
            request(port, "DELETE", f"/session/{session}")
        process.terminate()
        process.wait(timeout=10)


def main():
    webdriver_binary = sys.argv[1]
    server = helpers["LocalHTTPServer"](("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    page_url = f"http://127.0.0.1:{server.server_port}/page"
    everything = {"network": True, "csp": True, "cosmetic": True, "procedural": True, "scriptlet": True}
    nothing = {name: False for name in everything}

    try:
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory)
            (profile / "config").mkdir()
            (profile / "config" / "Settings.json").write_text(
                json.dumps(
                    {
                        "backgroundNetworking": {"enabled": False},
                        "contentBlockers": {"enabled": True, "customFilters": RULES},
                    }
                )
            )
            (profile / "data" / "ContentBlocking").mkdir(parents=True)
            (profile / "data" / "ContentBlocking" / "resources.json").write_text(json.dumps(RESOURCES))

            def set_site_enabled(command, enabled):
                command("url", {"url": "about:settings#blocking"})
                command(
                    "execute/async",
                    {
                        "script": """
                        const [enabled, done] = arguments;
                        const receive = event => {
                            if (event.detail.name !== 'loadSettings') return;
                            const disabled = event.detail.data.contentBlockers?.disabledSites ?? [];
                            if (disabled.includes('127.0.0.1') === enabled) return;
                            document.removeEventListener('WebUIMessage', receive);
                            done();
                        };
                        document.addEventListener('WebUIMessage', receive);
                        ladybird.sendMessage('setContentBlockerEnabledForSite', { site: '127.0.0.1', enabled });
                        ladybird.sendMessage('loadCurrentSettings');
                    """,
                        "args": [enabled],
                    },
                )

            def probe(command):
                command("url", {"url": page_url})
                return command("execute/async", {"script": PROBE, "args": []})

            def first_run(command):
                results = [probe(command)]
                set_site_enabled(command, False)
                results.append(probe(command))
                return results

            on, off = with_session(webdriver_binary, directory, first_run)
            assert on == everything, f"with content blocking on: {on}"
            assert off == nothing, f"with content blocking off for the site: {off}"

            saved = json.loads((profile / "config" / "Settings.json").read_text())
            assert saved["contentBlockers"]["disabledSites"] == ["127.0.0.1"], saved["contentBlockers"]

            def second_run(command):
                results = [probe(command)]
                set_site_enabled(command, True)
                results.append(probe(command))
                return results

            after_restart, back_on = with_session(webdriver_binary, directory, second_run)
            assert after_restart == nothing, f"after the browser started again: {after_restart}"
            assert back_on == everything, f"with content blocking back on for the site: {back_on}"
            print(f"on: {on}\noff: {off}\nafter restart: {after_restart}\nback on: {back_on}")
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
