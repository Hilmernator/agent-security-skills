"""Open pages of the loopback instance in a headless browser and say what ran there. Started by probe.py under
`uv run --with playwright`; reads one JSON job on stdin and writes one JSON summary on stdout.

What a page did, never what it showed: dialogs that carry the marker (a payload ran), requests the page tried to send
to any other origin (blocked, the host recorded), the cookies the instance set and their flags, the names of storage
keys whose value looks like a token, whether the page came with a Content-Security-Policy.
"""
import json
import re
import sys
from urllib.parse import urljoin, urlsplit

from playwright.sync_api import sync_playwright

TOKEN = re.compile(r"(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|[A-Fa-f0-9]{32,}|[A-Za-z0-9_-]{40,})")


def main():
    job = json.load(sys.stdin)
    origin, marker, pages, crawl = job["origin"], job["marker"], job["paths"], job["crawl"]
    dialogs, outside, visited, seen = [], set(), [], set()
    with sync_playwright() as play:
        browser = play.chromium.launch()
        # The instance is this machine's own (probe.py allows nothing else); its development certificate is not a finding.
        # A session cookie goes into the browser's own jar, not into a fixed header, which the browser does not send as
        # the app expects once a page has set cookies of its own.
        headers = {key: value for key, value in job["headers"].items() if key.lower() != "cookie"}
        cookie = next((value for key, value in job["headers"].items() if key.lower() == "cookie"), "")
        context = browser.new_context(extra_http_headers=headers, ignore_https_errors=job["origin"].startswith("https://"))
        jar = [pair.strip().split("=", 1) for pair in cookie.split(";")]
        given = {name: value for name, value in (p for p in jar if len(p) == 2 and p[0])}
        if given:
            context.add_cookies([{"name": name, "value": value, "url": origin} for name, value in given.items()])

        def guard(route):
            url = route.request.url
            parts = urlsplit(url)
            if f"{parts.scheme}://{parts.netloc}" == origin or parts.scheme in ("data", "blob", "about"):
                return route.continue_()
            outside.add(parts.hostname or parts.scheme)
            return route.abort()

        context.route("**/*", guard)
        page = context.new_page()
        page.on("dialog", lambda dialog: (dialogs.append({"page": urlsplit(page.url).path, "kind": dialog.type,
                                                          "marker": marker in dialog.message}), dialog.dismiss()))
        queue = list(pages)
        while queue and len(visited) < job["limit"]:
            path = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            try:
                answer = page.goto(origin + path, wait_until="load", timeout=15000)
                page.wait_for_timeout(1500)
            except Exception as error:  # a page that never loads is a row, not the end of the probe
                visited.append({"path": path, "error": type(error).__name__})
                continue
            headers = answer.headers if answer else {}
            visited.append({"path": path, "status": answer.status if answer else None,
                            "csp": "content-security-policy" in headers})
            if crawl:
                for link in page.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))"):
                    target = urlsplit(urljoin(origin + path, link))
                    if f"{target.scheme}://{target.netloc}" == origin and target.path not in seen:
                        queue.append(target.path + (f"?{target.query}" if target.query else ""))
        storage = page.evaluate("() => { const out = []; for (const name of ['localStorage', 'sessionStorage']) { let s; try { s = window[name]; } catch (e) { continue; } if (!s) continue; for (let i = 0; i < s.length; i++) out.push([name === 'localStorage' ? 'local' : 'session', s.key(i), s.getItem(s.key(i))]); } return out; }") if visited else []
        cookies = context.cookies()
        browser.close()
    json.dump({"pages": visited,
               "dialogs": dialogs,
               "outside": sorted(outside),
               # a cookie the probe put in itself carries the probe's flags, not the app's, until the app sets it again
               "cookies": [{"name": c["name"], "httpOnly": c["httpOnly"], "secure": c["secure"], "sameSite": c["sameSite"]} for c in cookies
                           if given.get(c["name"]) != c["value"]],
               "token_storage": [{"store": store, "key": key} for store, key, value in storage if value and TOKEN.search(value)]}, sys.stdout)


if __name__ == "__main__":
    main()
