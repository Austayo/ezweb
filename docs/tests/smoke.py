#!/usr/bin/env python3
"""Smoke test for the documentation site.

Starts the server, requests every page in the sidebar, follows every internal link on every
page, and checks the theme switcher, search, error pages and headers.

    smoke.py path/to/ezweb-docs path/to/www
"""
import html.parser
import http.client
import os
import re
import signal
import socket
import subprocess
import sys
import time

failures = []


def check(cond, what):
    if not cond:
        failures.append(what)
        print("FAIL:", what, file=sys.stderr)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Page:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    def header(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]


def request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=headers or {})
    r = conn.getresponse()
    data = r.read().decode("utf-8", "replace")
    page = Page(r.status, r.getheaders(), data)
    conn.close()
    return page


class Checker(html.parser.HTMLParser):
    """Collects links and checks that block elements open and close in order."""

    VOID = {"meta", "link", "input", "br", "hr", "img", "source", "wbr", "path", "rect"}
    TRACK = {"html", "head", "body", "main", "nav", "header", "footer", "div", "ul", "ol", "li",
             "table", "thead", "tbody", "tr", "td", "th", "pre", "code", "p", "h1", "h2", "h3",
             "a", "form", "dl", "dt", "dd", "section", "strong", "em", "span", "button", "label"}

    def __init__(self):
        super().__init__()
        self.links = []
        self.stack = []
        self.errors = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        if tag in ("link",) and a.get("href"):
            self.links.append(a["href"])
        if a.get("id"):
            self.ids.add(a["id"])
        if tag in self.TRACK:
            # <p> and <li> close implicitly; treat a new one as closing the old one.
            if tag in ("p", "li", "dt", "dd", "tr", "td", "th") and self.stack and self.stack[-1] == tag:
                self.stack.pop()
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag not in self.TRACK:
            return
        while self.stack and self.stack[-1] in ("p", "li", "dt", "dd") and self.stack[-1] != tag:
            self.stack.pop()
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"</{tag}> doesn't match <{self.stack[-1] if self.stack else 'nothing'}>")
            return
        self.stack.pop()


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    exe, www = sys.argv[1], sys.argv[2]
    port = free_port()
    env = dict(os.environ, DOCS_WWW=www)
    server = subprocess.Popen([exe, "--bind", "127.0.0.1", "--port", str(port), "--workers", "2", "-q"],
                              env=env, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)

        home = request(port, "GET", "/")
        check(home.status == 200, "GET / is 200")
        csp = home.header("Content-Security-Policy") or ""
        check("script-src 'none'" in csp, "pages carry the content security policy")
        side = re.search(r'<nav class="side".*?</nav>', home.body, re.S)
        check(side is not None, "the home page has the sidebar")
        nav = re.findall(r'href="(/[^"]*)"', side.group(0) if side else "")
        check(len(nav) >= 16, f"the sidebar lists the pages ({len(nav)} found)")

        seen, queue, bad_links = set(), list(dict.fromkeys(nav)), []
        ids_by_path, anchor_links = {}, []
        while queue:
            path = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            page = request(port, "GET", path)
            if page.status != 200:
                bad_links.append(f"{path} -> {page.status}")
                continue
            ctype = page.header("Content-Type") or ""
            if not ctype.startswith("text/html"):
                continue
            c = Checker()
            c.feed(page.body)
            for e in c.errors[:3]:
                check(False, f"{path}: {e}")
            ids_by_path[path] = c.ids
            check(page.body.count("<h1") == 1, f"{path} has one <h1>")
            check("<title>" in page.body, f"{path} has a <title>")
            for link in c.links:
                if link.startswith("#"):
                    check(link[1:] in c.ids, f"{path}: anchor {link} exists")
                elif link.startswith("/"):
                    target, _, anchor = link.partition("#")
                    if anchor:
                        anchor_links.append((path, target, anchor))
                    if target not in seen:
                        queue.append(target)
        for b in bad_links:
            check(False, f"broken link: {b}")
        for src, target, anchor in anchor_links:
            if target in ids_by_path:
                check(anchor in ids_by_path[target], f"{src}: anchor {target}#{anchor} exists")
        print(f"checked {len(seen)} URLs")

        css = request(port, "GET", "/static/site.css")
        check(css.status == 200 and (css.header("Content-Type") or "").startswith("text/css"), "CSS is served")

        missing = request(port, "GET", "/no/such/page")
        check(missing.status == 404, "unknown pages are 404")
        check("Page not found" in missing.body and 'class="side"' in missing.body,
              "the 404 page uses the layout")
        evil = request(port, "GET", "/%3Cscript%3E")
        check("<script>" not in evil.body, "the 404 page escapes the path")

        found = request(port, "GET", "/search?q=middleware")
        check('href="/middleware"' in found.body, "search finds the middleware page")
        demo = request(port, "GET", "/search?q=demo")
        check('href="/start"' in demo.body, "search finds the demo app")
        nothing = request(port, "GET", "/search?q=zzzqqq")
        check("Nothing matched" in nothing.body, "search says when nothing matched")
        xss = request(port, "GET", "/search?q=%3Cb%3Ex")
        check("<b>x" not in xss.body and "&lt;b&gt;x" in xss.body, "search escapes the query")

        form = {"Content-Type": "application/x-www-form-urlencoded"}
        r = request(port, "POST", "/theme", "theme=dark&back=%2Frouting", form)
        check(r.status == 303 and r.header("Location") == "/routing", "the theme switch redirects back")
        check(any(c.startswith("theme=dark;") and "HttpOnly" in c for c in r.all("Set-Cookie")),
              "the theme switch sets the cookie")
        r = request(port, "POST", "/theme", "theme=light&back=%2F%2Fevil.example", form)
        check(r.header("Location") == "/", "the theme switch refuses an off-site redirect")
        r = request(port, "POST", "/theme", "theme=auto&back=%2F", form)
        check(any("Max-Age=0" in c for c in r.all("Set-Cookie")), "choosing auto deletes the cookie")
        dark = request(port, "GET", "/", headers={"Cookie": "theme=dark"})
        check('data-theme="dark"' in dark.body, "the layout reads the theme cookie")
        odd = request(port, "GET", "/", headers={"Cookie": "theme=%22%3E%3Cscript%3E"})
        check('data-theme="auto"' in odd.body, "an unknown theme falls back to auto")

        head = request(port, "HEAD", "/routing")
        check(head.status == 200 and head.body == "", "HEAD works")
        wrong = request(port, "DELETE", "/routing")
        check(wrong.status == 405 and "GET" in (wrong.header("Allow") or ""), "wrong methods get 405")
    finally:
        server.send_signal(signal.SIGTERM)
        try:
            _, err = server.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            _, err = server.communicate()
        if "ERROR" in err or "runtime error" in err or server.returncode != 0:
            check(False, f"server log has errors (exit {server.returncode}):\n{err[-2000:]}")

    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
