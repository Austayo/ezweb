#!/usr/bin/env python3
"""Smoke test for the ezweb demo (Bluegum Hardware).

Starts the server, follows every link from the home page, then works through each feature:
search and paging, product pages, the quote form's sums and validation, the settings cookies
and one-time message, escaping, the JSON API, error pages, headers and methods.

    smoke.py path/to/ezweb-demo path/to/www
"""
import html.parser
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.parse

failures = []

# Links the demo shows on purpose that don't answer 200.
EXPECTED_STATUS = {
    "/products/9999": 404,
    "/products/drill": 404,
    "/no/such/page": 404,
    "/boom": 500,
}

FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def check(cond, what):
    if not cond:
        failures.append(what)
        print("FAIL:", what, file=sys.stderr)
    return cond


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

    def cookie(self, name):
        """The Set-Cookie header for a cookie, or None."""
        for c in self.all("Set-Cookie"):
            if c.startswith(name + "="):
                return c
        return None

    def by_id(self, ident):
        m = re.search(r'id="%s"[^>]*>([^<]*)<' % re.escape(ident), self.body)
        return m.group(1) if m else None

    def main(self):
        m = re.search(r"<main[^>]*>(.*)</main>", self.body, re.S)
        return m.group(1) if m else ""


class Server:
    def __init__(self, port):
        self.port = port

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read().decode("utf-8", "replace")
        page = Page(r.status, r.getheaders(), data)
        conn.close()
        return page

    def get(self, path, cookies=None, headers=None):
        h = dict(headers or {})
        if cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        return self.request("GET", path, headers=h)

    def post(self, path, fields, cookies=None):
        h = dict(FORM)
        if cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        return self.request("POST", path, urllib.parse.urlencode(fields), h)


class Checker(html.parser.HTMLParser):
    """Collects links and ids, and checks that elements open and close in order."""

    TRACK = {"html", "head", "body", "main", "nav", "header", "footer", "div", "ul", "ol", "li",
             "table", "thead", "tbody", "tfoot", "tr", "td", "th", "code", "p", "h1", "h2", "h3",
             "a", "form", "dl", "dt", "dd", "section", "article", "strong", "em", "span", "small",
             "button", "label", "select", "option"}
    IMPLIED = ("p", "li", "dt", "dd", "tr", "td", "th", "option")

    def __init__(self):
        super().__init__()
        self.links = []
        self.stack = []
        self.errors = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link") and a.get("href"):
            self.links.append(a["href"])
        if tag == "img" and a.get("src"):
            self.links.append(a["src"])
        if a.get("id"):
            if a["id"] in self.ids:
                self.errors.append(f'id "{a["id"]}" is used twice')
            self.ids.add(a["id"])
        if tag in self.TRACK:
            if tag in self.IMPLIED and self.stack and self.stack[-1] == tag:
                self.stack.pop()
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag not in self.TRACK:
            return
        while self.stack and self.stack[-1] in self.IMPLIED and self.stack[-1] != tag:
            self.stack.pop()
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"</{tag}> doesn't match <{self.stack[-1] if self.stack else 'nothing'}>")
            return
        self.stack.pop()


def money(cents):
    """What store_money writes: $1,234.50."""
    return "${:,}.{:02d}".format(cents // 100, cents % 100)


def gst(cents):
    return (cents + 5) // 10


def crawl(srv):
    seen, queue, ids_by_path, anchors = set(), ["/"], {}, []
    while queue:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        page = srv.get(path)
        want = EXPECTED_STATUS.get(path, 200)
        if not check(page.status == want, f"GET {path} is {want} (got {page.status})"):
            continue
        ctype = page.header("Content-Type") or ""
        if not ctype.startswith("text/html"):
            continue
        check("script-src 'none'" in (page.header("Content-Security-Policy") or ""),
              f"{path} carries the content security policy")
        check((page.header("Server-Timing") or "").startswith("app;dur="), f"{path} has Server-Timing")
        c = Checker()
        c.feed(page.body)
        for e in c.errors[:3]:
            check(False, f"{path}: {e}")
        ids_by_path[path] = c.ids
        check(page.body.count("<h1") == 1, f"{path} has one <h1>")
        check(re.search(r"<title>[^<]+ · Bluegum Hardware</title>", page.body) is not None,
              f"{path} has a <title> from the layout")
        check('<header class="site">' in page.body and '<footer class="site">' in page.body,
              f"{path} renders inside the layout")
        check("@" not in re.sub(r"<code>.*?</code>", "", page.main(), flags=re.S),
              f"{path} has no stray @ outside <code>")
        for link in c.links:
            link = link.replace("&amp;", "&")
            if link.startswith("#"):
                check(link[1:] in c.ids, f"{path}: anchor {link} exists")
            elif link.startswith("/"):
                target, _, anchor = link.partition("#")
                if anchor:
                    anchors.append((path, target, anchor))
                if target not in seen:
                    queue.append(target)
            else:
                check(False, f"{path}: link {link} leaves the site")
    for src, target, anchor in anchors:
        if target in ids_by_path:
            check(anchor in ids_by_path[target], f"{src}: anchor {target}#{anchor} exists")
    print(f"checked {len(seen)} URLs")


def api(srv, query=""):
    r = srv.get("/api/products" + query)
    check(r.status == 200 and (r.header("Content-Type") or "").startswith("application/json"),
          f"/api/products{query} is JSON")
    try:
        return json.loads(r.body)
    except ValueError as e:
        check(False, f"/api/products{query} parses as JSON: {e}")
        return []


def card_names(page):
    return re.findall(r'<h3><a href="/products/\d+">([^<]*)</a></h3>', page.body)


def test_catalogue(srv, everything):
    check(len(everything) == 16, f"the API lists 16 products ({len(everything)})")
    for p in everything:
        check(p["gst_cents"] == gst(p["price_cents"]), f"API GST for {p['name']} is rounded to the cent")
    safety = api(srv, "?category=Safety")
    check(safety and all(p["category"] == "Safety" for p in safety), "the API filters by category")
    screws = api(srv, "?q=screw")
    check(len(screws) > 0 and len(screws) < len(everything), "the API searches")
    both = api(srv, "?q=screw&category=Hand%20tools")
    check(all(p["category"] == "Hand tools" for p in both) and len(both) <= len(screws),
          "the API combines search and category")

    # Search: the page shows what the API found, in name order by default.
    r = srv.get("/products?q=screw")
    check(sorted(card_names(r)) == sorted(html_escape(p["name"]) for p in screws),
          "searching the products page finds the same items as the API")
    check(re.search(r'<p class="count">%d products? matching “screw”' % len(screws), r.body) is not None,
          "the products page counts what it found")
    check('value="screw"' in r.body, "the search box keeps the search")

    garden = api(srv, "?category=Garden")
    r = srv.get("/products?category=Garden&sort=price")
    by_price = [html_escape(p["name"]) for p in sorted(garden, key=lambda p: (p["price_cents"], p["name"].lower()))]
    check(card_names(r) == by_price[:6], "sorting by price orders the garden range")
    check('<option value="price" selected>' in r.body and '<option value="Garden" selected>' in r.body,
          "the filters show what was chosen")
    r = srv.get("/products?sort=price-desc")
    desc = sorted(everything, key=lambda p: (-p["price_cents"], p["name"].lower()))
    check(card_names(r) == [html_escape(p["name"]) for p in desc[:6]], "sorting by price, high to low")
    r = srv.get("/products")
    by_name = sorted(everything, key=lambda p: p["name"].lower())
    check(card_names(r) == [html_escape(p["name"]) for p in by_name[:6]], "products are in name order by default")

    # Paging: 16 products, 6 to a page.
    pages = [srv.get(f"/products?page={n}") for n in (1, 2, 3)]
    counts = [len(card_names(p)) for p in pages]
    check(counts == [6, 6, 4], f"16 products page as 6, 6, 4 ({counts})")
    check(len({n for p in pages for n in card_names(p)}) == 16, "every product appears on one page")
    check('<span aria-current="page">2</span>' in pages[1].body and 'rel="prev"' in pages[1].body
          and 'rel="next"' in pages[1].body, "the pager marks the page and links both ways")
    r = srv.get("/products?page=99")
    check(r.status == 200 and card_names(r) == card_names(pages[0]), "a page past the end shows the first")
    r = srv.get("/products?q=zzzqqq")
    check('class="empty"' in r.body, "an empty search says nothing matched")
    r = srv.get("/products?q=%3Cb%3Ex")
    check("<b>x" not in r.body and "&lt;b&gt;x" in r.body, "the products page escapes the search")

    # A product page.
    p = next(p for p in everything if p["id"] == 7)
    r = srv.get("/products/7")
    check(r.status == 200 and f"<h1>{html_escape(p['name'])}</h1>" in r.body, "a product page shows the product")
    check(f"<dd>{money(p['price_cents'])}</dd>" in r.body and f"<dd>{money(p['gst_cents'])}</dd>" in r.body
          and f"<dd>{money(p['price_cents'] + p['gst_cents'])}</dd>" in r.body,
          "a product page shows the price with and without GST")
    check('<meta name="description"' in r.body.split("</head>")[0], "a product page adds to <head> through a section")
    check('href="/quote?add=7"' in r.body, "a product page links to the quote")
    out = srv.get("/products/3")
    check("Out of stock" in out.body, "an item with no stock says so")


def html_escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def test_quote(srv, everything):
    by_id = {p["id"]: p for p in everything}
    r = srv.get("/quote?add=7")
    check(re.search(r'name="q_7" value="1"', r.body) is not None, "?add= puts one of the item in the quote")
    check(r.body.count('name="q_') == 16, "the quote form has a field for every product")

    order = {1: 3, 7: 2, 12: 10, 16: 1}
    r = srv.post("/quote", {f"q_{k}": str(v) for k, v in order.items()} | {"q_2": "", "q_5": "0"})
    sub = sum(by_id[k]["price_cents"] * v for k, v in order.items())
    check(r.status == 200, f"a good quote is 200 ({r.status})")
    check(r.by_id("subtotal") == money(sub), f"quote subtotal is {money(sub)} ({r.by_id('subtotal')})")
    check(r.by_id("gst") == money(gst(sub)), f"quote GST is {money(gst(sub))} ({r.by_id('gst')})")
    check(r.by_id("total") == money(sub + gst(sub)), f"quote total is {money(sub + gst(sub))} ({r.by_id('total')})")
    check('name="q_12" value="10"' in r.body, "the quote form keeps the quantities")

    # GST is rounded once, on the subtotal, never line by line.
    for p in everything:
        if 7 * gst(p["price_cents"]) != gst(7 * p["price_cents"]):
            r = srv.post("/quote", {f"q_{p['id']}": "7"})
            check(r.by_id("gst") == money(gst(7 * p["price_cents"])), "GST is rounded on the subtotal")
            break

    r = srv.post("/quote", {"q_1": "abc", "q_7": "2"})
    check(r.status == 422, f"a bad quantity is 422 ({r.status})")
    check('<tr class="bad">' in r.body and 'name="q_1" value="abc"' in r.body,
          "a bad quantity marks the row and keeps what was typed")
    check('id="subtotal"' not in r.body, "a bad quantity shows no result")
    for bad in ("1000", "-1", "1.5", "1e3", " 2", "9999999999"):
        r = srv.post("/quote", {"q_1": bad})
        check(r.status == 422, f"quantity {bad!r} is refused ({r.status})")
    r = srv.post("/quote", {"q_1": "<script>"})
    check("<script>" not in r.body and 'value="&lt;script&gt;"' in r.body, "the quote form escapes what was typed")
    r = srv.post("/quote", {"q_1": "0"})
    check(r.status == 422 and "at least one item" in r.body, "an empty quote is 422")
    r = srv.post("/quote", {})
    check(r.status == 422, "a quote with no fields is 422")


def test_settings(srv):
    r = srv.post("/settings", {"name": "  Sam Smith ", "gst": "inc", "action": "save"})
    check(r.status == 303 and r.header("Location") == "/settings", f"saving settings redirects with 303 ({r.status})")
    name = r.cookie("name") or ""
    check(name.startswith("name=Sam%20Smith;") and "HttpOnly" in name and "SameSite=Lax" in name,
          f"saving sets the name cookie, encoded and trimmed ({name})")
    check((r.cookie("gst") or "").startswith("gst=inc;"), "saving sets the GST cookie")
    check((r.cookie("flash") or "").startswith("flash=saved;"), "saving leaves a one-time message")

    jar = {"name": "Sam%20Smith", "gst": "inc"}
    after = srv.get("/settings", cookies=jar | {"flash": "saved"})
    check("Your settings were saved." in after.body, "the next page shows the message")
    check("Max-Age=0" in (after.cookie("flash") or ""), "showing the message deletes its cookie")
    check('<span class="hello">Hi, Sam Smith</span>' in after.body, "the layout greets by name")
    check('value="Sam Smith"' in after.body and 'value="inc" checked' in after.body, "the form shows the saved settings")
    again = srv.get("/settings", cookies=jar)
    check("Your settings were saved." not in again.body and again.cookie("flash") is None,
          "the message shows only once")
    home = srv.get("/", cookies=jar)
    check("Welcome back, Sam Smith." in home.body, "the home page reads the name")

    # Prices follow the GST setting.
    p7 = next(p for p in api(srv) if p["id"] == 7)
    ex = srv.get("/products/7")
    inc = srv.get("/products/7", cookies={"gst": "inc"})
    check(f'{money(p7["price_cents"])} <small>ex GST</small>' in ex.body, "prices exclude GST by default")
    check(f'{money(p7["price_cents"] + p7["gst_cents"])} <small>inc GST</small>' in inc.body,
          "prices include GST when chosen")

    # Escaping: a name with markup comes back as text.
    r = srv.post("/settings", {"name": "<script>alert(1)</script>", "action": "save"})
    check(r.status == 303, "a name with markup is allowed (it's escaped, not refused)")
    stored = (r.cookie("name") or "").split(";")[0].split("=", 1)[-1]
    check("<" not in stored and ">" not in stored, "the name cookie is percent-encoded")
    check((r.cookie("gst") or "").count("Max-Age=0") == 1, "saving without GST deletes the GST cookie")
    home = srv.get("/", cookies={"name": stored})
    check("<script>" not in home.body and "&lt;script&gt;alert(1)&lt;/script&gt;" in home.body,
          "the name is escaped on the page")

    for bad in ("x" * 41, "a\x01b", "tab\there"):
        r = srv.post("/settings", {"name": bad, "action": "save"})
        check(r.status == 422 and 'class="error"' in r.body and r.cookie("name") is None,
              f"an invalid name ({bad[:12]!r}) is 422 and saves nothing")
    r = srv.post("/settings", {"name": "é" * 40, "action": "save"})
    check(r.status == 303, "a 40-character name of accented letters is allowed")
    odd = srv.get("/", cookies={"name": "%01%02"})
    check("Welcome back" not in odd.body, "a bad name cookie is ignored")

    r = srv.post("/settings", {"name": "", "action": "save"})
    check("Max-Age=0" in (r.cookie("name") or ""), "saving an empty name deletes the cookie")
    r = srv.post("/settings", {"action": "clear"})
    check(r.status == 303 and "Max-Age=0" in (r.cookie("name") or "") and "Max-Age=0" in (r.cookie("gst") or "")
          and (r.cookie("flash") or "").startswith("flash=cleared;"), "clearing deletes both cookies")
    cleared = srv.get("/settings", cookies={"flash": "cleared"})
    check("Your settings were cleared." in cleared.body, "clearing shows its own message")
    junk = srv.get("/settings", cookies={"flash": "%3Cb%3E"})
    check('class="flash"' not in junk.body, "an unknown message code shows nothing")


def test_errors_and_protocol(srv):
    r = srv.get("/products/9999")
    check(r.status == 404 and "We couldn't find that" in r.body and '<header class="site">' in r.body,
          "an unknown product gets the status page, with the layout")
    check("script-src 'none'" in (r.header("Content-Security-Policy") or ""), "error pages keep the security headers")
    check('<meta name="description"' not in r.body, "the failed page's own output is dropped")
    r = srv.get("/%3Cscript%3E")
    check(r.status == 404 and "<script>" not in r.body, "the 404 page escapes the path")
    r = srv.get("/boom")
    check(r.status == 500 and "Something broke on our side" in r.body, "a failing handler gets the 500 page")
    check("this never reaches the browser" not in r.body, "a failing handler's output is thrown away")
    r = srv.request("DELETE", "/quote")
    allow = r.header("Allow") or ""
    check(r.status == 405 and "GET" in allow and "POST" in allow, f"DELETE /quote is 405 with Allow ({allow})")
    check("That isn't allowed here" in r.body, "405 uses the status page")

    r = srv.request("HEAD", "/products")
    check(r.status == 200 and r.body == "", "HEAD works")
    r = srv.get("/health")
    check(r.status == 200 and json.loads(r.body) == {"status": "ok"}, "the health check answers")
    r = srv.get("/static/style.css")
    check(r.status == 200 and (r.header("Content-Type") or "").startswith("text/css"), "the stylesheet is served")
    r = srv.get("/static/logo.svg")
    check(r.status == 200 and (r.header("Content-Type") or "").startswith("image/svg+xml"), "the logo is served")
    r = srv.get("/static/../src/main.c")
    check(r.status in (400, 404), f"static files stay in their directory ({r.status})")

    r = srv.get("/hello/%3Cb%3Ebold%3C%2Fb%3E")
    check("Hello, &lt;b&gt;bold&lt;/b&gt;!" in r.body, "route parameters are decoded and escaped")

    r = srv.get("/about/request?colour=blue&x=%3Ci%3E", headers={"User-Agent": "smoke <b>test</b>"})
    check("<code>/about/request</code>" in r.body, "the inspector shows the path")
    check("<code>colour=blue&amp;x=%3Ci%3E</code>" in r.body, "the inspector shows the query string")
    check("smoke &lt;b&gt;test&lt;/b&gt;" in r.body, "the inspector escapes headers")
    check(re.search(r"worker process <strong>\d+</strong>", r.body) is not None, "the inspector names the worker")
    r = srv.get("/about/features")
    check('<nav class="side"' in r.body and 'href="/about/features" aria-current="page"' in r.body
          and 'href="/about" aria-current="page"' in r.body, "the nested layout adds the side menu and marks the page")


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    exe, www = sys.argv[1], sys.argv[2]
    port = free_port()
    env = dict(os.environ, DEMO_WWW=www)
    server = subprocess.Popen([exe, "--bind", "127.0.0.1", "--port", str(port), "--workers", "2", "-q"],
                              env=env, stderr=subprocess.PIPE, text=True)
    srv = Server(port)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        crawl(srv)
        everything = api(srv)
        test_catalogue(srv, everything)
        test_quote(srv, everything)
        test_settings(srv)
        test_errors_and_protocol(srv)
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
