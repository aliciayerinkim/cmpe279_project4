#!/usr/bin/env python3
"""
CMPE 279 Project 4: Mini ZAP

A breadth-first (BFS) web spider.  Given an input file with a crawl limit and
one or more seed URLs, it crawls pages that stay inside the seed domain(s),
following links that either

    1. have the same domain as a seed, or
    2. are a relative path

It records every crawled URL and its href links to  crawled.txt .
Whenever a crawled page contains an HTML <form>, it writes that URL to
forms.txt , sends a reflected-XSS probe using the form's own method (GET/POST)
and action, echoes the response, and reports whether reflected XSS was found.

--------------------------------------------------------------------------
Usage:
    python3 crawler.py <input_file> [cookie]

Input file:
    line 1      maximum number of pages to crawl (an integer)
    line 2..n   one seed URL per line

Optional 2nd argument  (or the CRAWLER_COOKIE environment variable):
    a Cookie header value sent with EVERY request, e.g.
        "PHPSESSID=0123abcd...; security=low"
    DVWA requires you to be logged in, so pass the PHPSESSID + security
    cookie you copy from your browser's dev tools after logging in.

Output files (written in the current directory):
    crawled.txt   URL line, then a line with all of its href links, repeated
    forms.txt     per page that has a form: the URL, the echoed response,
                  and a verdict line about reflected XSS
--------------------------------------------------------------------------
"""

import sys
import os
from collections import deque
from urllib.parse import urljoin, urlparse, urlencode, urldefrag
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from html.parser import HTMLParser

# A unique canary payload. If it comes back verbatim (not HTML-escaped) in the
# response, the input was reflected without sanitisation -> reflected XSS.
XSS_PAYLOAD = "<script>alert('xss_canary_279')</script>"
USER_AGENT = "MiniZAP-CMPE279/1.0"
TIMEOUT = 15  # seconds per request


class PageParser(HTMLParser):
    """Collect anchor hrefs and HTML forms (method, action, input field names)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs = []
        self.forms = []
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a":
            href = a.get("href")
            if href:
                self.hrefs.append(href.strip())
        elif tag == "form":
            self._current_form = {
                "method": (a.get("method") or "get").lower(),
                "action": a.get("action") or "",
                "inputs": [],
            }
            self.forms.append(self._current_form)
        elif tag in ("input", "textarea", "select") and self._current_form is not None:
            name = a.get("name")
            if name:
                self._current_form["inputs"].append(name)

    # <input .../> self-closing tags arrive here, route them through the same logic
    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "form":
            self._current_form = None


def fetch(url, cookie=None, data=None, method=None):
    """Fetch a URL. Returns (final_url, response_text). `data` (dict) -> form body."""
    headers = {"User-Agent": USER_AGENT}
    if cookie:
        headers["Cookie"] = cookie
    body = urlencode(data).encode() if data is not None else None
    req = Request(url, data=body, headers=headers, method=method)
    with urlopen(req, timeout=TIMEOUT) as resp:
        raw = resp.read()
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.geturl(), raw.decode(charset, errors="replace")


def in_scope(href, base_url, allowed_domains):
    """
    Apply the assignment's two rules and return the absolute URL to crawl,
    or None if the link is out of scope / not crawlable.
      - absolute URL  -> keep only if its domain is one of the seed domains
      - relative path -> keep, resolved against the current page
    """
    parsed = urlparse(href)
    if parsed.scheme and parsed.scheme not in ("http", "https"):
        return None  # mailto:, javascript:, tel:, etc.

    if parsed.netloc:  # absolute URL
        if parsed.netloc not in allowed_domains:
            return None  # different domain -> out of scope
        absolute = href
    else:  # relative path -> in scope, resolve against the current page
        absolute = urljoin(base_url, href)

    absolute, _ = urldefrag(absolute)  # drop any #fragment
    p = urlparse(absolute)
    if p.scheme not in ("http", "https") or p.netloc not in allowed_domains:
        return None
    return absolute


def test_form_for_xss(page_url, base_url, form, cookie, forms_out):
    """Send a reflected-XSS probe to one form and record the result in forms.txt."""
    action = urljoin(base_url, form["action"]) if form["action"] else base_url
    method = "POST" if form["method"] == "post" else "GET"

    # Put the canary into every named field (fall back to a generic field name).
    params = {name: XSS_PAYLOAD for name in form["inputs"]} or {"test": XSS_PAYLOAD}

    try:
        if method == "GET":
            sep = "&" if urlparse(action).query else "?"
            target = action + sep + urlencode(params)
            _, resp = fetch(target, cookie=cookie)
        else:
            _, resp = fetch(action, cookie=cookie, data=params, method="POST")
    except (HTTPError, URLError, Exception) as e:  # noqa: BLE001
        resp = "[error sending XSS probe: %s]" % e

    vulnerable = XSS_PAYLOAD in resp

    forms_out.write(page_url + "\n")
    forms_out.write("-------- response (%s %s) --------\n" % (method, action))
    forms_out.write(resp + "\n")
    forms_out.write("-------- end response --------\n")
    if vulnerable:
        forms_out.write("The above URL has reflected XSS vulnerability\n\n")
    else:
        forms_out.write("The above URL has no reflected XSS vulnerability\n\n")
    forms_out.flush()


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 crawler.py <input_file> [cookie]")
        sys.exit(1)

    infile = sys.argv[1]
    cookie = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("CRAWLER_COOKIE")

    with open(infile) as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    if not lines:
        print("Input file is empty.")
        sys.exit(1)

    max_pages = int(lines[0])
    seeds = lines[1:]
    allowed_domains = {urlparse(s).netloc for s in seeds}

    # BFS queue, seeded in order.
    queue = deque()
    queued = set()
    for s in seeds:
        s, _ = urldefrag(s)
        if s not in queued:
            queue.append(s)
            queued.add(s)

    visited = set()
    count = 0

    with open("crawled.txt", "w", encoding="utf-8") as crawled, \
         open("forms.txt", "w", encoding="utf-8") as forms_out:

        while queue and count < max_pages:
            url = queue.popleft()
            if url in visited:
                continue
            if "logout" in url.lower():
                continue  # never follow a logout link (it would kill our session)
            visited.add(url)

            try:
                final_url, html = fetch(url, cookie=cookie)
            except (HTTPError, URLError, Exception) as e:  # noqa: BLE001
                crawled.write(url + "\n")
                crawled.write("[error fetching: %s]\n" % e)
                crawled.flush()
                continue

            count += 1
            parser = PageParser()
            parser.feed(html)

            # crawled.txt: the URL, then all of its href links on the next line.
            crawled.write(url + "\n")
            crawled.write(" ".join(parser.hrefs) + "\n")
            crawled.flush()

            # BFS: enqueue every in-scope link we have not seen yet.
            for href in parser.hrefs:
                nxt = in_scope(href, final_url, allowed_domains)
                if nxt and nxt not in visited and nxt not in queued:
                    queue.append(nxt)
                    queued.add(nxt)

            # Any form on this page -> probe it for reflected XSS.
            for form in parser.forms:
                test_form_for_xss(url, final_url, form, cookie, forms_out)

    print("Done. Crawled %d page(s). Wrote crawled.txt and forms.txt" % count)


if __name__ == "__main__":
    main()
