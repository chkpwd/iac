"""Read pages from wol.jw.org politely and turn them into plain text."""
import hashlib
import html.parser
import json
import pathlib
import re
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://wol.jw.org"
HOST = "wol.jw.org"
DAY = 86400
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
SKIP_CLASSES = {"gen-field", "qu", "parNum", "pageNum", "fn", "pswp"}


class WolError(Exception):
    """WOL could not be read, or a page did not look as expected."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    """Fetches one page at a time, waits between requests, and caches every page on disk."""

    def __init__(self, cache, delay=3.0, retries=3, opener=None, sleep=time.sleep):
        self.cache = pathlib.Path(cache)
        self.cache.mkdir(parents=True, exist_ok=True)
        for f in self.cache.glob("*.json"):
            if time.time() - f.stat().st_mtime > 180 * DAY:
                f.unlink()
        self.delay, self.retries, self.sleep = max(delay, 1.0), retries, sleep  # robots.txt asks for at least 1 second
        self.opener = opener or urllib.request.build_opener(_NoRedirect)
        self.last = 0.0
        self.requests = 0

    def get(self, url, max_age=30 * DAY):
        """Return (final address including its #fragment, HTML)."""
        for _ in range(6):
            url = urllib.parse.urljoin(BASE, url)
            parts = urllib.parse.urlsplit(url)
            if parts.scheme != "https" or parts.hostname != HOST:
                raise WolError(f"refusing to leave {HOST}: {url}")
            page = urllib.parse.urlunsplit(parts._replace(fragment=""))
            saved = self._cached(page, max_age) or self._download(page)
            if not saved.get("location"):
                return url, saved["html"]
            url = urllib.parse.urljoin(page, saved["location"])
        raise WolError(f"too many redirects: {url}")

    def _file(self, page):
        return self.cache / (hashlib.sha256(page.encode()).hexdigest()[:24] + ".json")

    def _cached(self, page, max_age):
        f = self._file(page)
        try:
            saved = json.loads(f.read_text("utf-8"))
        except (OSError, ValueError):
            return None
        return saved if time.time() - saved["time"] < max_age else None

    def _download(self, page):
        error = None
        for attempt in range(self.retries):
            wait = self.last + self.delay * (4 ** attempt) - time.monotonic()
            if self.last and wait > 0:
                self.sleep(wait)
            self.last = time.monotonic()
            self.requests += 1
            request = urllib.request.Request(page, headers={
                "User-Agent": "personal-study-flashcards/1.0", "Accept": "text/html", "Accept-Language": "en"})
            saved = {"url": page, "time": time.time()}
            try:
                with self.opener.open(request, timeout=60) as r:
                    saved["html"] = r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307, 308) and e.headers.get("Location"):
                    saved["location"] = e.headers["Location"]
                elif e.code == 429 or e.code >= 500:
                    error = e
                    continue
                else:
                    raise WolError(f"{page}: HTTP {e.code}") from e
            except (OSError, urllib.error.URLError) as e:
                error = e
                continue
            f = self._file(page)
            tmp = f.with_suffix(".tmp")
            tmp.write_text(json.dumps(saved), "utf-8")
            tmp.replace(f)
            return saved
        raise WolError(f"{page}: {error}")


class Page(html.parser.HTMLParser):
    """Pulls paragraphs, verses, links and titles out of a WOL page."""

    def __init__(self, markup):
        super().__init__(convert_charrefs=True)
        self.meta, self.paragraphs, self.verses, self.links = {}, [], {}, []
        self.stack = []      # one entry for each open tag: (tag, what it started)
        self.in_article = self.skipping = 0
        self.para = self.verse = self.link = None
        self.feed(markup)
        self.close()
        for p in self.paragraphs:
            p["text"] = tidy(p["text"])
        self.paragraphs = [p for p in self.paragraphs if p["text"]]
        self.verses = {k: tidy(v) for k, v in self.verses.items()}
        for link in self.links:
            link["text"] = tidy(link["text"])

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        classes = set((a.get("class") or "").split())
        if tag == "input" and a.get("id"):
            self.meta[a["id"]] = a.get("value") or ""
        if tag in VOID:
            if tag == "br":
                self.handle_data(" ")
            return
        started = None
        if a.get("id") == "article":
            started = "article"
            self.in_article += 1
        elif self.in_article:
            verse = re.fullmatch(r"v(\d+)-(\d+)-(\d+)-\d+", a.get("id") or "")
            if tag in ("script", "style", "textarea", "label") or classes & SKIP_CLASSES or (
                    self.verse and tag == "a" and classes & {"b", "vl", "cl"}):
                started = "skip"
                self.skipping += 1
            elif verse:
                started = "verse"
                self.verse = tuple(map(int, verse.groups()))
                self.verses[self.verse] = self.verses.get(self.verse, "") + " "
            elif a.get("data-pid", "").isdigit() and self.para is None:
                started = "para"
                self.para = {"pid": int(a["data-pid"]), "tag": tag, "text": ""}
                self.paragraphs.append(self.para)
            elif tag == "a" and a.get("href"):
                started = "link"
                self.link = {"href": a["href"], "text": "", "pid": self.para and self.para["pid"]}
                self.links.append(self.link)
        self.stack.append((tag, started))

    def handle_endtag(self, tag):
        if tag in VOID or not any(t == tag for t, _ in self.stack):
            return
        while self.stack:
            t, started = self.stack.pop()
            if started == "article":
                self.in_article -= 1
            elif started == "skip":
                self.skipping -= 1
            elif started:
                setattr(self, started, None)
            if t == tag:
                return

    def handle_data(self, data):
        if not self.in_article or self.skipping:
            return
        if self.verse:
            self.verses[self.verse] += data
        if self.para:
            self.para["text"] += data
        if self.link:
            self.link["text"] += data


def tidy(text):
    text = re.sub("[\u02b9\u00b7\u2060\u200b\ufeff\u00ad]", "", text)  # pronunciation and invisible marks
    return re.sub(r"\s+", " ", text).strip()


def paragraph_range(url):
    """'#h=11:0-12:0' marks paragraph 11 (the end is not included)."""
    m = re.search(r"#h=(\d+):\d+-(\d+):(\d+)", url)
    if not m:
        return None
    first, last, offset = map(int, m.groups())
    return first, max(first, last if offset else last - 1)


def verse_range(url):
    """'#v=26:9:1-26:10:22' becomes ((26, 9, 1), (26, 10, 22))."""
    m = re.search(r"#v=(\d+):(\d+):(\d+)(?:-(\d+):(\d+):(\d+))?", url)
    if not m:
        return None
    n = [int(x) for x in m.groups() if x]
    return tuple(n[:3]), tuple(n[3:] or n[:3])
