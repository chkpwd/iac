"""Gather one week's study material: the workbook, what it links to, and optionally Insight articles on its subjects."""
import collections
import datetime
import json
import pathlib
import re

from .wol import BASE, DAY, Page, WolError, paragraph_range, tidy, verse_range

LIB = "r1/lp-e"
MAX_PARTS = 3
# Songs, and lessons about preaching and teaching skills. They don't build Bible knowledge.
SKIP_LINKS = re.compile(r"^(Song|th|lmd|lff|lfb|be)\b")
# Named in almost every article, so they would crowd out the week's own subjects.
TOO_COMMON = {"Jehovah", "God", "Jesus", "Jesus Christ", "Christ", "Christian", "Bible", "Amen", "Lord", "King"}
# Insight lists these peoples under the name of their land.
PEOPLES = {"Philistine": "Philistia", "Philistines": "Philistia", "Assyrian": "Assyria", "Assyrians": "Assyria",
           "Babylonian": "Babylon", "Babylonians": "Babylon", "Egyptian": "Egypt", "Egyptians": "Egypt",
           "Israelites": "Israel", "Israelite": "Israel"}
MONTHS = "January February March April May June July August September October November December".split()


def monday(day):
    return day - datetime.timedelta(days=day.weekday())


def week_url(day):
    year, week, _ = day.isocalendar()
    return f"{BASE}/en/wol/meetings/{LIB}/{year}/{week:02d}"


def find_workbook(client, day):
    """Return (meeting page, workbook page) after checking that the dates match."""
    start, url = monday(day), week_url(day)
    _, html = client.get(url, max_age=DAY)
    for link in Page(html).links:
        if re.search(rf"/wol/d/{LIB}/\d+$", link["href"]) and "Meeting Workbook" in link["text"]:
            if f"{MONTHS[start.month - 1]} {start.day}" not in link["text"].split("Life and Ministry")[0]:
                raise WolError(f"{url} shows '{link['text']}', not the week of {start}")
            return url, BASE + link["href"]
    raise WolError(f"no midweek meeting workbook listed at {url}")


def window(paragraphs, limit, start=0):
    """Whole paragraphs from `start` that fit in `limit` characters. Returns (chosen, next index)."""
    size, i = 0, start
    while i < len(paragraphs) and (i == start or size + len(paragraphs[i]["text"]) < limit):
        size += len(paragraphs[i]["text"]) + 1
        i += 1
    return paragraphs[start:i], i


class Collector:
    def __init__(self, client, max_chars=15000, max_subjects=0, log=print):
        self.client, self.max_chars, self.max_subjects, self.log = client, max_chars, max_subjects, log
        self.sources, self.warnings = [], []

    def warn(self, text):
        self.warnings.append(text)
        self.log("WARNING: " + text)

    def add(self, id, kind, title, url, text, max_cards, **extra):
        if len(text) < 80:
            raise WolError(f"almost no text found at {url}")
        self.sources.append({"id": id, "kind": kind, "title": title, "url": url,
                             "max_cards": min(max_cards, 1 + len(text) // 1000), "characters": len(text), **extra, "text": text})
        self.log(f"  {kind}: {title} ({len(text):,} characters)")

    def collect(self, day, progress=None):
        """`progress` maps an Insight article to the paragraph where earlier weeks stopped."""
        meeting, workbook = find_workbook(self.client, day)
        _, html = self.client.get(workbook, max_age=DAY)
        page = Page(html)
        outline = " ".join(p["text"] for p in page.paragraphs)
        self.log(f"Week of {monday(day)}: {workbook}")
        self.follow(page)
        if not self.sources:
            raise WolError(f"found nothing to read from {workbook}; the page layout may have changed")
        if self.max_subjects:
            self.subjects(outline, progress or {})
        return {"week": str(monday(day)), "meeting_url": meeting, "workbook_url": workbook,
                "warnings": self.warnings, "sources": self.sources}

    def follow(self, page):
        articles, passages = collections.OrderedDict(), []
        study = max((l["pid"] or 0 for l in page.links if "/wol/pc/" in l["href"]
                     and not SKIP_LINKS.match(l["text"])), default=0)  # Congregation Bible Study comes last
        for link in page.links:
            try:
                if "/wol/pc/" in link["href"] and not SKIP_LINKS.match(link["text"]):
                    url, html = self.client.get(link["href"])
                    doc = re.search(r"/wol/d/[^#]*/(\d+)", url)
                    if doc:
                        entry = articles.setdefault(doc[1], {"html": html, "cited": [], "study": False})
                        entry["cited"].append(paragraph_range(url))
                        entry["study"] |= link["pid"] == study
                elif "/wol/bc/" in link["href"]:
                    url, _ = self.client.get(link["href"])
                    passages.append(verse_range(url))
            except WolError as e:
                self.warn(f"skipped '{link['text']}': {e}")
        self.passages(passages, 3)
        for doc, a in articles.items():
            self.article(doc, a)
            if a["study"]:
                self.study_passages(Page(a["html"]))

    def article(self, doc, entry):
        page, cited = Page(entry["html"]), [c for c in entry["cited"] if c]
        if SKIP_LINKS.match(page.meta.get("englishSym", "")):
            return
        paragraphs, first = page.paragraphs, 0
        if cited:
            low, high = min(c[0] for c in cited), max(c[1] for c in cited)
            first = next((i for i, p in enumerate(paragraphs) if p["pid"] >= low), 0)
            if page.meta.get("englishSym", "").startswith("it-"):   # one point from a reference work
                paragraphs = [p for p in paragraphs if low - 1 <= p["pid"] <= high + 1]
                first = 0
        parts, end = [], 0
        while end < len(paragraphs):
            chosen, end = window(paragraphs, self.max_chars, end)
            parts.append((chosen, end))
        if len(parts) > 1 and sum(len(p["text"]) for p in parts[-1][0]) < 1000:   # too short to stand alone
            tail, end = parts.pop()
            parts[-1] = (parts[-1][0] + tail, end)
        if len(parts) > MAX_PARTS:                                  # a whole book chapter or more: start at the cited part
            self.warn(f"{source_title(page)} is very long, so only {MAX_PARTS} parts of it are used")
            parts = [p for p in parts if p[1] > first][:MAX_PARTS]
        for n, (chosen, _) in enumerate(parts, 1):
            self.add(doc if n == 1 else f"{doc}-{n}", "study" if entry["study"] else "linked", source_title(page),
                     f"{BASE}/en/wol/d/{LIB}/{doc}", "\n".join(p["text"] for p in chosen),
                     2 if cited and len(paragraphs) <= 3 else 4 if len(parts) == 1 else 3)

    def study_passages(self, page):
        """The longer Bible accounts behind the Congregation Bible Study chapter."""
        found = []
        for link in page.links:
            if "/wol/bc/" in link["href"] and re.search(r"\d+:\d+[-\u2013\u2014]\d+|\d+:\d+.*[-\u2013\u2014]\d+:", link["text"]):
                try:
                    found.append(verse_range(self.client.get(link["href"])[0]))
                except WolError as e:
                    self.warn(f"skipped '{link['text']}': {e}")
        self.passages(found, 10)

    def passages(self, ranges, shortest):
        """Add Bible text by chapter, joining overlapping passages and leaving out very short ones."""
        wanted = collections.defaultdict(set)
        for r in filter(None, ranges):
            (book, c1, v1), (book2, c2, v2) = r
            if book2 != book or c2 - c1 > 6:
                self.log(f"  left out a passage of {c2 - c1 + 1} chapters")
                continue
            for chapter in range(c1, c2 + 1):
                verses = self.chapter(book, chapter)[1]
                wanted[book, chapter] |= {v for v in verses if (c1, v1) <= (chapter, v) <= (c2, v2)}
        if shortest > 3:                         # background for the study chapter: the five longest are enough
            wanted = dict(sorted(wanted.items(), key=lambda w: -len(w[1]))[:5])
        have = {s["id"] for s in self.sources}
        for (book, chapter), numbers in wanted.items():
            if len(numbers) < shortest or f"bible-{book}-{chapter}" in have:
                continue
            name, verses = self.chapter(book, chapter)
            text = "\n".join(f"[{chapter}:{v}] {verses[v]}" for v in sorted(numbers))
            span = "" if len(numbers) == len(verses) else f":{min(numbers)}-{max(numbers)}"
            self.add(f"bible-{book}-{chapter}", "bible", f"{name} {chapter}{span}",
                     f"{BASE}/en/wol/b/{LIB}/nwtsty/{book}/{chapter}", text, 3)

    def chapter(self, book, chapter):
        _, html = self.client.get(f"/en/wol/b/{LIB}/nwtsty/{book}/{chapter}", max_age=180 * DAY)
        page = Page(html)
        verses = {v: t for (b, c, v), t in page.verses.items() if (b, c) == (book, chapter)}
        if not verses:
            raise WolError(f"no verses found for Bible book {book} chapter {chapter}")
        title = re.search(r"<title>\s*(.*?)\s+\d+\s*(?:&mdash;|\u2014)", html, re.S)
        return tidy(title[1]) if title else f"Bible book {book}", verses

    def insight_index(self):
        """Every Insight on the Scriptures article: {title: address}."""
        _, html = self.client.get(f"/en/wol/publication/{LIB}/it", max_age=180 * DAY)
        letters = [l["href"] for l in Page(html).links if re.search(r"/it/\d+$", l["href"]) and re.fullmatch(r"[A-Z]", l["text"])]
        if len(letters) < 20:
            raise WolError("the Insight index looks different than expected")
        index = {}
        for href in dict.fromkeys(letters):
            for link in Page(self.client.get(href, max_age=180 * DAY)[1]).links:
                if re.search(rf"/wol/d/{LIB}/12\d+$", link["href"]):
                    index.setdefault(link["text"], link["href"])
        return index

    def insight(self, href):
        """Open an Insight article. Entries that only say "See ..." lead to the article they name."""
        url, html = self.client.get(href, max_age=180 * DAY)
        page = Page(html)
        if sum(len(p["text"]) for p in page.paragraphs) < 150 and page.links:
            url, html = self.client.get(page.links[-1]["href"], max_age=180 * DAY)
            page = Page(html)
        return url.split("#")[0], page

    def subjects(self, outline, progress):
        """Look up the people, places and peoples named most this week in Insight on the Scriptures."""
        ranked = rank_subjects([outline] + [s["text"] for s in self.sources], self.insight_index())
        # Subjects from earlier weeks go last, so that new people and places get their turn.
        ranked.sort(key=lambda r: r[1].rsplit("/", 1)[1] in progress)
        used = {s["id"] for s in self.sources}
        added = 0
        for title, href, mentions in ranked:
            doc = href.rsplit("/", 1)[1]
            if added == self.max_subjects:
                break
            if doc in used:
                continue
            try:
                url, page = self.insight(href)
                doc = url.rsplit("/", 1)[1]
                if doc in used:
                    continue
                start = progress.get(doc, 0)
                if start >= len(page.paragraphs):
                    continue                     # earlier weeks finished this article
                chosen, end = window(page.paragraphs, self.max_chars // 2, start)
                self.add(doc, "subject", source_title(page), url, "\n".join(p["text"] for p in chosen),
                         4 if added < 4 else 2, mentions=mentions, next_paragraph=end, paragraphs=len(page.paragraphs))
                used.add(doc)
                added += 1
            except WolError as e:
                self.warn(f"skipped subject '{title}': {e}")


def source_title(page):
    parent = re.sub(r", Volume \d+$", "", page.meta.get("parentTitle", ""))
    title = page.meta.get("contentTitle", "")
    return f'{parent}, "{title}"' if parent and title else parent or title or "Untitled"


def rank_subjects(texts, index):
    """Rank Insight titles by how often the texts use them as names. Returns [(title, address, mentions)]."""
    names = {}
    for title, href in index.items():
        head = title.split(",")[0].strip()
        if head and head[0].isupper() and head not in TOO_COMMON and (head == title or head not in index):
            names.setdefault(head, (title, href))
    scores, lower = collections.Counter(), collections.Counter()
    for text in texts:
        words = re.findall(r"[^\W\d_]+(?:[-\u2011][^\W\d_]+)*|\d+|[.!?:\u201c\n]", text)
        here, new_sentence = collections.Counter(), True
        words = [PEOPLES.get(w, w) for w in words]
        for i, w in enumerate(words):
            if not w[0].isalpha():
                new_sentence = not w.isdigit()
                continue
            after = words[i + 1:i + 3]
            if (after and after[0].isdigit()) or (len(after) == 2 and after[0] == "." and after[1].isdigit()):
                continue                         # a Bible reference such as "John 3:16", not a mention of John
            if w[0].islower():
                lower[w.capitalize()] += 1
            pair = f"{w} {words[i + 1]}" if i + 1 < len(words) else w
            if pair in names:
                here[pair] += 1
            elif w in names:
                here[w] += 0.5 if new_sentence else 1
            new_sentence = False
        for name, n in here.items():
            scores[name] += min(n, 6)            # so that one article can't decide the whole list
    ranked = [(names[n][0], names[n][1], s) for n, s in scores.items() if s >= 1 and not lower[n]]
    return sorted(ranked, key=lambda r: (-r[2], r[0]))


def read_progress(out, week):
    """Where earlier weeks stopped in each Insight article."""
    progress = {}
    for f in sorted(pathlib.Path(out).glob("????-??-??/sources.json")):
        if f.parent.name < week:
            for s in json.loads(f.read_text("utf-8"))["sources"]:
                if "next_paragraph" in s:
                    progress[s["id"]] = max(progress.get(s["id"], 0), s["next_paragraph"])
    return progress


def save(result, out):
    folder = pathlib.Path(out) / result["week"]
    (folder / "sources").mkdir(parents=True, exist_ok=True)
    for old in (folder / "sources").glob("*.txt"):
        old.unlink()
    listing = {**result, "sources": []}
    for s in result["sources"]:
        (folder / "sources" / f"{s['id']}.txt").write_text(s["text"], "utf-8")
        listing["sources"].append({k: v for k, v in s.items() if k != "text"})
    (folder / "sources.json").write_text(json.dumps(listing, ensure_ascii=False, indent=1), "utf-8")
    return folder
