"""Add flashcards for the coming week's meetings to Anki.

Reads the week's study Watchtower article and meeting workbook on wol.jw.org,
asks a local model for cards, and adds them through AnkiConnect. It only adds
notes: it never edits or deletes any.

For personal use only: the text and the cards stay in the cluster.
"""

import html
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import date, timedelta
from html.parser import HTMLParser
from xml.etree import ElementTree

SITE = "https://wol.jw.org"
LIBRARY = "r1/lp-e"  # English
MONTHS = [
    "JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE",
    "JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER",
]  # fmt: skip

ANKI_URL = os.environ["ANKI_URL"]
ANKI_KEY = os.environ["ANKICONNECT_API_KEY"]
DECK = os.environ.get("ANKI_DECK", "JW Weekly")
NOTE_TYPE = os.environ.get("ANKI_NOTE_TYPE", "Basic")
LLM_URL = os.environ["LLM_URL"].rstrip("/")
LLM_MODEL = os.environ.get("LLM_MODEL", "default")
LLM_TIMEOUT = int(os.environ.get("LLM_TIMEOUT", "3600"))
SYNC = os.environ.get("ANKI_SYNC", "true") == "true"

MAX_RESPONSE = 8 * 1024 * 1024
PAGE_DELAY = 5  # seconds. robots.txt asks for at least 1
MAX_PAGES = 12
CHUNK_WORDS = 500
WORDS_PER_CARD = 110

INSTRUCTIONS = """\
You write flashcards that help one person prepare for a Bible study meeting.
Use only facts stated in the text you are given.
- Each card tests one fact. Never ask two things in one question.
- The question has only one possible answer and makes sense without the text,
  so never write "the paragraph", "the article" or "this week".
- Never ask for "one way", "an example" or anything else with several answers.
- The answer is short, a phrase or one sentence, and says something that the
  question doesn't already give away.
- Skip any question in the text that the text itself doesn't answer.
- Prefer reasons, Bible examples and what a scripture teaches over trivia.
- "evidence" is 4 to 12 consecutive words copied exactly from the text that
  prove the answer. Never copy it from a question."""

CARD_SCHEMA = {
    "type": "object",
    "properties": {
        key: {"type": "string"} for key in ("question", "answer", "evidence")
    },
    "required": ["question", "answer", "evidence"],
    "additionalProperties": False,
}


def log(message):
    print(message, flush=True)


def request(url, body=None, timeout=60):
    """Return the final address and the content."""
    headers = {"User-Agent": "anki-cards"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        content = response.read(MAX_RESPONSE + 1)
        final = response.geturl()
    if len(content) > MAX_RESPONSE:
        raise RuntimeError(f"Response from {url} is too large")
    return final, content


# --- Pages ----------------------------------------------------------------


class TreeBuilder(HTMLParser):
    """Build an element tree from HTML."""

    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
            "meta", "source", "track", "wbr"}  # fmt: skip

    def __init__(self):
        super().__init__()
        self.root = ElementTree.Element("html")
        self.stack = [self.root]

    def handle_starttag(self, name, attrs):
        attributes = {key: value or "" for key, value in attrs}
        element = ElementTree.SubElement(self.stack[-1], name, attributes)
        if name not in self.VOID:
            self.stack.append(element)

    def handle_endtag(self, name):
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == name:
                del self.stack[index:]
                return

    def handle_data(self, data):
        parent = self.stack[-1]
        if len(parent):
            parent[-1].tail = (parent[-1].tail or "") + data
        else:
            parent.text = (parent.text or "") + data


pages = {}


def page(path):
    """Fetch a page once. Returns its final address and element tree."""
    url = urllib.parse.urljoin(SITE, path)
    if not url.startswith(f"{SITE}/"):
        raise RuntimeError(f"Unexpected address {url}")
    if url not in pages:
        time.sleep(PAGE_DELAY)
        final, content = request(url)
        if not final.startswith(f"{SITE}/"):
            raise RuntimeError(f"Unexpected redirect to {final}")
        builder = TreeBuilder()
        builder.feed(content.decode("utf-8"))
        pages[url] = final, builder.root
    return pages[url]


def has_class(element, name):
    return name in element.get("class", "").split()


def walk(element, skip):
    """Yield descendants in document order, without entering skipped ones."""
    for child in element:
        if not skip(child):
            yield child
            yield from walk(child, skip)


def find(root, name=None, cls=None):
    for element in root.iter():
        if (name is None or element.tag == name) and (
            cls is None or has_class(element, cls)
        ):
            return element
    return None


def text_of(element):
    def parts(node):
        hidden = (
            has_class(node, "pageNum")
            or has_class(node, "parNum")
            or has_class(node, "gen-field")
        )
        if not hidden:
            yield node.text or ""
            for child in node:
                yield from parts(child)
                yield child.tail or ""

    text = "".join(parts(element)).replace("\u200b", "").replace("\u00ad", "")
    text = re.sub(r"\((See (also )?(the )?(picture|box)[^)]*|Read)\.?\)", "", text)
    return " ".join(text.replace("^", " ").replace("*", " ").split())


def statements(text):
    """The text without its questions, which prove nothing."""
    return re.sub(r"[^.?!\n]*\?", " ", text)


def starts_on(label, monday):
    match = re.match(r"([A-Z]+)\s+(\d+)\b", label.upper().strip())
    return bool(match) and (match[1], int(match[2])) == (
        MONTHS[monday.month - 1],
        monday.day,
    )


def scripture(path):
    """The text of a cited scripture, from the chapter it links to."""
    address, root = page(path)
    match = re.search(
        r"v=(\d+):(\d+):(\d+)(?:-\d+:(\d+):(\d+))?",
        urllib.parse.unquote(urllib.parse.urlsplit(address).fragment),
    )
    if not match:
        return ""
    book, chapter, first = map(int, match.group(1, 2, 3))
    last_chapter, last = map(int, match.group(4, 5) if match[4] else match.group(2, 3))
    if chapter != last_chapter:
        return ""  # a reading assignment, not a single point
    verses = []
    for element in root.iter("span"):
        found = re.fullmatch(r"v(\d+)-(\d+)-(\d+)-\d+", element.get("id", ""))
        if found:
            numbers = tuple(map(int, found.groups()))
            if numbers[:2] == (book, chapter) and first <= numbers[2] <= last:
                # "+" marks a cross-reference
                verses.append(text_of(element).replace("+", ""))
    return " ".join(verses)


def cited_text(element):
    for link in element.iter("a"):
        path = link.get("href", "")
        if "/wol/bc/" in path and len(pages) < MAX_PAGES:
            text = scripture(path)
            if text:
                yield text


def watchtower_sections(root):
    """Paragraphs grouped under the study question that covers them."""
    body = find(root, "div", "bodyTxt")

    def skip(element):
        return element.tag in ("aside", "figure") or has_class(
            element, "groupFootnote"
        )

    sections = []
    for element in walk(body, skip):
        if element.tag != "p":
            continue
        if has_class(element, "qu"):
            sections.append((text_of(element), []))
        elif element.get("data-rel-pid") and sections:
            sections[-1][1].append(text_of(element))
    boxes = [
        ("box", "\n".join(text_of(p) for p in box.iter() if p.tag == "p"))
        for box in body.iter()
        if has_class(box, "boxSupplement")
    ]
    return [
        (f"par. {question.partition('.')[0]}", f"{question}\n" + "\n".join(texts))
        for question, texts in sections
        if texts
    ] + boxes


def workbook_sections(root):
    """Treasures talk and Living as Christians parts, with cited scriptures.

    The other parts are assignments, or need publications that aren't here.
    """
    body = find(root, "div", "bodyTxt")

    def skip(element):
        return element.tag in ("aside", "figure") or has_class(
            element, "gen-field"
        )

    parts, heading, current = [], 0, None
    for element in walk(body, skip):
        name = element.tag
        if name == "h2":
            heading += 1
            current = None
        elif name == "h3":
            title = text_of(element)
            number = re.match(r"(\d+)\.\s", title)
            wanted = number and (
                (heading == 1 and number[1] == "1")
                or (heading == 3 and "Congregation Bible Study" not in title)
            )
            current = (title, []) if wanted else None
            if current:
                parts.append(current)
        elif name == "p" and current:
            current[1].append(text_of(element))
            current[1].extend(cited_text(element))
    # A part with few statements points to a video or a local topic.
    return [
        (f"part {title}", "\n".join([title, *dict.fromkeys(texts)]))
        for title, texts in parts
        if len(statements("\n".join(texts)).split()) >= 60
    ]


def publications(monday):
    """The week's (source, title, address, sections)."""
    year, week, _ = monday.isocalendar()
    _, meetings = page(f"/en/wol/meetings/{LIBRARY}/{year}/{week}")
    links = {
        link.get("href", "")
        for link in meetings.iter("a")
        if re.fullmatch(rf"/en/wol/d/{LIBRARY}/\d+", link.get("href", ""))
    }
    for path in sorted(links):
        address, root = page(path)
        article = find(root, "article")
        if article is None:
            continue
        title = find(article, "h1")
        if has_class(article, "pub-w"):
            week_of = find(article, "p", "contextTtl")
            if week_of is not None and starts_on(text_of(week_of), monday):
                yield (
                    "watchtower",
                    f"The Watchtower, “{text_of(title)}”",
                    address,
                    watchtower_sections(article),
                )
        elif has_class(article, "pub-mwb") and starts_on(text_of(title), monday):
            yield (
                "workbook",
                f"Meeting Workbook, week of {monday:%B} {monday.day}",
                address,
                workbook_sections(article),
            )


# --- Cards ----------------------------------------------------------------


def chunks(sections):
    """Group short neighbours. A question always stays with its paragraphs."""
    group, count = [], 0
    for label, text in sections:
        words = len(text.split())
        if group and count + words > CHUNK_WORDS:
            yield group
            group, count = [], 0
        group.append((label, text))
        count += words
    if group:
        yield group


def normalise(text):
    text = re.sub(r"[‘’“”\"'\u2026.,;:!?()\[\]—–-]", " ", text.lower())
    return " ".join(text.split())


def generate(title, text):
    count = max(2, round(len(text.split()) / WORDS_PER_CARD))
    body = {
        "model": LLM_MODEL,
        "temperature": 0.2,
        "max_tokens": 200 + 150 * count,
        "messages": [
            {"role": "system", "content": INSTRUCTIONS},
            {
                "role": "user",
                "content": f"Write up to {count} cards from this text, "
                f"taken from {title}.\n\n<text>\n{text}\n</text>",
            },
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "cards",
                "strict": True,
                "schema": {
                    "type": "object",
                    "properties": {
                        "cards": {
                            "type": "array",
                            "items": CARD_SCHEMA,
                            "minItems": 1,
                            "maxItems": count,
                        }
                    },
                    "required": ["cards"],
                    "additionalProperties": False,
                },
            },
        },
    }
    started = time.monotonic()
    _, content = request(f"{LLM_URL}/v1/chat/completions", body, LLM_TIMEOUT)
    reply = json.loads(content)
    cards = json.loads(reply["choices"][0]["message"]["content"])["cards"]
    log(f"  {len(cards)} cards in {time.monotonic() - started:.0f}s")
    return cards


def repeats(question, answer):
    """Whether the answer only says the question again."""
    known = {word[:4] for word in normalise(question).split()}
    words = [word[:4] for word in normalise(answer).split() if len(word) > 3]
    return len(words) > 2 and sum(w in known for w in words) / len(words) >= 0.8


def problem(card, seen):
    question, answer = card["question"].strip(), card["answer"].strip()
    if not question.endswith("?") or question.count("?") > 1:
        return "not a single question"
    if not answer or len(answer.split()) > 40:
        return "answer is empty or too long"
    if re.search(r"\b(paragraph|article|this week)\b", question, re.I):
        return "question refers to the source"
    if repeats(question, answer):
        return "answer repeats the question"
    if normalise(question) in seen:
        return "duplicate"
    return None


def source_of(card, group):
    """The section that holds the card's evidence."""
    evidence = normalise(card["evidence"])
    if len(evidence.split()) >= 3:
        for label, text in group:
            if evidence in normalise(statements(text)):
                return label
    return None


def make_cards(title, sections):
    kept, seen = [], set()
    for group in chunks(sections):
        text = "\n".join(text for _, text in group)
        log(f"  {'; '.join(label for label, _ in group)} ({len(text.split())} words)")
        for card in generate(title, text):
            label = source_of(card, group)
            reason = problem(card, seen) if label else "evidence isn't in the source"
            if reason:
                log(f"  dropped, {reason}: {json.dumps(card, ensure_ascii=False)}")
                continue
            seen.add(normalise(card["question"]))
            kept.append({**card, "source": f"{title}, {label}"})
    return kept


# --- Anki -----------------------------------------------------------------


def anki(action, **params):
    body = {"action": action, "version": 6, "key": ANKI_KEY, "params": params}
    # A sync blocks the API until it finishes.
    _, content = request(ANKI_URL, body, timeout=600)
    reply = json.loads(content)
    if reply["error"]:
        raise RuntimeError(f"AnkiConnect {action}: {reply['error']}")
    return reply["result"]


def sync():
    """A normal sync. AnkiConnect refuses when a full upload would be needed."""
    if SYNC:
        anki("sync")
        time.sleep(30)  # it finishes in the background


def check_anki():
    # An empty collection hasn't downloaded from AnkiWeb yet. Adding cards to it
    # would make the first sync a choice between that copy and the real decks.
    if not anki("findNotes", query="deck:*"):
        sys.exit("Anki has no notes yet, so nothing was added")
    fields = anki("modelFieldNames", modelName=NOTE_TYPE)
    if fields[:2] != ["Front", "Back"]:
        sys.exit(f"Note type {NOTE_TYPE} needs the fields Front and Back")


def add_cards(cards, tags, address):
    anki("createDeck", deck=DECK)
    added = 0
    for card in cards:
        back = (
            f"{html.escape(card['answer'].strip())}"
            f'<br><br><small><a href="{html.escape(address)}">'
            f"{html.escape(card['source'])}</a></small>"
        )
        note = {
            "deckName": DECK,
            "modelName": NOTE_TYPE,
            "fields": {
                "Front": html.escape(card["question"].strip()),
                "Back": back,
            },
            "tags": tags,
            "options": {"allowDuplicate": False},
        }
        try:
            anki("addNote", note=note)
            added += 1
        except RuntimeError as err:
            if "duplicate" not in str(err):
                raise
            log(f"  already in Anki: {card['question']}")
    return added


def week_tag(monday, source):
    return f"jw-weekly::{monday}::{source}"


def main():
    today = date.fromisoformat(os.environ.get("TODAY") or date.today().isoformat())
    # Run on Sunday for the week that starts the next day.
    day = today + timedelta(days=1)
    monday = day - timedelta(days=day.weekday())
    log(f"Week of {monday}")

    sync()
    check_anki()

    missing = {"watchtower", "workbook"}
    for source in sorted(missing):
        if anki("findNotes", query=f'"tag:{week_tag(monday, source)}"'):
            log(f"{source}: already has cards")
            missing.remove(source)
    if not missing:
        return

    # Read every page before the slow part.
    for source, title, address, sections in list(publications(monday)):
        if source not in missing:
            continue
        log(f"{source}: {title}")
        cards = make_cards(title, sections)
        if cards:
            added = add_cards(cards, [week_tag(monday, source)], address)
            log(f"{source}: added {added} cards")
            missing.remove(source)

    sync()
    if missing:
        sys.exit(f"No cards for: {', '.join(sorted(missing))}")


if __name__ == "__main__":
    main()
