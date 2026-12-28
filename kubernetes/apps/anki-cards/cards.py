"""Add flashcards for the coming week's meetings to Anki.

Downloads the study Watchtower and the meeting workbook as EPUB files through
jw.org's own download listing, asks a local model for cards, and adds them
through AnkiConnect. It only adds notes: it never edits or deletes any.
"""

import hashlib
import html
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import date, timedelta
from xml.etree import ElementTree

LISTING_URL = "https://b.jw-cdn.org/apis/pub-media/GETPUBMEDIALINKS"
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

MAX_DOWNLOAD = 64 * 1024 * 1024
CHUNK_WORDS = 500
WORDS_PER_CARD = 110

INSTRUCTIONS = """\
You write flashcards that help one person prepare for a Bible study meeting.
Use only facts stated in the text you are given.
- Each card tests one fact. Never ask two things in one question.
- The question has only one possible answer and makes sense without the text,
  so never write "the paragraph", "the article" or "this week".
- The answer is short: a phrase or one sentence.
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


def request(url, body=None, timeout=60, limit=MAX_DOWNLOAD):
    headers = {"User-Agent": "anki-cards"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        content = response.read(limit + 1)
    if len(content) > limit:
        raise RuntimeError(f"Response from {url} is too large")
    return content


# --- Publications ---------------------------------------------------------


def months_before(day, count):
    index = day.year * 12 + day.month - 1 - count
    return f"{index // 12}{index % 12 + 1:02d}"


def download_epub(pub, issue):
    query = urllib.parse.urlencode(
        {
            "output": "json",
            "pub": pub,
            "issue": issue,
            "fileformat": "EPUB",
            "alllangs": 0,
            "langwritten": "E",
            "txtCMSLang": "E",
        }
    )
    time.sleep(1)
    try:
        listing = json.loads(request(f"{LISTING_URL}?{query}"))
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return None  # not published yet
        raise
    file = listing["files"]["E"]["EPUB"][0]["file"]
    time.sleep(1)
    content = request(file["url"], timeout=300)
    if hashlib.md5(content).hexdigest() != file["checksum"]:
        raise RuntimeError(f"Checksum mismatch for {pub} {issue}")
    return zipfile.ZipFile(io.BytesIO(content))


def documents(epub):
    for info in sorted(epub.infolist(), key=lambda i: i.filename):
        name = info.filename
        if not re.fullmatch(r"OEBPS/\d+\.xhtml", name):
            continue
        if info.file_size > MAX_DOWNLOAD:
            raise RuntimeError(f"{name} is too large")
        source = epub.read(info)
        if b"<!DOCTYPE" in source or b"<!ENTITY" in source:
            raise RuntimeError(f"{name} has an unexpected document type")
        yield ElementTree.fromstring(source)


def tag(element):
    return element.tag.rpartition("}")[2] if isinstance(element.tag, str) else ""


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
        if (name is None or tag(element) == name) and (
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
    text = re.sub(r"\(\s*(See (also )?(the )?(picture|box)[^)]*|Read)\.?\s*\)", "", text)
    return " ".join(text.replace("^", " ").replace("*", " ").split())


def starts_on(label, monday):
    match = re.match(r"([A-Z]+)\s+(\d+)\b", label.upper().strip())
    return bool(match) and (match[1], int(match[2])) == (
        MONTHS[monday.month - 1],
        monday.day,
    )


def citations(root):
    """Map citation ids to the scripture text printed with the document."""
    found = {}
    for element in root.iter():
        if has_class(element, "extScrpCite") and element.get("id"):
            found[element.get("id")] = text_of(element)
    return found


def cited_text(element, cited):
    for node in element.iter():
        href = node.get("href", "")
        if href.startswith("#") and href[1:] in cited:
            yield cited[href[1:]]


def watchtower_sections(root):
    """Paragraphs grouped under the study question that covers them."""
    body = find(root, "div", "bodyTxt")

    def skip(element):
        return tag(element) in ("aside", "figure") or has_class(
            element, "groupFootnote"
        )

    sections = []
    for element in walk(body, skip):
        if tag(element) != "p":
            continue
        if has_class(element, "qu"):
            sections.append((text_of(element), []))
        elif element.get("data-rel-pid") and sections:
            sections[-1][1].append(text_of(element))
    boxes = [
        ("box", text_of(element))
        for element in body.iter()
        if has_class(element, "boxSupplement")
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
    cited = citations(root)

    def skip(element):
        return tag(element) in ("aside", "figure") or has_class(
            element, "gen-field"
        )

    parts, heading, current = [], 0, None
    for element in walk(body, skip):
        name = tag(element)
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
            current[1].extend(cited_text(element, cited))
    # A part of only a few words points to a video or a local topic.
    return [
        (f"part {title}", "\n".join([title, *dict.fromkeys(texts)]))
        for title, texts in parts
        if len(" ".join(texts).split()) >= 60
    ]


def find_watchtower(monday):
    for count in (2, 3):
        issue = months_before(monday, count)
        epub = download_epub("w", issue)
        for root in documents(epub) if epub else ():
            week = find(root, "p", "contextTtl")
            if week is not None and starts_on(text_of(week), monday):
                title = text_of(find(root, "h1"))
                name = f"The Watchtower {issue[:4]}-{issue[4:]}, “{title}”"
                return name, watchtower_sections(root)
    return None


def find_workbook(monday):
    issue = months_before(monday, (monday.month - 1) % 2)
    epub = download_epub("mwb", issue)
    for root in documents(epub) if epub else ():
        week = find(root, "h1")
        if week is not None and starts_on(text_of(week), monday):
            name = f"Meeting Workbook {issue[:4]}-{issue[4:]}"
            return name, workbook_sections(root)
    return None


# --- Cards ----------------------------------------------------------------


def chunks(sections):
    """Join short neighbours. A question always stays with its paragraphs."""
    labels, texts, count = [], [], 0
    for label, text in sections:
        words = len(text.split())
        if texts and count + words > CHUNK_WORDS:
            yield "; ".join(labels), "\n".join(texts)
            labels, texts, count = [], [], 0
        labels.append(label)
        texts.append(text)
        count += words
    if texts:
        yield "; ".join(labels), "\n".join(texts)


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
                "content": f"Write exactly {count} cards from this text, "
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
    reply = json.loads(
        request(f"{LLM_URL}/v1/chat/completions", body, timeout=LLM_TIMEOUT)
    )
    cards = json.loads(reply["choices"][0]["message"]["content"])["cards"]
    log(f"  {len(cards)} cards in {time.monotonic() - started:.0f}s")
    return cards


def problem(card, text, seen):
    question, answer = card["question"].strip(), card["answer"].strip()
    evidence = normalise(card["evidence"])
    if not question.endswith("?") or question.count("?") > 1:
        return "not a single question"
    if not answer or len(answer.split()) > 40:
        return "answer is empty or too long"
    if re.search(r"\b(paragraph|article|this week|the text)\b", question, re.I):
        return "question refers to the source"
    # Study questions are in the text too, but they prove nothing.
    facts = " ".join(line for line in text.split("\n") if not line.endswith("?"))
    if len(evidence.split()) < 3 or evidence not in normalise(facts):
        return "evidence isn't in the source"
    if normalise(question) in seen:
        return "duplicate"
    return None


def make_cards(title, sections):
    kept, seen = [], set()
    for label, text in chunks(sections):
        log(f"  {label} ({len(text.split())} words)")
        for card in generate(title, text):
            reason = problem(card, text, seen)
            if reason:
                log(f"  dropped, {reason}: {json.dumps(card, ensure_ascii=False)}")
                continue
            seen.add(normalise(card["question"]))
            kept.append({**card, "source": f"{title}, {label}"})
    return kept


# --- Anki -----------------------------------------------------------------


def anki(action, **params):
    reply = json.loads(
        request(
            ANKI_URL,
            {"action": action, "version": 6, "key": ANKI_KEY, "params": params},
            timeout=600,  # a sync blocks the API until it finishes
        )
    )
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


def add_cards(cards, tags):
    anki("createDeck", deck=DECK)
    added = 0
    for card in cards:
        back = (
            f"{html.escape(card['answer'].strip())}"
            f"<br><br><small>{html.escape(card['source'])}</small>"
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


def main():
    today = date.fromisoformat(os.environ.get("TODAY") or date.today().isoformat())
    # Run on Sunday for the week that starts the next day.
    day = today + timedelta(days=1)
    monday = day - timedelta(days=day.weekday())
    log(f"Week of {monday}")

    sync()
    check_anki()

    missing = []
    for source, finder in (
        ("watchtower", find_watchtower),
        ("workbook", find_workbook),
    ):
        week_tag = f"jw-weekly::{monday}::{source}"
        if anki("findNotes", query=f'"tag:{week_tag}"'):
            log(f"{source}: already has cards")
            continue
        found = finder(monday)
        if not found or not found[1]:
            log(f"{source}: nothing found for this week")
            missing.append(source)
            continue
        title, sections = found
        log(f"{source}: {title}")
        cards = make_cards(title, sections)
        if not cards:
            missing.append(source)
            continue
        added = add_cards(cards, [week_tag])
        log(f"{source}: added {added} cards")

    sync()
    if missing:
        sys.exit(f"No cards for: {', '.join(missing)}")


if __name__ == "__main__":
    main()
