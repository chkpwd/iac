"""Hand each source to an AI model, then keep only the cards that its text supports."""
import collections
import difflib
import html
import json
import os
import pathlib
import re
import time
import unicodedata
import urllib.error
import urllib.request

from .wol import tidy

RULES = pathlib.Path(__file__).with_name("rules.txt")
DECKS = {"Bible Characters", "Nations & Peoples", "Bible Events & History", "Bible Locations", "Bible Themes & Lessons"}
SHARED_DECKS = {"Bible Characters": "Other Characters", "Bible Events & History": "Important Events",
                "Bible Locations": "Significant Places"}
COPY_LIMIT = 12                                  # this many words in a row from the source is copying
PRIORITY = {1: "1_essential", 2: "2_important", 3: "3_supplementary"}


class Model:
    """Any server with an OpenAI-style /chat/completions address: Ollama, vLLM, llama.cpp, OpenAI, Gemini, Claude."""

    def __init__(self, base_url, name, key="", timeout=3600, temperature=0.2):
        self.url, self.name, self.key = base_url.rstrip("/") + "/chat/completions", name, key
        self.timeout, self.temperature = timeout, temperature
        self.json_mode = True

    def ask(self, system, user, max_tokens, json_mode=True):
        body = {"model": self.name, "temperature": self.temperature, "max_tokens": max_tokens,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        json_mode = json_mode and self.json_mode
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = "Bearer " + self.key
        request = urllib.request.Request(self.url, json.dumps(body).encode(), headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as r:
                reply = json.loads(r.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            if json_mode and e.code in (400, 422) and "response_format" in detail:
                self.json_mode = False           # this server doesn't offer JSON mode
                return self.ask(system, user, max_tokens)
            raise RuntimeError(f"model server answered HTTP {e.code}: {detail}") from e
        used = (reply.get("usage") or {}).get("prompt_tokens")
        if used and used < len(system + user) / 7:   # English is about 4 characters a token
            raise RuntimeError(f"the model read only {used} tokens of the input; raise its context window")
        return reply["choices"][0]["message"]["content"] or ""


REVIEW = """You check a Bible flashcard against an excerpt from its source. Use only the excerpt, not your memory.

Split the card into 2 to 4 short, separate claims. A question also makes claims: "Why did Tom leave despite his promise?" claims that Tom left and that Tom had made a promise. Name who each claim is about.
For each claim, fill in "excerpt_says": a few words on who the excerpt says did this or was like this. If the excerpt treats people in two groups, say which group.
Then set "agrees" to false if the claim gives something to the wrong person or group, reverses the meaning, gives an old view as the current one, or states something that the excerpt does not say. Different wording or a detail left out still agrees.

Reply with JSON only:
{"claims":[{"claim":"","excerpt_says":"","agrees":true}]}"""
REWORD = """Rewrite a flashcard whose wording is copied from its source. Keep the meaning, names, numbers and dates exactly the same, and add nothing. Use your own short, plain sentences. Never keep more than 8 words in a row from the original. If a part has {{c1::hidden words}}, keep that marking around the same hidden words. Leave an empty part empty.

Reply with JSON only:
{"question":"","answer":"","extra":""}"""
RANK = """You are given a numbered list of Bible flashcards. Compare them with each other.

"essential": the numbers of the cards most worth remembering for life, most important first. Choose at most one card in three.
"supplementary": the numbers of the cards about small details.
Leave every other card out.

Reply with JSON only:
{"essential":[],"supplementary":[]}"""


def join_lists(pairs):
    """Gemma sometimes repeats the "cards" key for each card. Plain JSON reading would keep only the last one."""
    found = {}
    for key, value in pairs:
        both = isinstance(value, list) and isinstance(found.get(key), list)
        found[key] = found[key] + value if both else value
    return found


def read_json(text):
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    start = re.search(r"[\[{]", text)
    if not start:
        raise ValueError("the model did not answer with JSON")
    return json.JSONDecoder(object_pairs_hook=join_lists).raw_decode(text[start.start():])[0]


def read_object(text):
    value = read_json(text)
    if not isinstance(value, dict):
        raise ValueError("the model did not answer with a JSON object")
    return value


def parse(text):
    cards = read_json(text)
    if isinstance(cards, dict):                  # some models leave out the outer {"cards": ...}
        cards = cards["cards"]
    if not isinstance(cards, list):
        raise ValueError("cards is not a list")
    return [c for c in cards if isinstance(c, dict)]


def norm(text):
    text = re.sub(r"\[\d+:\d+\]", " ", unicodedata.normalize("NFKC", tidy(text)).lower())
    text = re.sub("[\"'\u2018\u2019\u201c\u201d]", "", text)   # models often change the style of quotation marks
    text = re.sub(r"\s*[-\u2010-\u2015]\s*", "-", re.sub(r"\s+", " ", text))
    return text.strip(" .,;:")


def ask_json(model, system, user, max_tokens, read=read_object):
    """The answer after `read`. JSON mode can stall on some servers, so the retry goes without it."""
    for json_mode in (True, False):
        try:
            return read(model.ask(system, user, max_tokens, json_mode))
        except (RuntimeError, OSError, ValueError, KeyError, IndexError, TypeError) as e:
            error = f"{type(e).__name__}: {e}"
    raise RuntimeError(error)


def shown(text):
    """A cloze sentence with its hidden words filled in."""
    return re.sub(r"\{\{c\d+::(.+?)(?:::[^{}]*)?\}\}", r"\1", str(text or ""))


def copied(text, source):
    """The longest run of words that the text shares with the source."""
    words = re.findall(r"\w+", norm(shown(text)))
    source = f" {' '.join(re.findall(r'\w+', norm(source)))} "
    best = 0
    for i in range(len(words)):
        while i + best < len(words) and f" {' '.join(words[i:i + best + 1])} " in source:
            best += 1
    return best


def excerpt(quote, source, around=1000):
    """The part of the source near the quote. Bible labels and quote marks make the position approximate."""
    text = norm(source)
    middle = int((text.find(norm(quote)) + len(quote) / 2) / max(len(text), 1) * len(source))
    start, end = max(0, middle - around), min(len(source), middle + around)
    start = source.find(" ", start) + 1 if start else 0
    end = source.rfind(" ", start, end) if end < len(source) else end
    return source[start:end].strip()


def near_references(card, source):
    """The card's Bible references that the source gives close to the quote. Others are dropped, not the card:
    models often add a real verse from memory, and a long article also cites verses about other things."""
    near = excerpt(card["quote"], source, len(card["quote"]) // 2 + 400)
    kept, book = [], ""
    for part in card.get("bible_reference", "").split(";"):
        part = part.strip()
        name = re.match(r"(?:[1-3] )?[A-Za-z][A-Za-z. ]*", part)
        book = name[0].strip() if name else book
        if all(re.search(rf"\b{v}\b", near) for v in re.findall(r"\d+:\d+", part)):
            kept.append(part if name or not book else f"{book} {part}")
    return "; ".join(filter(None, kept))


def reword(card, source, model):
    """The card with copied wording rewritten. Returns it unchanged if nothing was copied."""
    parts = ("question", "answer", "extra")
    if max(copied(card.get(k), source) for k in parts) < COPY_LIMIT:
        return card
    try:
        new = ask_json(model, REWORD, json.dumps({k: card.get(k) or "" for k in parts}, ensure_ascii=False), 500)
        card = {**card, **{k: new[k].strip() for k in parts if card.get(k) and isinstance(new.get(k), str) and new[k].strip()}}
    except RuntimeError:
        pass                                     # the copying check still applies
    if card.get("type") == "basic":              # hidden words belong only in cloze cards
        card = {**card, **{k: shown(card.get(k)) for k in parts}}
    if copied(card.get("extra"), source) >= COPY_LIMIT:
        card = {**card, "extra": ""}
    return card


def review(card, source, model):
    """A second look by the model, with only the text around the quote. Returns a reason to reject, or None."""
    lines = [f"Question: {card['question']}", f"Answer: {card['answer']}"] if card["type"] == "basic" else [f"Statement: {shown(card['question'])}"]
    if card.get("extra"):
        lines.append(f"Extra: {card['extra']}")
    user = "<excerpt>\n" + excerpt(card["quote"], source) + "\n</excerpt>\n\n<card>\n" + "\n".join(lines) + "\n</card>"
    try:
        verdict = ask_json(model, REVIEW, user, 600)
    except RuntimeError as e:
        return f"could not be reviewed: {e}"
    claims = verdict.get("claims")
    if not isinstance(claims, list) or not claims or not all(isinstance(c, dict) for c in claims):
        return "could not be reviewed: no claims in the answer"
    wrong = next((c for c in claims if c.get("agrees") is not True), None)
    return wrong and f"review: \"{wrong.get('claim')}\" but the source says: {wrong.get('excerpt_says')}"


def problems(card, source):
    """Reasons to reject a card. An empty list means it passed."""
    get = lambda k: str(card.get(k) or "").strip()
    question, answer, quote = get("question"), get("answer"), norm(get("quote"))
    found, text = [], norm(source)
    if len(quote.split()) < 5:
        found.append("quote is missing or too short")
    elif quote not in text:
        found.append("quote is not in the source")
    if not question:
        found.append("no question")
    if get("type") == "cloze":
        if not re.search(r"\{\{c\d+::.+?\}\}", question):
            found.append("cloze without hidden words")
    elif get("type") != "basic":
        found.append("unknown card type")
    elif not answer:
        found.append("no answer")
    if len(question.split()) > 40 or len(answer.split()) > 50:
        found.append("too long")
    if re.search(r"\b(this|the) (article|text|passage|source|publication)\b", question, re.I):
        found.append("question leans on the source")
    if max(copied(get(k), source) for k in ("question", "answer", "extra")) >= COPY_LIMIT:
        found.append("wording is copied from the source")
    if get("deck") not in DECKS or not get("subject"):
        found.append("unknown deck or no subject")
    if str(card.get("priority")) not in ("1", "2", "3"):
        found.append("bad priority")
    contrast = r"\b(despite|in spite of|although|even though)\b"
    if quote and re.search(contrast, question + " " + answer, re.I) and not re.search(contrast, excerpt(quote, source), re.I):
        found.append("the card makes a contrast that the source does not")   # models miss this in the review
    for year in re.findall(r"\b\d{2,4}\b(?= (?:B\.)?C\.E)", " ".join((question, answer, get("extra")))):
        if not re.search(rf"\b{year}\b", source):
            found.append(f"year {year} is not in the source")
    return found


def check(card, source, model):
    """Fix copied wording, then apply the fixed checks, then the model's review."""
    card = {k: v if k == "priority" else str(v or "") for k, v in card.items()}
    parts = [p for p in re.split(r"\.\.\.|\u2026", card.get("quote", "")) if norm(p)]
    if len(parts) > 1 and all(norm(p) in norm(source) for p in parts):
        card["quote"] = max(parts, key=len)      # a shortened quote is fine if every part is in the source
    if set(problems(card, source)) <= {"wording is copied from the source"}:
        card = reword(card, source, model)
    why = problems(card, source)
    if not why:
        card["bible_reference"] = near_references(card, source)
        why = list(filter(None, [review(card, source, model)]))
    return {"card": card, "problems": why}


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), "utf-8")


def generate(folder, model, known=(), log=print):
    """Ask the model about every source. Finished sources are skipped, so an interrupted run can continue.

    `known` holds (question, links) for cards already in Anki, so the model can avoid them.
    """
    folder = pathlib.Path(folder)
    rules = RULES.read_text("utf-8")
    listing = json.loads((folder / "sources.json").read_text("utf-8"))
    runs = folder / "runs" / re.sub(r"[^\w.-]+", "_", model.name)
    runs.mkdir(parents=True, exist_ok=True)
    good, rejected, failed = [], [], []
    for s in listing["sources"]:
        text = (folder / "sources" / f"{s['id']}.txt").read_text("utf-8")
        f = runs / f"{s['id']}.json"
        saved = json.loads(f.read_text("utf-8")) if f.exists() else None
        if not saved:
            old = [q for q, links in known if f'"{s["url"]}"' in links][:12]
            avoid = "These cards already exist. Write about other facts:\n- " + "\n- ".join(old) + "\n" if old else ""
            user = f"Source: {s['title']}\nWrite at most {s['max_cards']} card(s).\n{avoid}\n<source>\n{text}\n</source>"
            start = time.time()
            try:
                saved = {"cards": ask_json(model, rules, user, 300 + 350 * s["max_cards"], parse), "seconds": round(time.time() - start, 1)}
            except RuntimeError as e:
                failed.append(f"{s['title']}: {e}")
                log(f"  FAILED {failed[-1]}")
                continue
            save(f, saved)
        if "checked" not in saved:               # saved in two steps, because each one is slow
            saved["checked"] = [check(c, text, model) for c in saved["cards"][:s["max_cards"]]]
            if not any(p.startswith("could not be reviewed") for c in saved["checked"] for p in c["problems"]):
                save(f, saved)                   # otherwise a retry reviews them again
        kept = 0
        extra = [{"card": c, "problems": ["over the card limit"]} for c in saved["cards"][s["max_cards"]:]]
        for card, why in ((c["card"], c["problems"]) for c in saved["checked"] + extra):
            if s["kind"] == "bible":             # "[9:4]" becomes "Ezekiel 9:4"
                book = re.sub(r"\s+\d+(:[\d-]+)?$", "", s["title"])
                card = {**card, "bible_reference": re.sub(r"\[(\d+:\d+)\]", rf"{book} \1", str(card.get("bible_reference") or ""))}
            card = {**card, "bible_reference": re.sub(r"[\[\]]", "", str(card.get("bible_reference") or ""))}
            entry = {**card, "source_title": s["title"], "source_url": s["url"]}
            if why:
                rejected.append({**entry, "problems": why})
            else:
                good.append(entry)
                kept += 1
        log(f"  {s['title']}: kept {kept} of {len(saved['cards'])}")
    return good, rejected, failed, listing


def same_fact(a, b):
    """True if two cards say nearly the same, or use the same words of the source for nearly the same answer.

    Gemma can't be asked this: in a trial it called four different facts repeats.
    """
    text = lambda c: norm(c["question"] + " " + str(c.get("answer") or ""))
    if a["deck"] == b["deck"] and difflib.SequenceMatcher(None, text(a), text(b)).ratio() > 0.8:
        return True
    words = lambda c: set(re.findall(r"\w{4,}", norm(shown(c.get("answer") or c["question"]))))
    x, y = words(a), words(b)
    return copied(a["quote"], b["quote"]) >= 8 and len(x & y) >= 0.6 * max(1, min(len(x), len(y)))


def unique(cards):
    """Drop near-duplicates."""
    kept, dropped = [], []
    for card in cards:
        twin = next((k for k in kept if same_fact(k, card)), None)
        if twin:
            dropped.append({**card, "problems": [f"repeats: {twin['question']}"]})
        else:
            kept.append(card)
    return kept, dropped


def rank(cards, limit, model, log=print):
    """Compare all the cards with each other, because a model that sees one source at a time calls most cards essential.

    Returns the best cards, most important first, and the ones over the limit. At most a third are essential.
    """
    listing = "\n".join(f"{i}. {shown(c['question'])} {c.get('answer') or ''}".strip() for i, c in enumerate(cards, 1))
    try:
        reply = ask_json(model, RANK, listing, 500)
        pick = lambda k: [n for n in dict.fromkeys(reply.get(k) or []) if type(n) is int and 0 < n <= len(cards)]
        top, low = pick("essential"), pick("supplementary")
        if not top:
            raise RuntimeError("no essential cards in the answer")
    except (RuntimeError, TypeError) as e:
        log(f"  Could not compare the cards, so the first ratings are used: {e}")
        top, low = ([i for i, c in enumerate(cards, 1) if int(c["priority"]) == p] for p in (1, 3))
    top = top[:max(1, min(limit, len(cards)) // 3)]
    low = [n for n in low if n not in top]
    middle = [n for n in range(1, len(cards) + 1) if n not in top + low]
    ordered = [{**cards[n - 1], "priority": p} for p, group in ((1, top), (2, middle), (3, low)) for n in group]
    return ordered[:limit], [{**c, "problems": ["over the weekly limit"]} for c in ordered[limit:]]


def to_notes(cards, week, decks=()):
    """The same note layout as the cards already in Anki. `decks` are the decks that exist."""
    size = collections.Counter((c["deck"], c["subject"]) for c in cards)
    safe = lambda v: html.escape(str(v or "").strip(), quote=False)
    notes = []
    for c in cards:
        deck = f"Bible Knowledge::{c['deck']}"
        own = deck + "::" + re.sub(r"\s*::\s*", " ", c["subject"].strip())
        if own in decks or (c["deck"] == "Bible Characters" and size[c["deck"], c["subject"]] >= 3):
            deck = own
        elif c["deck"] in SHARED_DECKS:
            deck += "::" + SHARED_DECKS[c["deck"]]
        cloze = c["type"] == "cloze"
        front = {"Text": safe(c["question"])} if cloze else {"Question": safe(c["question"]), "Answer": safe(c["answer"])}
        url = html.escape(c["source_url"])
        notes.append({
            "deckName": deck,
            "modelName": "Bible Knowledge Cloze" if cloze else "Bible Knowledge",
            "fields": {**front, "Extra": safe(c.get("extra")), "Source": safe(c["source_title"]),
                       "Bible Reference": safe(c.get("bible_reference")), "URL": f'<a href="{url}">{url}</a>'},
            "tags": ["bible-knowledge", f"meeting::{week}", f"priority::{PRIORITY[int(c['priority'])]}"]})
    return notes


def write_cards(folder, model, limit=30, known=(), decks=(), log=print):
    good, rejected, failed, listing = generate(folder, model, known, log)
    good, dropped = unique(good)
    kept, over = rank(good, limit, model, log) if good else ([], [])
    dropped += over
    out = pathlib.Path(folder)
    notes = to_notes(kept, listing["week"], decks)
    save(out / "cards.json", notes)
    save(out / "rejected.json", rejected + dropped)
    log(f"{len(kept)} cards kept, {len(rejected)} failed a check, {len(dropped)} repeated or over the limit, "
        f"{len(failed)} of {len(listing['sources'])} sources failed")
    return notes, failed, listing


def model_from_env():
    missing = [k for k in ("MODEL_BASE_URL", "MODEL_NAME") if not os.environ.get(k)]
    if missing:
        raise SystemExit("Set " + " and ".join(missing) + ". See README.md.")
    return Model(os.environ["MODEL_BASE_URL"], os.environ["MODEL_NAME"], os.environ.get("MODEL_API_KEY", ""))
