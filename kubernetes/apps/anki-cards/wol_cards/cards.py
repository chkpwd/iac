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


def parse(text):
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)
    start = re.search(r"[\[{]", text)
    if not start:
        raise ValueError("the model did not answer with JSON")
    cards = json.JSONDecoder().raw_decode(text[start.start():])[0]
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
    if get("deck") not in DECKS or not get("subject"):
        found.append("unknown deck or no subject")
    if str(card.get("priority")) not in ("1", "2", "3"):
        found.append("bad priority")
    for year in re.findall(r"\b\d{2,4}\b(?= (?:B\.)?C\.E)", " ".join((question, answer, get("extra")))):
        if not re.search(rf"\b{year}\b", source):
            found.append(f"year {year} is not in the source")
    verses = lambda t: set(re.findall(r"\d+:\d+", t))
    if verses(get("bible_reference")) - verses(source):
        found.append("Bible reference is not in the source")
    return found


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
            start, error = time.time(), None
            for json_mode in (True, False):      # JSON mode can stall on some servers, so the retry goes without it
                try:
                    saved = {"cards": parse(model.ask(rules, user, 300 + 350 * s["max_cards"], json_mode)), "seconds": round(time.time() - start, 1)}
                    break
                except (RuntimeError, OSError, ValueError, KeyError, IndexError, TypeError) as e:
                    error = f"{type(e).__name__}: {e}"
            if not saved:
                failed.append(f"{s['title']}: {error}")
                log(f"  FAILED {failed[-1]}")
                continue
            f.write_text(json.dumps(saved, ensure_ascii=False, indent=1), "utf-8")
        kept = 0
        for i, card in enumerate(saved["cards"]):
            why = problems(card, text) + (["over the card limit"] if i >= s["max_cards"] else [])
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


def select(cards, limit):
    """Drop near-duplicates, then keep the most important cards."""
    kept, dropped = [], []
    for card in sorted(cards, key=lambda c: int(c["priority"])):
        key = norm(card["question"] + " " + str(card.get("answer") or ""))
        twin = next((k for k in kept if k["deck"] == card["deck"]
                     and difflib.SequenceMatcher(None, key, norm(k["question"] + " " + str(k.get("answer") or ""))).ratio() > 0.8), None)
        if twin or len(kept) >= limit:
            dropped.append({**card, "problems": [f"repeats: {twin['question']}" if twin else "over the weekly limit"]})
        else:
            kept.append(card)
    return kept, dropped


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
    kept, dropped = select(good, limit)
    out = pathlib.Path(folder)
    dump = lambda name, data: (out / name).write_text(json.dumps(data, ensure_ascii=False, indent=1), "utf-8")
    notes = to_notes(kept, listing["week"], decks)
    dump("cards.json", notes)
    dump("rejected.json", rejected + dropped)
    log(f"{len(kept)} cards kept, {len(rejected)} failed a check, {len(dropped)} repeated or over the limit, "
        f"{len(failed)} of {len(listing['sources'])} sources failed")
    return notes, failed, listing


def model_from_env():
    missing = [k for k in ("MODEL_BASE_URL", "MODEL_NAME") if not os.environ.get(k)]
    if missing:
        raise SystemExit("Set " + " and ".join(missing) + ". See README.md.")
    return Model(os.environ["MODEL_BASE_URL"], os.environ["MODEL_NAME"], os.environ.get("MODEL_API_KEY", ""))
