"""Add cards to Anki through AnkiConnect, without repeating what is already there."""
import html
import json
import re
import time
import urllib.error
import urllib.request

from .cards import norm

NOTE_TYPES = {"Bible Knowledge": ["Question", "Answer", "Extra", "Source", "Bible Reference", "URL"],
              "Bible Knowledge Cloze": ["Text", "Extra", "Source", "Bible Reference", "URL"]}
SMALL_WORDS = set("a an and are as at be by did do does for from had has have he her his how in is it its of on or she "
                  "that the their them they to was were what when where which who whom why will with according".split())


class AnkiError(Exception):
    """Anki refused a request or is not in a state where adding cards is safe."""


class Anki:
    def __init__(self, url, key="", timeout=300):
        self.url, self.key, self.timeout = url, key, timeout

    def call(self, action, **params):
        body = {"action": action, "version": 6, "params": params}
        if self.key:
            body["key"] = self.key
        request = urllib.request.Request(self.url, json.dumps(body).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as r:
                reply = json.loads(r.read())
        except (OSError, ValueError) as e:
            raise AnkiError(f"can't reach AnkiConnect ({action}): {e}") from e
        if reply.get("error"):
            raise AnkiError(f"{action}: {reply['error']}")
        return reply["result"]

    def prepare(self):
        """Sync first, and stop if this collection isn't the one on AnkiWeb."""
        self.call("version")
        self.sync()
        found = self.call("modelNames")
        for name, fields in NOTE_TYPES.items():
            if name not in found:
                raise AnkiError(f"the note type '{name}' is missing. Sync Anki on the Mac, which has it, then run this again")
            if self.call("modelFieldNames", modelName=name) != fields:
                raise AnkiError(f"the fields of the note type '{name}' have changed")

    def sync(self):
        for attempt in range(3):
            try:
                self.call("sync")
                break
            except AnkiError as e:
                if "auth not configured" in str(e):
                    raise AnkiError("Anki in the cluster isn't signed in to AnkiWeb") from e
                if attempt == 2:
                    raise
                time.sleep(10)
        for _ in range(60):                      # Anki may finish syncing after it answers
            try:
                self.call("deckNames")
                return
            except AnkiError:
                time.sleep(5)
        raise AnkiError("Anki did not come back after syncing")

    def notes(self, query):
        ids = self.call("findNotes", query=query)
        found = []
        for i in range(0, len(ids), 200):
            found += self.call("notesInfo", notes=ids[i:i + 200])
        return [{"id": n["noteId"], "tags": n["tags"], "fields": {k: v["value"] for k, v in n["fields"].items()}}
                for n in found if n]

    def add(self, notes):
        """Add notes one by one, then read them back. Returns (added notes, skipped questions)."""
        have = set(self.call("deckNames"))
        for deck in sorted({n["deckName"] for n in notes} - have):
            self.call("createDeck", deck=deck)
        added, skipped = [], []
        for note in notes:
            try:
                note_id = self.call("addNote", note={**note, "options": {"allowDuplicate": False, "duplicateScope": "collection"}})
                added.append((note_id, note))
            except AnkiError as e:
                if "duplicate" not in str(e):
                    raise
                skipped.append(front(note["fields"]))
        stored = {n["id"]: n["fields"] for n in self.notes("nid:" + ",".join(str(i) for i, _ in added))} if added else {}
        wrong = [front(n["fields"]) for i, n in added if stored.get(i) != n["fields"]]
        if wrong:
            raise AnkiError(f"{len(wrong)} notes were not stored as sent, starting with: {wrong[0]}")
        return [n for _, n in added], skipped


def front(fields):
    return plain(fields.get("Question") or fields.get("Text") or "")


def plain(text):
    text = re.sub(r"\{\{c\d+::(.+?)(?:::.*?)?\}\}", r"\1", text)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text))).strip()


def key_words(fields):
    text = norm(front(fields) + " " + plain(fields.get("Answer", "")))
    return {re.sub(r"s$", "", w) for w in set(re.findall(r"\w+", text)) - SMALL_WORDS}


def drop_known(notes, existing):
    """Leave out notes that ask what an existing note already asks. Returns (new, [(note, known question)])."""
    known = [(key_words(n["fields"]), front(n["fields"])) for n in existing]
    new, repeats = [], []
    for note in notes:
        words = key_words(note["fields"])
        twin = next((q for k, q in known if words and k and len(words & k) >= 0.8 * min(len(words), len(k))
                     and len(words & k) >= 0.5 * max(len(words), len(k))), None)
        if twin:
            repeats.append((note, twin))
        else:
            new.append(note)
            known.append((words, front(note["fields"])))
    return new, repeats
