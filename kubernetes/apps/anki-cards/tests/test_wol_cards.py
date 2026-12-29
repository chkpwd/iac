import datetime
import io
import json
import pathlib
import tempfile
import unittest
import urllib.error

from wol_cards import anki, cards, collect, wol

ARTICLE = """<input type="hidden" id="outside" value="1"/><article id="article"><header><h1 data-pid="1"><span class="pageNum">9</span>
TITUS\u00b7</h1></header><p data-pid="2"><span class="parNum"><sup>1</sup></span> First <em>point</em>.<br/>Next (<a href="/en/wol/bc/r1/lp-e/5/0/0" class="b">Tit 1:1-4</a>)</p>
<p class="qu" data-pid="3">A study question?</p><div class="gen-field" data-pid="4"><label>Your answer</label><textarea></textarea></div>
<p data-pid="5">Last.</p><input type="hidden" id="englishSym" value="it-2"/></article><p data-pid="6">Footer</p>"""
BIBLE = """<article id="article"><p data-pid="1"><span id="v26-9-1-1" class="v"><a class="cl">9</a>He called<a class="b" href="/x">+</a> out<a class="fn" href="/y">*</a>.</span></p>
<p data-pid="2"><span id="v26-9-2-1" class="v"><a class="vl">2 </a>Line one,</span></p><p data-pid="3"><span id="v26-9-2-2" class="v">line two.</span></p></article>"""
GOOD = {"type": "basic", "question": "Who was Titus?", "answer": "A companion", "deck": "Bible Characters", "subject": "Titus",
        "priority": 1, "quote": "Titus was a companion of Paul", "bible_reference": "Titus 1:4"}
TEXT = "[1:4] Titus was a companion\u200b of [1:5] Paul in 61 C.E. and served in Crete."


YES = '{"claims": [{"claim": "Titus helped Paul", "excerpt_says": "Titus was a companion of Paul", "agrees": true}]}'   # a passed review


class FakeOpener:
    """Serves pages from a dict. A str is a page, a tuple is a redirect, an int is an error."""

    def __init__(self, pages):
        self.pages, self.asked = pages, []

    def open(self, request, timeout):
        url = request.full_url
        self.asked.append(url)
        page = self.pages[url.replace(wol.BASE, "")]
        page = page.pop(0) if isinstance(page, list) else page
        if isinstance(page, str):
            return io.BytesIO(page.encode())
        code, headers = (302, {"Location": page[0]}) if isinstance(page, tuple) else (page, {})
        raise urllib.error.HTTPError(url, code, "", headers, None)


class ClientTest(unittest.TestCase):
    def client(self, pages):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.waits = []
        opener = FakeOpener(pages)
        return wol.Client(d.name, delay=0, opener=opener, sleep=self.waits.append), opener

    def test_redirect_keeps_paragraph_marker_and_second_read_is_cached(self):
        c, opener = self.client({"/a": ("/b#h=11:0-12:0",), "/b": "page"})
        for _ in range(2):
            self.assertEqual(c.get("/a"), (wol.BASE + "/b#h=11:0-12:0", "page"))
        self.assertEqual(len(opener.asked), 2)
        self.assertEqual(len(self.waits), 1)
        self.assertGreater(self.waits[0], 0.9)

    def test_retries_server_errors_but_not_missing_pages(self):
        c, _ = self.client({"/a": [503, "ok"], "/gone": 404})
        self.assertEqual(c.get("/a")[1], "ok")
        with self.assertRaisesRegex(wol.WolError, "404"):
            c.get("/gone")

    def test_never_leaves_wol(self):
        c, opener = self.client({"/a": ("https://example.com/",)})
        with self.assertRaisesRegex(wol.WolError, "refusing"):
            c.get("/a")
        self.assertEqual(len(opener.asked), 1)


class PageTest(unittest.TestCase):
    def test_article_text(self):
        p = wol.Page(ARTICLE)
        self.assertEqual([(x["pid"], x["text"]) for x in p.paragraphs], [(1, "TITUS"), (2, "First point. Next (Tit 1:1-4)"), (5, "Last.")])
        self.assertEqual(p.links, [{"href": "/en/wol/bc/r1/lp-e/5/0/0", "text": "Tit 1:1-4", "pid": 2}])
        self.assertEqual(p.meta["englishSym"], "it-2")

    def test_verses(self):
        self.assertEqual(wol.Page(BIBLE).verses, {(26, 9, 1): "He called out.", (26, 9, 2): "Line one, line two."})

    def test_ranges(self):
        self.assertEqual(wol.paragraph_range("x#h=11:0-12:0"), (11, 11))
        self.assertEqual(wol.paragraph_range("x#h=3:0-5:0"), (3, 4))
        self.assertIsNone(wol.paragraph_range("x"))
        self.assertEqual(wol.verse_range("x#v=26:9:1-26:10:22"), ((26, 9, 1), (26, 10, 22)))
        self.assertEqual(wol.verse_range("x#v=26:9:4"), ((26, 9, 4), (26, 9, 4)))


class CollectTest(unittest.TestCase):
    def test_week_address(self):
        day = datetime.date
        self.assertTrue(collect.week_url(day(2026, 12, 28)).endswith("/2026/53"))
        self.assertTrue(collect.week_url(day(2027, 1, 3)).endswith("/2026/53"))
        self.assertTrue(collect.week_url(day(2027, 1, 4)).endswith("/2027/01"))

    def test_rejects_the_wrong_week(self):
        page = '<article id="article"><a href="/en/wol/d/r1/lp-e/7">{} Life and Ministry Meeting Workbook</a></article>'

        class Client:
            def get(self, url, max_age):
                return url, page.format(self.title)
        c = Client()
        c.title = "December 28, 2026\u2013January 3, 2027"
        self.assertTrue(collect.find_workbook(c, datetime.date(2026, 12, 30))[1].endswith("/7"))
        c.title = "December 21-27"
        with self.assertRaises(wol.WolError):
            collect.find_workbook(c, datetime.date(2026, 12, 30))

    def test_subject_ranking(self):
        index = {n: "/" + n for n in ("David", "John", "Mark", "Philistia", "Jehovah", "Bethlehem")}
        text = "Then David met the Philistines. Jehovah saw David. He made a mark. The Mark stood. See John 3:16; 1 John 4:8."
        self.assertEqual([r[:1] + r[2:] for r in collect.rank_subjects([text], index)], [("David", 2), ("Philistia", 1)])

    def test_window_and_progress(self):
        paragraphs = [{"text": "x" * 40} for _ in range(5)]
        self.assertEqual(collect.window(paragraphs, 100)[1], 2)
        self.assertEqual(collect.window(paragraphs, 10, 4)[1], 5)
        with tempfile.TemporaryDirectory() as d:
            collect.save({"week": "2026-12-28", "sources": [{"id": "9", "next_paragraph": 12, "text": "t"}]}, d)
            self.assertEqual(collect.read_progress(d, "2027-01-04"), {"9": 12})
            self.assertEqual(collect.read_progress(d, "2026-12-28"), {})


class Script:
    """A model that gives the listed answers in order."""

    def __init__(self, *replies):
        self.replies = list(replies)

    def ask(self, *_):
        return self.replies.pop(0)


class CardsTest(unittest.TestCase):
    def test_checks(self):
        self.assertEqual(cards.problems(GOOD, TEXT), [])
        for change, reason in (({"quote": "Titus was a friend of Paul"}, "quote is not"), ({"quote": ""}, "quote is missing"),
                               ({"answer": "He served in 62 C.E."}, "year 62"), ({"question": "Why did Titus serve despite his fear?"}, "contrast"),
                               ({"type": "cloze"}, "cloze"), ({"question": "Who does the article name?"}, "leans"),
                               ({"priority": 12}, "priority"), ({"deck": "Other"}, "deck")):
            found = cards.problems({**GOOD, **change}, TEXT)
            self.assertTrue(len(found) == 1 and reason in found[0], (change, found))

    def test_reads_different_reply_styles(self):
        for reply in ('{"cards": [{"a": 1}]}', '```json\n[{"a": 1}]\n```', '<think>[no]</think>Here: {"cards": [{"a": 1}]} Done.'):
            self.assertEqual(cards.parse(reply), [{"a": 1}])
        self.assertEqual(cards.parse('{"cards": [{"a": 1}],\n"cards": [{"a": 2}]}'), [{"a": 1}, {"a": 2}])
        with self.assertRaises(ValueError):
            cards.parse("Sorry")
        self.assertEqual(cards.problems({**GOOD, "quote": "\u2018Titus was a \"companion\" of Paul\u2019"}, TEXT), [])

    def test_unique_and_rank(self):
        crete = {**GOOD, "question": "Where did Titus serve?", "answer": "Crete"}
        kept, dropped = cards.unique([crete, GOOD, {**GOOD, "question": "Who was Titus ?"}])
        self.assertEqual([c["answer"] for c in kept], ["Crete", "A companion"])
        self.assertIn("repeats", dropped[0]["problems"][0])
        six = [{**GOOD, "answer": str(n)} for n in range(1, 7)]
        for reply, order in (('{"essential": [4, 9, 2, 4, 1], "supplementary": [3, 2]}', "421563"), ("no", "123456")):
            kept, over = cards.rank(six, 6, Script(reply, reply), log=lambda *_: None)
            self.assertEqual("".join(c["answer"] for c in kept), order)
            self.assertEqual([c["priority"] for c in kept].count(1), 2)     # never more than a third
        self.assertEqual([len(x) for x in cards.rank(six, 4, Script(reply, reply), log=lambda *_: None)], [4, 2])


    def test_same_fact_in_other_words(self):
        quote = "put a mark on the foreheads of the men who are sighing and groaning"
        a = {**GOOD, "question": "What was the man in linen told to do?", "answer": "Mark the foreheads of those groaning over the city's deeds", "quote": quote}
        b = {**a, "deck": "Bible Themes & Lessons", "question": "Name the task of the man with the inkhorn.", "answer": "To put a mark on the foreheads of those sighing and groaning over the bad things"}
        self.assertEqual(len(cards.unique([a, b])[0]), 1)
        self.assertEqual(len(cards.unique([a, {**b, "answer": "It showed who would survive"}])[0]), 2)

    def test_copied_wording_is_rewritten_or_rejected(self):
        source = "Titus was a trusted companion of Paul who served the congregations in Crete for a time and appointed older men."
        card = {**GOOD, "answer": source, "extra": source, "quote": source[:40], "bible_reference": ""}
        self.assertEqual(cards.copied("He {{c1::served the}} congregations in Crete.", source), 5)
        self.assertEqual(cards.problems(card, source), ["wording is copied from the source"])
        fixed = cards.check(card, source, Script('{"question": "Who was Titus?", "answer": "Paul\'s helper", "extra": ""}', YES))
        self.assertEqual((fixed["card"]["answer"], fixed["card"]["extra"], fixed["problems"]), ("Paul's helper", "", []))
        self.assertEqual(cards.check(card, source, Script("no", "no"))["problems"], ["wording is copied from the source"])

    def test_drops_references_far_from_the_quote(self):
        source = "Nimrod was a mighty hunter who built cities. (Ge 10:8, 9) " + "Filler words here. " * 100 + "Babel was abandoned. (Ge 11:9)"
        card = {"quote": "Nimrod was a mighty hunter who built", "bible_reference": "Genesis 11:9"}
        self.assertEqual(cards.near_references(card, source), "")
        self.assertEqual(cards.near_references({**card, "bible_reference": "Genesis 11:9; 10:8, 9"}, source), "Genesis 10:8, 9")
        self.assertEqual(cards.check({**GOOD, "bible_reference": "Titus 3:1"}, TEXT, Script(YES))["card"]["bible_reference"], "")
        self.assertEqual(cards.near_references({**card, "bible_reference": "[1:4]", "quote": GOOD["quote"]}, TEXT), "[1:4]")

    def test_shortened_quotes_and_stray_hidden_words(self):
        for quote, wanted in (("Titus was a companion of Paul ... served in Crete", []), ("Titus was a companion of Paul... served in Rome", ["quote is not in the source"])):
            self.assertEqual(cards.check({**GOOD, "quote": quote}, TEXT, Script(YES))["problems"], wanted)
        source = "Titus was a trusted companion of Paul who served the congregations in Crete for a time."
        fixed = cards.reword({**GOOD, "answer": source}, source, Script('{"question": "Who was Titus?", "answer": "{{c1::A helper}} of Paul", "extra": ""}'))
        self.assertEqual(fixed["answer"], "A helper of Paul")

    def test_review_rejects_misleading_cards(self):
        source = "[9:4] Mark the men who are groaning. " + "Filler words here. " * 400 + "[9:6] Do not go near any man who has the mark."
        near = cards.excerpt("go near any man who has the mark", source)
        self.assertIn("has the mark.", near)
        self.assertLess(len(near), 3001)
        for reply, reason in ((YES.replace("true", "false"), 'review: "Titus helped Paul" but'), (YES.replace("true", '"yes"'), "review: "), ('{"claims": []}', "could not be reviewed"),
                              ("[]", "could not be reviewed")):
            self.assertIn(reason, cards.check(GOOD, TEXT, Script(reply, reply))["problems"][0])
        self.assertEqual(cards.check(GOOD, TEXT, Script(YES))["problems"], [])

    def test_whole_handoff(self):
        class Model:
            name = "test/model:1"
            asked = 0

            def ask(self, system, user, max_tokens, json_mode):
                self.asked += 1
                if system == cards.REVIEW:
                    return YES
                if system == cards.RANK:
                    return '{"essential": [1], "supplementary": []}'
                return "```json\n" + json.dumps({"cards": [{**GOOD, "answer": "A <b> friend", "bible_reference": "[1:4]"}, {**GOOD, "quote": "made up words that are not there"}]}) + "\n```"
        with tempfile.TemporaryDirectory() as d:
            folder = collect.save({"week": "2026-12-28", "sources": [
                {"id": "9", "kind": "bible", "title": "Titus 1", "url": "https://wol.jw.org/x", "max_cards": 4, "text": TEXT}]}, d)
            model = Model()
            for _ in range(2):
                kept, failed, _ = cards.write_cards(folder, model, log=lambda *_: None)
            self.assertEqual((len(kept), failed, model.asked), (1, [], 4))   # cards, review, and a ranking in each run
            note = json.loads(pathlib.Path(folder, "cards.json").read_text("utf-8"))[0]
            self.assertEqual(note["deckName"], "Bible Knowledge::Bible Characters::Other Characters")
            self.assertEqual(note["fields"]["Answer"], "A &lt;b&gt; friend")
            self.assertEqual(note["fields"]["Bible Reference"], "Titus 1:4")
            self.assertIn("https://wol.jw.org/x", note["fields"]["URL"])
            self.assertEqual(len(json.loads(pathlib.Path(folder, "rejected.json").read_text("utf-8"))), 1)


class FakeAnki(anki.Anki):
    """Answers like AnkiConnect, from memory."""

    def __init__(self, **replies):
        self.replies = {"version": 6, "sync": None, "modelNames": list(anki.NOTE_TYPES), "deckNames": ["Default"], **replies}
        self.stored, self.calls = {}, []

    def call(self, action, **params):
        self.calls.append(action)
        if action == "modelFieldNames":
            return self.replies.get(action) or anki.NOTE_TYPES[params["modelName"]]
        if action == "addNote":
            if any(n["fields"] == params["note"]["fields"] for n in self.stored.values()):
                raise anki.AnkiError("addNote: cannot create note because it is a duplicate")
            self.stored[len(self.stored) + 1] = params["note"]
            return len(self.stored)
        if action == "findNotes":
            return list(self.stored)
        if action == "notesInfo":
            return [{"noteId": i, "tags": [], "fields": {k: {"value": v} for k, v in self.stored[i]["fields"].items()}} for i in params["notes"]]
        reply = self.replies.get(action)
        if isinstance(reply, Exception):
            raise reply
        return reply


def note(question, answer="", deck="Bible Knowledge::X"):
    return {"deckName": deck, "modelName": "Bible Knowledge", "fields": {"Question": question, "Answer": answer}}


class AnkiTest(unittest.TestCase):
    def test_stops_before_adding_when_unsafe(self):
        for replies, reason in (({"sync": anki.AnkiError("sync: auth not configured")}, "isn't signed in"),
                                ({"modelNames": ["Basic"]}, "is missing"), ({"modelFieldNames": ["Front"]}, "have changed")):
            with self.assertRaisesRegex(anki.AnkiError, reason):
                FakeAnki(**replies).prepare()
        FakeAnki().prepare()

    def test_add_reads_back_and_skips_duplicates(self):
        client = FakeAnki()
        added, skipped = client.add([note("One?", "1"), note("Two?", "2"), note("One?", "1")])
        self.assertEqual((len(added), skipped, client.calls.count("createDeck")), (2, ["One?"], 1))

    def test_known_questions(self):
        old = [note("Who was Goliath, and which city was he from?", "A giant from Gath"), note("Who was the father of David?", "Jesse")]
        new, repeats = anki.drop_known([note("Which city was Goliath the giant from?", "Gath"), note("Who was the father of Saul?", "Kish"),
                                        note("Where did David fight Goliath?", "In the Valley of Elah")], old)
        self.assertEqual([anki.front(n["fields"]) for n in new], ["Who was the father of Saul?", "Where did David fight Goliath?"])
        self.assertEqual(len(repeats), 1)
        self.assertEqual(anki.plain("He was in {{c1::Tel-abib::place}} &amp; <b>Babylon</b>"), "He was in Tel-abib & Babylon")


if __name__ == "__main__":
    unittest.main()
