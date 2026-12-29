"""Weekly Bible flashcards from wol.jw.org.

python3 -m wol_cards scrape     read this week's material and save it as text
python3 -m wol_cards generate   send the saved text to the AI model and check its cards
python3 -m wol_cards run        both
python3 -m wol_cards weekly     both, then add the cards to Anki, sync, and post to Discord
"""
import argparse
import collections
import datetime
import os
import pathlib
import sys

from . import anki, cards, collect, discord, wol


class Stop(Exception):
    """The run can't go on. The message says why."""


def scrape(o, week):
    collector = collect.Collector(wol.Client(o.cache, o.delay), o.max_chars, o.subjects)
    result = collector.collect(o.date, collect.read_progress(o.out, week))
    folder = collect.save(result, o.out)
    print(f"Saved {len(result['sources'])} sources in {folder}")


def generate(o, folder, model, limit, known=(), decks=()):
    notes, failed, listing = cards.write_cards(folder, model, limit, known, decks)
    if not notes or len(failed) > len(listing["sources"]) / 2:
        raise Stop(f"the AI model returned too little: {len(notes)} usable cards, "
                   f"and {len(failed)} of {len(listing['sources'])} sources failed. {(failed or [''])[0]}")
    return notes, failed, listing


def weekly(o, week, folder, model):
    """Returns the message for Discord."""
    client = anki.Anki(os.environ.get("ANKI_URL", "http://127.0.0.1:8765"), os.environ.get("ANKI_API_KEY", ""))
    client.prepare()                             # before the slow part, so that problems show up early
    existing = client.notes('"deck:Bible Knowledge"')
    room = o.max_cards - sum(f"meeting::{week}" in n["tags"] for n in existing)
    if room <= 0:
        return f"The cards for the week of {week} are already in Anki. Nothing was added."
    if not (folder / "sources.json").exists():   # a retry goes on with the text it already has
        scrape(o, week)
    known = [(anki.front(n["fields"]), n["fields"].get("URL", "")) for n in existing]
    notes, failed, listing = generate(o, folder, model, o.max_cards, known, client.call("deckNames"))
    new, repeats = anki.drop_known(notes, existing)
    added, skipped = client.add(new[:room])
    print(f"Added {len(added)} notes. {len(repeats) + len(skipped)} were already in Anki.")
    synced = True
    if added:
        try:
            client.sync()
        except anki.AnkiError as e:
            synced = False
            print(f"WARNING: {e}")
    decks = collections.Counter(n["deckName"].removeprefix("Bible Knowledge::").replace("::", " > ") for n in added)
    lines = [f"**Bible cards for the week of {week}: {len(added)} added**"]
    lines += [f"- {deck}: {n}" for deck, n in sorted(decks.items())]
    if repeats or skipped:
        lines.append(f"{len(repeats) + len(skipped)} repeated cards were left out.")
    if failed:
        lines.append(f"The AI model failed on {len(failed)} of {len(listing['sources'])} sources.")
    lines.append("Synced to AnkiWeb." if synced and added else "" if synced else
                 "**Not synced to AnkiWeb yet.** The cards are only in the cluster's Anki.")
    lines.append(f"<{listing['meeting_url']}>")
    return "\n".join(filter(None, lines))


def main():
    env = os.environ.get
    p = argparse.ArgumentParser(prog="wol_cards", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["scrape", "generate", "run", "weekly"])
    p.add_argument("--date", type=datetime.date.fromisoformat, default=datetime.date.today(), help="any day in the week, as YYYY-MM-DD (default: today)")
    p.add_argument("--out", default=env("WOL_CARDS_OUT", "weeks"), help="folder for the results")
    p.add_argument("--cache", default=env("WOL_CARDS_CACHE", "cache"), help="folder for pages already read")
    p.add_argument("--delay", type=float, default=3, help="seconds between page requests (at least 1)")
    p.add_argument("--subjects", type=int, default=0, help="how many background Insight articles to add (default: none, only the week's own material)")
    p.add_argument("--max-chars", type=int, default=15000, help="longest text sent to the model at once")
    p.add_argument("--max-cards", type=int, default=30, help="most cards to keep for the week")
    o = p.parse_args()
    week = str(collect.monday(o.date))
    folder = pathlib.Path(o.out) / week
    model = cards.model_from_env() if o.command != "scrape" else None
    try:
        if o.command == "weekly":
            message = weekly(o, week, folder, model)
            print(message)
            discord.post(env("DISCORD_WEBHOOK_URL"), message)
            return
        if o.command != "generate":
            scrape(o, week)
        if model:
            generate(o, folder, model, o.max_cards)
    except (Stop, wol.WolError, anki.AnkiError, OSError) as e:
        why = f"{e.filename} is missing. Run 'scrape' for this week first." if isinstance(e, FileNotFoundError) else str(e)
        if o.command == "weekly":
            discord.post(env("DISCORD_WEBHOOK_URL"), f"**Bible cards for the week of {week} failed.** {why}")
        sys.exit(f"Stopped: {why}")


if __name__ == "__main__":
    main()
