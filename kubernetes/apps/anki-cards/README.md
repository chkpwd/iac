# Bible flashcards from WOL

Reads each week's Midweek Meeting material on wol.jw.org, sends the text to an AI model you choose, and keeps only the cards that the text supports. Python 3.11 or later, with no packages to install.

Never commit the `cache` and `weeks` folders. They hold text from the site.

## Use it

```sh
python3 -m wol_cards scrape                      # this week
python3 -m wol_cards scrape --date 2027-01-04    # the week that contains a date

export MODEL_BASE_URL=http://MODEL-HOST:11434/v1
export MODEL_NAME=gemma3:12b
export MODEL_API_KEY=...                         # only if the server needs one
python3 -m wol_cards generate                    # uses the saved text
python3 -m wol_cards run                         # both steps
```

To switch models, change those three settings. The server needs an OpenAI-style `/chat/completions` address, which Ollama, vLLM, llama.cpp, OpenAI, Gemini and Claude all offer. Give the model a context window of at least 10,000 tokens. Ollama can default to less, and it is a setting on the server. The program stops with an error for a source if the server clearly cut its input short.

Run the tests with `python3 -m unittest discover -s tests`.

## What it reads

1. The week's meeting page. It checks that the dates match before going on.
2. The week's Bible reading, and every article the workbook links to, with the exact paragraphs for Insight references. Songs and lessons on preaching skills are left out.
3. The Congregation Bible Study chapter, and up to five of the longer Bible passages it cites.
4. Up to 14 Insight on the Scriptures articles about the people, places and peoples named most in that material.

Long Insight articles are read a part at a time. Each week's `sources.json` records where it stopped, and a later week continues from there after any new subjects. Keep the `weeks` folder for this to work.

It waits 3 seconds between pages, keeps pages for later runs in `cache`, and never opens another site.

## What it writes, in `weeks/<Monday>/`

- `sources/`: one text file for each source
- `sources.json`: titles, links, card limits and warnings
- `runs/<model>/`: the model's raw answers. An interrupted run continues from here. Delete a file to ask again.
- `cards.json`: the cards that passed, in the note layout already used in Anki
- `rejected.json`: the cards that failed, and why

## Checks on each card

The model must give an exact quote from the source. The program rejects a card if the quote is not in the text, if a year or Bible reference is not in the text, or if the card breaks the format rules. It also drops near-duplicates within the week. The program adds the source name and link itself, so a model can't invent them. A matching quote does not prove that the answer is right, so compare a new model with checked cards before relying on it.

The card rules are in `wol_cards/rules.txt`.

## First trial

On 28 December 2026, Gemma 3 4B (4-bit, on 4 CPU cores) wrote 17 cards from 6 of that week's 21 sources. The checks kept 10. One of those 10 was wrong even though its quote was real: it said that the six men in Ezekiel 9 did the marking, but it was the man with the inkhorn. Treat 4B as too small to run without a reader. That trial ran with JSON mode off, because the test server (llama-cpp-python) gave no answer within several minutes with it on.

## The weekly job

`python3 -m wol_cards weekly` does the whole week:

1. Syncs Anki with AnkiWeb. It stops here, before the slow part, if Anki isn't signed in or the two "Bible Knowledge" note types are missing.
2. Reads WOL and asks the model for cards. It tells the model which cards already exist for each source.
3. Leaves out cards that repeat what is in Anki, adds the rest, and reads them back to check them.
4. Syncs again, then posts the result or the failure to Discord.

It never deletes or changes existing notes. If the week already has 30 cards in Anki, it adds nothing, so running it twice is safe. A retry continues from the saved text and answers.

| Setting                                         | Meaning                         |
| ----------------------------------------------- | ------------------------------- |
| `MODEL_BASE_URL`, `MODEL_NAME`, `MODEL_API_KEY` | The AI model                    |
| `ANKI_URL`, `ANKI_API_KEY`                      | AnkiConnect                     |
| `DISCORD_WEBHOOK_URL`                           | Optional. Never printed.        |
| `WOL_CARDS_OUT`, `WOL_CARDS_CACHE`              | Where to keep results and pages |

In the cluster, a CronJob runs this on Mondays at 2 AM New York time. The Discord address comes from the `anki-jw-discord` item in Bitwarden, in the field `webhook_url`. The job cannot start without it.
