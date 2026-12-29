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

Cards come only from that week's material. `--subjects 14` also adds up to 14 Insight on the Scriptures articles about the people, places and peoples named most in it. Those articles can lead to cards about things that the week only mentions.

These long articles are read a part at a time. Each week's `sources.json` records where it stopped, and a later week continues from there after any new subjects. Keep the `weeks` folder for this to work.

It waits 3 seconds between pages, keeps pages for later runs in `cache`, and never opens another site.

## What it writes, in `weeks/<Monday>/`

- `sources/`: one text file for each source
- `sources.json`: titles, links, card limits and warnings
- `runs/<model>/`: the model's raw answers. An interrupted run continues from here. Delete a file to ask again, or delete only its `checked` part to repeat the checks.
- `cards.json`: the cards that passed, in the note layout already used in Anki
- `rejected.json`: the cards that failed, and why

## Checks on each card

The model must give an exact quote from the source. The program rejects a card if the quote is not in the text, if a year is not in the text, or if the card breaks the format rules. It also drops cards that repeat each other within the week. The program adds the source name and link itself, so a model can't invent them.

A matching quote does not prove that the answer is right, so there are four more steps:

1. **Copied wording.** If a card repeats 12 or more words in a row from the source, the model rewrites it once. If it still copies, the card is rejected.
2. **Bible references.** A reference stays only if the source gives it close to the quote. Otherwise it is removed and the card stays.
3. **Review.** In a separate request, the model splits each card into claims and compares them with the text around its quote. One wrong claim rejects the card. A card that can't be reviewed is not used.
4. **Priority.** The model compares all of the week's cards with each other. At most a third are marked essential.

The program itself rejects a card that says "despite" or "although" when the source makes no such contrast, because models miss that. The review is only as good as the model. On 12 cards with known answers, Gemma 4 12B passed all 6 correct ones and rejected 5 of 6 wrong ones. The sixth is the kind the contrast rule now rejects. Compare a new model with checked cards before relying on it.

The card rules are in `wol_cards/rules.txt`.

## First trial

On 28 December 2026, Gemma 3 4B (4-bit, on 4 CPU cores) wrote 17 cards from 6 of that week's 21 sources. The checks at that time kept 10. One of those 10 was wrong even though its quote was real: it said that the six men in Ezekiel 9 did the marking, but it was the man with the inkhorn. The review step came later. On 29 December, 4B approved a wrong card and rejected a right one with it, so treat 4B as too small for this job. That trial ran with JSON mode off, because the test server (llama-cpp-python) gave no answer within several minutes with it on.

That week, Gemma 4 12B (in the cluster) read all 21 sources in 3 hours 28 minutes, before the four steps above existed. It kept 30 of 56 cards. A comparison with the sources found one misleading card, one card with a Bible reference that doesn't support it, and one question that gave away its answer. Three cards tested nearly the same fact, and four copied an answer or a sentence word for word.

On 29 December, the same model and server version ran again with all the steps, on 6 of those sources. It kept 16 of 19 cards, and a comparison with the sources found none of them misleading. Two of the three rejected were a real failure and a repeat. The third was a correct card that the review misjudged.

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
