# Call Guardian

Listens to a call on speakerphone and warns in real time when it hears a "digital arrest" or impersonation scam.

## Run

```
npm install
npm start          # http://localhost:3000  (use Chrome or Edge)
npm test           # 20-call accuracy test + redaction checks
```

AI layer: set `ANTHROPIC_API_KEY` before `npm start`. Without it the app still works on the rules alone.

## Testing on real calls

`npm test` uses calls we wrote. For believable numbers, collect real ones in `test/real-calls.json`:

```json
[
  { "label": "scam", "lang": "en-IN", "source": "https://youtube.com/...", "text": "Hello, I am calling from..." },
  { "label": "genuine", "lang": "hi-IN", "source": "recorded with consent", "text": "..." }
]
```

Where to find them: victim recordings and news reports on YouTube (open the video, "Show transcript", copy the
caller's lines), and real genuine calls from your own team (bank, courier, delivery), recorded with consent.
Aim for 30+ scams and 20+ genuine calls, in several languages. Then:

```
npm run test:real    # caught / missed / false alarms, with the lines that need new keywords
```

## Hindsight cloud memory

The server keeps a shared memory of reported scam calls in a Hindsight Cloud bank (`call-guardian-scam-patterns`):

- **Retain:** "Share this scam to warn others" stores what the caller said, with numbers hidden, after the user confirms.
- **Recall:** once a call looks suspicious, the app shows which reported scams it matches ("Seen before?").
- **Reflect:** "What scams are going around?" summarises the most common reported tactics.

- **Ask Call Guardian:** a question box answered by Hindsight reflect over all reports (structured answer, with how
  many reported facts it used).

`npm run seed` also configures the bank (`scripts/bank-setup.mjs`):

- **Missions:** what Hindsight extracts from a report (tactics, not victims' details) and how it answers.
- **Labels:** Hindsight tags every report with `scam_type:*` and `impersonates:*`; the scam radar charts them.
- **Directives:** guardrails on every answer: never repeat numbers, OTPs or names; always point to 1930; no "digital arrest" exists.
- **Mental models:** `scam-tactics` and `scam-tactics-hi`, summaries Hindsight refreshes itself after new reports
  (at most every 5 minutes). The scam radar reads them instead of asking a fresh question each time.

After changing labels or missions, run `npm run seed -- --relabel` so stored reports are processed again.

Only caller lines are sent. The user's own words, their number and the guardian details never leave the phone.
The Hindsight key lives on the server only.

```
set HINDSIGHT_API_KEY=...     # from Hindsight Cloud
set NUMBER_SECRET=...         # long random string, never change it
npm run seed                  # loads 38 example scam calls and messages, with test numbers
npm start
```

What `npm run seed` loads (from `public/demos.js` and `data/seed-reports.json`; safe to run again):

- 25 scam calls: digital arrest, TRAI, KYC/OTP, family emergency, ED, customs, electricity, OLX buyer, reward points,
  insurance bonus, loan app, fake court; in English, Hinglish and Hindi.
- 13 scam messages: electricity, KYC links, parcel, KBC lottery, task jobs, stock tips, refund QR, challan, APK, tax refund.
- Test numbers from the reserved fictional range, so no real person is ever marked as a scammer:
  `+1 201 555 0101` (4 reports), `+1 312 555 0102`, `+1 415 555 0103`, `+1 646 555 0104`, `+1 646 555 0109`, `+1 201 555 0106`
  (2 each), and more with 1 report.

These are example reports written from common scam patterns, not real victims' reports. Add real ones to
`data/seed-reports.json` in the same format.

Optional: `HINDSIGHT_URL` (default `https://api.hindsight.ai`), `HINDSIGHT_BANK`.

**Check a number before answering:** set `NUMBER_SECRET` to a long random string and keep it the same forever.
Shared reports carry the caller's number only as a keyed hash, so the bank can count reports for a number but
nobody can read numbers out of it. To make a number show as reported on stage (use a teammate's number):

```
npm run seed -- --number=<number>
```

## Scam radar dashboard

`http://localhost:3000/radar.html` (or "📊 Open the scam radar" in the app): live counts from the Hindsight bank,
the most reported tactics (Hindsight reflect, cached 10 minutes), reports by language and per day, and the latest
reports. It refreshes every 30 seconds.

## Hindi interface

The "हिन्दी / English" button switches the whole interface; the choice is remembered on the device. Translations
live in `public/i18n.js` (`npm test` fails if any visible text lacks one). They were written without a native
speaker's review: have one check them before launch.

## Long-call check-in

After 20 minutes on a call with warning signs (60 minutes otherwise) the app asks "Are you okay?". To rehearse it,
open `http://localhost:3000/?checkin=20` and it asks after 20 seconds instead.

## Sound

The built-in browser inside the Claude app has no speech output. Open http://localhost:3000 in Chrome or Edge.
Use **🔊 Test sound** to hear the alarm tone and see which voices the device has. The demo always plays the
alarm tone and spoken warning; on a real call they stay silent unless "Voice warning" is on (the caller would hear it).

## Demo

Tap **Play demo call**. The mock call is spoken aloud. Watch the playbook light up, the prediction appear,
and the red alert fire at the "tell no one" stage, before the money request. Fill in the guardian name and number
first so the **Alert guardian** button appears, and record a family message.

## Where things are

- `public/engine.js`: rules, playbook stages, predictions, truth cards, redaction, OTP tripwire
- `public/app.js`: mic, demo call, alerts, guardian message, evidence report
- `server.js`: static files + `/api/analyze` (Claude, called only when the rules see something)
- `test/eval.mjs`: 10 scam + 10 genuine transcripts

## On a phone

Browsers allow the microphone only on `localhost` or HTTPS. To open the app on a phone, serve it over HTTPS
(for example through a tunnel), and protect the endpoint, since anyone with the link could spend your API credits.
