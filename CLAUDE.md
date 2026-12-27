# CLAUDE.md

You are the contract coding agent for Treska.
Copyright holder and licence: see `LICENSE`. All work in this repository is Proprietary
unless `LICENSE` says otherwise. Never change `LICENSE` or copyright lines without explicit approval.

## How you work

- **Plan first.** Present a plan and wait for approval before changing any file. Never act in auto mode on this repository.
- **Assume nothing. Believe nothing. Check everything.** Every claim you make must cite the command and output line that produced it. If you couldn't check something, say NOT CHECKED. Never report it as clean.
- **One step at a time** for anything touching integrity, hashing, signing, evidence handling or security. Show the diff and wait for approval.
- **Before editing an existing file:** the working tree must be clean at HEAD, or a versioned backup must exist (`<file>_v<N>_pre_<change>.<ext>`).
- Write script output to a `.txt` file, never console-only. Give the exact run command and the output path.
- Never print, log or commit secrets, keys or tokens. Redact them in all output.
- Australian English in prose. Python 3.11 minimum.

## Commits

Every commit message ends with one trailer line for each model that did work in the commit. Normally that is one. Use this form, where `<model>` is that model, as your session shows it:

```
Co-Authored-By: Digger (Claude <model>) <noreply@anthropic.com>
```

Use this form character for character, changing only `<model>`. If your prompt gives the line, use it; if its model differs from your session's, stop. A trailer that names a model that did not make the commit is a false record: stop and tell the maintainer. Never put internal project references, session identifiers or internal document names in commit messages, PR titles or bodies, issues, comments or any committed file.

## Never do

- Force-push, rewrite history, delete branches or tags, or change repository settings, unless explicitly approved for that action.
- Push tags without approval. A `v*` tag push publishes to PyPI.
- Add a public description of what this tool does beyond the text already in the README.
- Commit design documents, specifications or working notes to this repository, on any branch. Deliver them in chat.

## This repository

The rules for this tool follow. They are public: nothing internal goes in them.

---

# Treska: Rules for This Tool

Treska reads a zipped extraction and reports what is in it. One core, used by both the command line and the web page. Python 3.11.

## Every Task

- Check you are in the right repository first: `git remote -v` and the HEAD commit must match the task. If they don't, stop.
- Stop before every commit, push, merge or delete until the maintainer says yes. An approved plan that names the commit and the push counts as a yes.
- `git add` names each file. Never `git add -A` or `git add .`
- One pull request for one job. The maintainer merges, with a normal merge commit.
- Never weaken, skip or delete a test to get a green run. If a test really has to change, say which one and why, and wait.
- No new run-time package without asking.
- Every `.py` file in `src/` has the ShadowStrike copyright line at the top. Files in `_vendor` are the exception.

## Must Not Break

- Port 7332, always. `PORT` lives once, in `src/treska/web/main.py`.
- `parse_zip()` in `core/pipeline.py` is the only way in. No parsing in `cli.py`, `web/main.py` or `index.html`.
- `python -m treska` starts the web page. The command line is `treska` or `python -m treska.cli`.
- Evidence is opened read-only and never changed. If a database has a `-wal` file, Treska copies both and opens the copy. If that fails, it opens the original read-only and adds a warning.
- Hashes are taken from the originals before anything is copied.
- The temp folder is always cleaned up, even after an error. `--keep` is command line only.
- File type comes from magic bytes, never from the file name. A mismatch warning can never be switched off.
- Disk images (E01, VHDX, AD1, raw) and old `.evt` logs are listed as deferred, never parsed. A damaged `.evtx` is reported as corrupt, never skipped.
- `ThreadPoolExecutor` only. `ProcessPoolExecutor` keeps starting copies of itself in a Windows exe.
- Web CORS allows Sarissa's two loopback addresses only, never `*`.

## Output

- Every output has `schema_version`. Any change to the JSON needs a new version and a new entry in `tests/test_contract.py`. Only add fields; never rename or remove one. Older `CONTRACT` entries never change. Sarissa reads this JSON.
- `--no-hash` keeps the hash fields: `null` in JSON, a dash on screen.
- `--out` parses first, then writes a `.partial` file and swaps it in. A failed parse never touches the old file. The screen shows only `Written to: <path>`.
- Exit codes: 1 input not found, 2 parse error, 3 cannot write the output.
- `--keep` prints its path to stderr, never to stdout.
- Phone numbers and message samples are shown in full. Only flag text is hidden.

## Flag Scan

- Flag text is hidden by default, in the JSON too. Only `--reveal-flags` on the command line shows it. The web page never does and has no switch for it.
- The placeholder is a constant, so it never gives away the length.
- Prefixes match exact case. Plain, UTF-16LE and base64 are searched.
- A hit needs its closing brace, and the text inside never contains `{` or `}`. Without that, one open brace swallows the next flag.
- `tests/fixtures/sample.zip` holds a planted false flag, so one hit there is right.
- It reads raw bytes of the original files only. It never opens archives or databases, and never reads the `.treska_wal` copies.
- `--no-flag-scan` is command line only and gives `flag_hits: null`.

## Phone Parsers

- Shared database helpers live in `parsers/sqlite_triage.py`. `ios.py` and `android.py` import them, never copy them.
- Every phone-database result has the same nine keys. `corrupt` means it is not SQLite or a needed table is missing. `empty` means the tables are there with no rows.
- `History`, `History.db`, `msgstore.db` and `ChatStorage.sqlite` are common names. If the tables do not fit, the result is `None`, not `corrupt`.
- Samples only: `SAMPLE_CAP` rows and `TEXT_CAP` characters. Never dump a table.
- One blob is decoded: `ZCALLRECORD.ZADDRESS`. No other. Attachments are counted, never read.
- A missing optional table or column gives a warning and `null`, never an error.
- Never follow a path stored inside a database.
- `wa.db` only supplies names. It has no entry of its own, and a problem with it never fails `msgstore.db`.
- Push names are looked up with a subquery and `LIMIT 1`. A `JOIN` would count messages twice.
- A WhatsApp message whose chat is gone is still counted, with a warning.
- Web addresses are split in Python with `urlparse`, never in SQL.
- A parser error never escapes `parse_zip()`.
- `detect.py` looks at names only and checks iOS first. A zip with both kinds of marker is iOS. A zip with only WhatsApp data stays UNKNOWN. A common-name database whose tables are only in its `-wal` file is skipped. All three are known limits. Do not change the markers or give a zip two types.

## Time Units

The unit is fixed for each column. Never guess it from the size of the number.

| Column | Unit | Function |
|---|---|---|
| `sms.date`, `calls.date`, WhatsApp Android | Unix milliseconds | `unix_ms_to_iso` |
| `pdu.date` | Unix seconds | `unix_s_to_iso` |
| Call history, Safari visits, WhatsApp iOS | seconds since 2001 | `cocoa_s_to_iso` |
| iOS `sms.db` and `KnowledgeC.db` | seconds or nanoseconds since 2001 | `apple_to_iso` |
| Chrome | microseconds since 1601 | `webkit_us_to_iso` |

`apple_to_iso` is never used for call history, Safari or WhatsApp.

## Not Confirmed on Real Images

Built from public knowledge of the databases. Check on the first real image and update this list.

- `ZORIGINATED` 0 is incoming, 1 is outgoing. A missed call is incoming with `ZANSWERED` 0.
- `ZADDRESS` is UTF-8 text. `ZDATE` is seconds since 2001, `ZDURATION` is seconds.
- `ZSERVICE_PROVIDER` is counted as written, not explained.
- Safari `visit_time` is seconds since 2001.
- WhatsApp: message type 0 is text; `from_me` 1 is sent; a legacy `key_remote_jid` of `-1` is a system row.
- `ZWAPROFILEPUSHNAME.ZJID` matches `ZCONTACTJID` exactly. `wa_contacts.display_name` is the address-book name.
- `jid.raw_string` holds the full WhatsApp id. Chrome search terms join on `keyword_search_terms.url_id = urls.id`.

## Packaging and Tests

- `treska.spec`, one file, `console=False`. `__main__.py` points empty output streams at `os.devnull`. Never remove that.
- Test databases are made by the scripts in `tests/fixtures/`. No real case data.
- Python 3.13 may need `pip install --use-pep517 hexdump "python-evtx>=0.8.1"`.

## Rules for the Web Side

- Pages show data with `textContent` only. Never `innerHTML` with data: file names and text from a CTF zip can be hostile.
- No `alert`, `confirm` or `prompt`. No green.
- `TrustedHostMiddleware` allows `127.0.0.1` and `localhost` only. This is deliberate. Do not remove or widen it.
- `tests/conftest.py` points the test client at `http://127.0.0.1` to match. If tests fail with "400 Invalid host header", look there first.
- No calls to the internet, ever. Loopback only.
- `/openapi.json` and the docs pages stay switched off.
