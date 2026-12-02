# Changelog

## 0.13.30 — 2026-12-02

### Fixed

- **Sourcing a file of secrets no longer prints its values.** A credentials
  note kept as `.env.claudflare` had the label on one line and the value on
  the next. `set -a; . .env.claudflare; set +a` ran each such line as a
  command, and bash printed the line in its error:
  `.env.claudflare: line 8: <key>: command not found`. Two R2 keys went into
  a transcript that way. `secrets-guard` already denied `cat`, `sed` and `cut`
  on the file, but allowed the source.
  - `secrets-guard` now denies `.` or `source` of a credential store unless
    `2>/dev/null` stands on the same command. A shell startup file
    (`.bashrc`, `.zshrc`, `.profile` and the like) is exempt: it is shell by
    definition. Reading one is still denied.
  - `secrets-redact` masks a long token in the shell's own error:
    `line N: X: command not found` (bash), `N: X: not found` (dash),
    `:N: command not found: X` (zsh). Plain hex counts here: in this message
    it is a line of a file, not a hash.
  - `secrets-redact` masks a value alone on the line after its label, with
    blank lines allowed between: `Access Key ID`, `Secret Access Key`,
    `API Token:`. On the note that leaked it now masks 3 values, where it
    masked 1. An account ID and an endpoint URL stay readable.

  Checked against the installed version over 1.37 million lines of code,
  notes and logs on this machine: no new masks. Both ports.

## 0.13.29 — 2026-11-27

### Fixed

- **A PostgreSQL password is masked, and a file of it cannot be attached with
  `@` (F678).** PostgreSQL writes `CREATE ROLE … WITH LOGIN PASSWORD '…'` and
  `ALTER USER … PASSWORD '…'`: the word, a space and a single-quoted string.
  The redactor read that as a bare word and skipped it. So `secrets-guard`
  let a prompt with `@<file>` through, and the client put the password into
  the transcript. A Read of the same file was not masked either.

  The fix covers the ways a label meets its value, not one spelling:
  - **after a space**, the value of any label counts when it is in single
    quotes, or when it looks generated: lower case, upper case and a digit,
    no space. `PASSWORD '…'`, `SECRET '…'`, `PASSWORD "Xy7…"` and
    `requirepass Xy7…` are masked. `pass "a case name"`, `pass NAME=off`,
    `two-pass 'compiler run'`, one lower-case word in quotes and an awk
    program in quotes stay readable.
  - **labels** `passw`, `pwd` and `пароль` are added; `pw` is not, because
    two letters sit inside too many words.
  - **separators** `=>` and `:=` are added, and a label may close a single
    quote before its separator, as in `'password' => '…'`.
  - **SQL** `IDENTIFIED WITH <plugin> BY` is added.
  - **names** are kept wherever a value is judged: a placeholder
    `{db_password}`, a flag `--dry-run`, a private function `_read_token`, a
    setting `key=True`.

  Checked on 44 variants in both ports, and against the installed version
  over 1.1 million lines of code and notes on this machine. Before the names
  were added, 9 new masks appeared there; after, none. Still not covered:
  `pw`, Redis `AUTH <value>`, `SET PASSWORD FOR … = '…'`, `E'…'`, `$$…$$`,
  backquotes, `''` inside a value, and a value shorter than 8 characters.
  Both ports.

## 0.13.28 — 2026-11-04

### Fixed

- **A nested call alone on its line is not masked (F526).** Kotlin tests write
  `runAt(mon(10))` with no `;`, and the line has upper case, lower case and
  digits. The bare-line rule masked 37 such lines in one test file, and
  `secrets-guard` refused to print the file. A call whose one argument is a
  call now stays, qualified or not, with or without `;`. A generated value in
  a single pair of parentheses is still masked. Both ports.

## 0.13.27 — 2026-10-30

### Fixed

- **A keyboard shortcut is not masked (F474).** A sentence in a note wrapped
  so that `Alt+Shift+F9.` stood alone on its line. It has upper case, lower
  case and a digit, so the bare-line rule masked it. A shortcut now stays:
  modifiers `Ctrl`, `Alt`, `Shift`, `Win`, `Cmd`, `Meta`, `Super` or `Option`
  joined by `+`, then a letter, a digit, `F1`–`F99` or a key name, with an
  optional `.`, `,`, `;` or `:` after it. A generated value after a modifier
  is still masked. Both ports.

## 0.13.26 — 2026-10-27

### Fixed

- **The installer no longer lists the Opencode plugin in `plugin`.** Opencode
  2.x refuses a file path there and logs `configured plugin path must be a
  directory` on every start. It loads every top-level file of `plugins/` on
  its own, so `secrets-guard.ts` ran either way. The installer now removes the
  `./plugins/secrets-guard.ts` entry an older install wrote and leaves other
  entries alone. Checked on 2.2.0: after the entry was removed, the log shows
  `loading plugin id=…/plugins/secrets-guard.ts` and no warning. Both ports.

## 0.13.25 — 2026-10-16

### Fixed

- **An Opencode id is not masked (F352).** `opencode session list | cut -f1`
  prints an id such as `ses_ebbc51835ffe60nLNqsTnEjwLA` alone on its line. It
  has upper case, lower case and digits, so the bare-line rule masked it. An id
  now stays when it is one of the prefixes seen in the Opencode log (`ses`,
  `msg`, `evt`, `per`, `que`, `tool`), then `_`, 12 hex digits and 14
  base62 characters. Both ports.

## 0.13.24 — 2026-10-16

### Fixed

- **The Opencode plugin masks `read` and `grep` output, not only the shell
  (F348).** The Claude Code hook covers `Bash|Read|Grep`, the Opencode plugin
  only `shell`/`bash`. On 2.0.30 a model asked about a file outside the project
  read it with `read`, and the value reached it whole. The plugin now covers
  the same three tools in both 1.x and 2.x.

## 0.13.23 — 2026-10-16

### Fixed

- **The Opencode plugins load in Opencode 2.x.** The 2.x loader accepts only a
  default export with `setup()`. With the old `export const X: Plugin` alone it
  fails with `Plugin must export a default definition`, so `secrets-guard.ts`
  and `secrets-redact.ts` were dead there. Both now export a default object
  with `setup()` for 2.x and keep `server()` for 1.x. In 2.x the shell tool is
  `shell` and `read` takes `path`. The plugins check both these names and the
  1.x names.
- **A file attached with `@` is masked in Opencode 2.x (F344).** 2.x reads the
  attachment in the server, so no tool hook sees it, and the `prompt` hook runs
  before the file is read. The plugin now masks the attachment in the session
  `context`, `compaction` and `generate` hooks, in the messages sent to the
  model. A part with `metadata.attachment` is masked whole. In a
  `<file name="…">…</file>` block inside the user's text, as
  `opencode run -f` sends it, only the block content is masked. Checked on
  2.0.30 with the request body captured before it was sent. The `@` path of
  the TUI was not checked.
- **The test that the Opencode plugin delegates to the CLI accepts the 2.x
  form (F347).** It looked for `secrets-redact --filter` and failed on
  `spawn(bin, ["--filter"])`.

## 0.13.22 — 2026-10-14

### Fixed

- **A Claude Code project directory is not masked (F325).** A `tokens:`
  heading opens a credential block, because labels match in the plural too.
  Under it, the list item `- -home-repos-env2hell` was masked as a secret. A
  lower-case slug — the path with `/` and `.` turned into `-` — now stays. A
  slug with upper case, such as `-tmp-tmp-3EiVqyatod`, still gets masked
  there: it has the shape of a base64url token that starts with a hyphen.
  Both ports.

## 0.13.21 — 2026-10-12

### Fixed

- **A PGP public key is not masked (F286).** The armor lines of a public key
  are base64 with upper case, lower case and digits, so a line without a `/`
  was masked as a password. An apt source in deb822 form, with the key inline
  after `Signed-By:`, came back with 24 lines masked and a demand to rotate a
  key that is published. Inside a `BEGIN PGP PUBLIC KEY BLOCK` armor lines are
  now exempt from the bare-line rule: the header may end a line, and a line
  may be indented or carry a `cat -n` prefix. The block ends at its footer or
  at the first line that is not armor, and provider shapes such as `AKIA…` are
  still masked inside it. A private key block is unchanged. Both ports; six
  new cases.

## 0.13.20 — 2026-10-11

### Fixed

- **A GitHub advisory id is not masked (F256).** `GHSA-c9hw-wf7x-jp9j` has
  upper-case letters, lower-case letters and digits, so a line holding only that
  id was masked as a password. `jq -r '.[].id'` prints ids that way. An id of
  `GHSA` and three groups of four from the advisory alphabet
  `23456789cfghjmpqrvwx` now stays. A value outside that alphabet is still
  masked. Both ports.

## 0.13.19 — 2026-10-10

### Fixed

- **A line of code is not a password.** The rule for a value alone on its line
  masked `connection.setConnectTimeout(5000);`: one token with lower case,
  upper case and a digit. A security guide lost two lines of its example, and
  the guard refused to print it (F241). A qualified call (`obj.method(…)`,
  with or without `;`) and any call ending in `;` now stay readable; a
  password with parentheses in the middle is still masked. Same rule in
  `secrets-redact.ps1`; three new cases.

## 0.13.18 — 2026-10-10

### Security

- **Spring key names and a bare `key:` are masked.** A security review read a
  Spring `application.yaml` through `secrets-redact --filter`, and eight values
  came through: `awsSecretKey`, `secretStripeKey` and `secret-key` were not
  labels, because the label had to end where the name ended, and a 40-digit hex
  value under `key:` had no label at all (F228, F220). A label with a `key`
  tail is now the same label. A key named `key`, or ending in it, masks its
  value when the value reads as generated: 32 or more hex digits, or 20 or
  more characters with lower case, upper case and a digit and no dot or space —
  a Kubernetes `key: app.kubernetes.io/name` stays readable. On that file the
  masked lines went from 12 to 20, exactly the eight; over 1019 ordinary
  YAML, JSON, Markdown and Terraform files the only new masks were two example
  secrets. Same rules in `secrets-redact.ps1`; nine new cases.

## 0.13.17 — 2026-10-10

### Tests

- **`tests/run_all.sh` runs every suite and prints one summary.** As many
  suites at once as there are CPUs, the longest first; exit 1 if any suite
  does not report `failed 0`. Thirteen suites one after another took about
  16 minutes of process time; the run takes about two minutes on four CPUs.
  All thirteen at once made the guard's own 10-second size cases time out
  under the PowerShell port, so the limit is part of the tool.
- **`ONLY=<regex>`** runs only the matching cases of the guard and redactor
  tables, for use while editing a rule.
- **No `python3` start per case.** `tests/json.sh` builds the hook payload in
  the shell, with `jq` for the rare control character; about 800 starts of
  50 ms each are gone from the guard suites.
- **`test_parity_guard.sh` runs the POSIX guard over its corpus in four
  pieces at once**: 116 s alone before, 35 s now.

## 0.13.16 — 2026-10-10

### Fixed

- **A UUID far from a label is an id, not a credential.** The fallback rule
  of 0.13.11 masked a quoted 16-64 character literal anywhere on a line that
  mentioned a label, so `{"session": "<uuid>", "text": "the token is
  checked"}` lost its session id, and secrets-guard refused to print the
  findings ledger (F215). A canonical lower-case UUID is now left alone by
  that rule. Right after a label (`token: <uuid>`, `"apiKey": "<uuid>"`) it
  is still masked: some API keys are UUIDs. Same rule in
  `secrets-redact.ps1`; five new cases.
- **`secrets-redact.ps1` no longer takes minutes on a long line.** The
  lookbehind of the `--flag` branch in the label pattern ran at every
  position and scanned back to the start of the line; the credential-block
  pattern backtracks through every position of its leading run, so the time
  grew with the square of the line length — 12 s at 20 KB, a 200 KB line
  never finished, and `tests/test_redact.sh --pwsh` hung on it (F219). The
  lookbehind now runs only where a dash stands: 53 ms at 20 KB, 2 s for the
  whole 200 KB hook call.

## 0.13.15 — 2026-10-10

### Fixed

- **A search for the idiom is not a dump.** `rg -n 'environ|%ENV' tests/`
  read nothing and was denied, because the idiom rule matched the search
  pattern. A sub-command that is `rg`, `grep`, `egrep`, `fgrep`, `ag`, `ack`
  or `git grep` now passes, unless it can run code itself: `$(…)`, a
  backtick, `<(…)`, `rg --pre`, `git grep -O` or `--open-files-in-pager`.
  A pipeline into `python3 -c` is still checked as its own sub-command. Same
  rule in `secrets-guard.ps1`; seven new cases.
- **`-c` has to belong to a shell.** `echo -c set` was denied as a dump,
  because any `-c` or `-e` followed by a dump word counted (F210). It now
  counts only after `sh`, `bash`, `zsh`, `dash`, `ksh`, `mksh`, `ash`,
  `fish`, `busybox`, `su` or `script`, with other flags allowed in between.

### Security

- **`bash -lc env` is denied.** Joined flags did not count: `-lc` holds no
  `-c`, so a login shell running `env` passed. The flag may now carry other
  letters before the `c`. Same rule in `secrets-guard.ps1`; seven new cases
  for this and the entry above.

## 0.13.14 — 2026-10-10

### Fixed

- **Reading one environment variable in Python or Node is not a dump.** The
  interpreter idiom rule denied any sub-command that contained
  `os.environ` or `process.env`, so a `printf` that wrote
  `G = os.environ["G"]` into a file was refused as "bare env" (F208). One
  read — `os.environ[…]`, `os.environ.get(…)`, `process.env.NAME`,
  `process.env[…]` — is now taken out before the idiom is tested, the same
  way `ENVIRON["HOME"]` already passed for awk. `print(os.environ)`,
  `os.environ.items()`, `Object.keys(process.env)` stay denied. Same rule in
  `secrets-guard.ps1`; seven new cases.

## 0.13.13 — 2026-10-09

### Fixed

- **A constant whose value is its own name is not a secret.**
  `public const string PdfLinkToken = "PdfLinkToken";` names an
  authentication scheme or a claim. Its name ends in a label and its quoted
  value clears the floor of 8, so the guard refused Codex a whole source file
  over two such lines (F201). A quoted value equal to the identifier the label
  ends is now kept. Same rule in `secrets-redact.ps1`; two new cases.

## 0.13.12 — 2026-10-09

### Security

- **The fallback rule of 0.13.11 covers what the next run printed.** A second
  Codex review of the same repository put four more fallback keys into its
  transcript (F198):
  - a C# verbatim or interpolated string, `: @"…"` or `: $"…"` — the `@`
    stood between the value position and the quote;
  - a 32-character key of lower case and digits — from 16 characters a letter
    and a digit are now enough; shorter values still need all three classes;
  - `subscriptionkey`, and its misspelling `subcriptionkey`, are labels now.
  `ClientId` fallbacks stay readable: an OAuth client id is not a secret.
  Three new cases in `tests/test_redact.sh`.

## 0.13.11 — 2026-10-09

### Security

- **A fallback literal far from its label is masked.** Code names a secret in
  its configuration key and keeps a hard-coded fallback at the end of the
  expression: `cfg["ConvertApiSecret"] != null ? cfg["ConvertApiSecret"] :
  "<16 characters>"`. The label rule wants the value right after the label, so
  a Codex review printed a real key from such a line into its transcript
  (F198). Now, on a line that carries a label, a quoted literal in a value
  position — after `:`, `=`, `??` or `return` — is masked when it has 12–64
  token characters with lower case, upper case and a digit. A key name in
  `cfg["…"]` or `Get("…")` stays readable. Same rule in `secrets-redact.ps1`;
  five new cases in `tests/test_redact.sh`.

## 0.13.10 — 2026-10-09

### Fixed

- **A dash inside a word is not a flag.** A label after a dash takes a value
  separated by a space only, as `--pass X` and `-token X` do. The dash in
  `two-pass`, `one-token` or `x-secret` matched that rule too, so the next word
  of prose was masked. A skill digest saying "via two-pass …" was masked this
  way, and `secrets-guard` then refused to let Codex read the file (F188).
  Now a flag is a word that begins with a dash: `--db-pass X` is still masked.
  Same rule in `secrets-redact.ps1`; three new cases in `tests/test_redact.sh`.

## 0.13.9 — 2026-10-09

### Fixed

- **A placeholder in angle brackets is not masked.** A quoted value after a
  label is masked when it has 8 characters or more, so
  `bearerToken="<22-char literal>"` in a review report came back as
  `bearerToken="<REDACTED:17>"`. A value in angle brackets now stays when it
  holds words with a space, or one lower-case or one upper-case word joined by
  `-` or `_`: `<your-password>`, `<YOUR_API_KEY>`. A generated value in
  brackets has no space and mixes case or digits, so it is still masked. Both
  ports.

## 0.13.8 — 2026-10-09

### Fixed

- **`--warn-only` reads `originalFile` again.** The mode dropped that field on
  the claim that the transcript stores it empty beside
  `contentNotInModelContext`. On a Claude Code 2.1.294 transcript the claim is
  false: a `Write` over an existing file keeps the old file in full in 5 of 8
  records, and an `Edit` keeps it in full in 85 of 138, 59 of them with the
  flag set. A credential in the old file sat in the transcript on disk and the
  hook stayed silent. The flag does not predict an empty field, so it is not
  used as a gate. Both ports.
- **The `--warn-only` warning says where the text came from.** When the
  credential-shaped text sits only in the previous content of the file
  (`originalFile`, `structuredPatch`), the message now says that Claude Code
  keeps that content in the transcript on disk and that the model context did
  not receive it, and asks for rotation only if the value is real. The hit
  count stays. A hit in text the call carried keeps the old wording. Both
  ports.
- **A bare PEM header is not a credential.** A documentation example such as
  `private_key = "-----BEGIN"` held no key material and drew a warning. A
  value that is only a PEM header without `KEY` in it counts as a name now.
  A header with key text after it, a full `PRIVATE KEY` header and short
  password literals such as `password = "..."` are still masked. Both ports.

### Tests

- **Tests pin the `helm list` chart column.** A report said a chart name with
  its version, `victoria-metrics-agent-0.30.0`, came back as `<REDACTED:29>`.
  It does not reproduce: 0.13.1 already keeps that shape as a name, and the
  installed copy keeps it too. The report most likely came from a copy older
  than 0.13.1. New cases cover the `helm list` rows, a release named `token`
  and `-o json`, and check that a real credential beside a chart column is
  still masked. No change to the redactor.

## 0.13.7 — 2026-10-09

### Fixed

- **The redactor no longer writes into a scratch directory another user
  owns.** Each run keeps the payload in a run directory under
  `$TMPDIR/secrets-redact`, and in a shared `/tmp` any user could create that
  directory first. The redactor then failed to make it private, ignored the
  failure, and made every run directory inside it. Now the redactor uses that
  directory only when it is not a symlink and belongs to the current user.
  Otherwise the run gets a new private directory next to it. With no `TMPDIR`
  set, `$XDG_RUNTIME_DIR` is used before `/tmp` when it belongs to the current
  user. The PowerShell port writes no scratch files and is unchanged.

## 0.13.6 — 2026-10-09

### Fixed

- **The guard denies more ways to print the whole environment.** A review
  found these commands allowed in both ports:
  - `cat /proc/$PPID/environ` and `cat /proc/*/environ`. The `environ` path
    matched only a number, `self` and `thread-self`, and the shell fills the
    component in after the guard has looked. `$PPID` is the assistant itself.
  - `jq -n env`, `jq -n '$ENV'` and an awk loop over `ENVIRON`. Reading one
    variable, as in `jq -n '$ENV.HOME'` or `ENVIRON["HOME"]`, stays allowed.
  - `hexdump` and `hd` on a credential store. They are now readers, like `xxd`.
  - `busybox env`. `busybox` is now a wrapper, like `sudo`.
- **The guard denies `kubectl config view --raw` and `--flatten`.** They
  print `~/.kube/config` with its client keys, and `cat` of that file was
  already denied. A plain `kubectl config view` stays allowed, because
  kubectl omits the keys there itself.
- **A private key in base64 is masked.** kubeconfig keeps its key in
  `client-key-data` as base64 of the whole PEM block, and neither tier
  recognised it. Tier 1 now matches the encoded `PRIVATE KEY` header, in
  `secrets-redact` and `safe-env` and in both ports. `client-key-data` is
  also a label in tier 2. A base64 certificate stays readable.

## 0.13.5 — 2026-10-08

### Fixed

- **A JSON `Authorization` header keeps its scheme word.** In
  `"Authorization": "Bearer ..."` the scheme sits inside the quotes, and the
  quoted-value rule masked it together with the value. The placeholder from
  the public Opencode documentation came out as `"<REDACTED:10>"`, and a real
  token lost the word `Bearer`. Now the scheme stays readable, as it does in
  an unquoted header. The value after it is masked only when it has at least
  8 characters. Fixed in both ports.

## 0.13.4 — 2026-10-08

### Fixed

- **A backup name with its timestamp is no longer masked.**
  `history-SKILL.md.bak.20261001-191831` alone on a line came out as
  `<REDACTED:36>` in `ls` output: it has a lower-case letter, an upper-case
  letter and a digit, and the file-name exception wanted a letter after the
  last dot. A name whose extension is followed by a numeric stamp now stays
  readable, in both ports.

## 0.13.3 — 2026-10-08

### Fixed

- **A password alone on its line is masked, with no label.** A file held one
  password and nothing else. Read, an `@` attachment and `cut -d= -f1` each
  printed it in full, and it reached the transcript. Every rule needed either
  a provider prefix or a label on the same line, and this line had neither.
  A line that is one token is now masked by its shape alone. The token has 8
  to 128 characters and a lower-case letter, an upper-case letter and a digit.
  Besides letters and digits it may hold only `!@#$%^&*()_+=?~.,;:-`. A
  line-number prefix from `cat -n` or `grep -n` is allowed in front. A flag,
  a path, a hash, a date, an assignment, a heading and a file name as
  `grep -n` or `grep -A` prints it stay readable. Over 396711 lines of tool
  output on one machine, the rule masked 71, most of them random tokens. A
  password without one of the three classes is still not caught: that shape
  is every hash and generated id. secrets-guard asks the redactor, so it now
  also refuses `cat` of such a file and its `@` attachment. The rule is
  scrub_bare() in bin/secrets-redact and Edit-Bare in bin/secrets-redact.ps1,
  with a paragraph in docs/patterns.*.md. tests/test_redact.sh has 18 new
  cases, and the parity corpus has 10 new lines.

## 0.13.2 — 2026-10-08

### Fixed

- **Backups are no longer left next to the files they copy.** The installers
  copied each file about to change to `<file>.bak.<timestamp>` in the same
  directory. In `~/.local/bin` that put an old, executable secrets-redact on
  `PATH`. In `~/.config/opencode/plugins/` it left an old plugin where Opencode
  loads plugins from. One machine had 13 such copies. Copies now go to
  `~/.local/state/env2hell-backups`, or `$XDG_STATE_HOME/env2hell-backups`,
  or `%LOCALAPPDATA%\env2hell-backups` on Windows. `ENV2HELL_BACKUP_DIR`
  overrides all three. A copy is named after its path below the home
  directory, with `/` turned into `_`. The three newest copies of each file are
  kept, as the configuration files already were. The directory is mode 700,
  because a copy of settings.json holds its `env` block. The change is in
  install.sh, install.ps1 and lib/patch_config.py, and uninstall.sh names the
  directory it leaves. tests/test_install.sh checks the new place, the mode,
  a changed command and plugin, and the pruning of a command's copies.

## 0.13.1 — 2026-10-08

### Fixed

- **A Helm chart name with its version is not masked.** Under a YAML
  credential key such as `secrets:`, the line `chart:
  victoria-metrics-agent-0.30.0` came back as `chart: <REDACTED:29>`.
  The 0.13.0 block rule sends every child value to the name test. That test
  knew lower-case words joined by hyphens, but not the same words followed by
  a version. A new name shape accepts them, with an optional `v` and suffix:
  `cert-manager-v1.14.4-webhook` is a name too. A value in mixed case stays
  masked, even when it ends in a version. The rule is in
  bin/secrets-redact and bin/secrets-redact.ps1. Three cases in
  tests/test_redact.sh cover a chart under `secrets:`, a versioned name after
  a label and a mixed-case value that must stay masked.

## 0.13.0 — 2026-10-05

### Fixed

- **Values inside a YAML credential block are masked.** In a block such as
  `userpass:`, the label is on the parent line and each value sits under a
  user name, so no line of it carries a label. On 2026-10-05 a Hysteria2
  config.yaml, printed over ssh, put three passwords into a session transcript
  that way. A key that contains a label and holds no value now opens a block.
  Each deeper line is a child, and its value is decided by the tier 2 rules.
  The first line at the parent's indent or shallower closes the block. The rule
  is in bin/secrets-redact and bin/secrets-redact.ps1, with a paragraph in
  docs/patterns.*.md. Five cases in tests/test_redact.sh cover a masked block,
  a list item, a password policy, an endpoint URL and a sibling after the
  block. All values in them are assembled at run time.
- **docs/patterns.*.md describe the short-value rule.** Since 0.9.0 a labelled
  value of 8 to 15 characters is masked when it has a lower-case letter, an
  upper-case letter and a digit, and a quoted value needs only 8 characters.
  The docs still said "16 or more characters". The 34-word sentence beside it
  is now four.

## 0.12.6 — 2026-10-04

### Fixed

- **Both READMEs: the guard inspects "a command line and the path a `Read` is
  about to open"**, not "since 0.10.0 the path" — the version belongs here, not
  in a description of what the guard does now.

## 0.12.5 — 2026-10-04

### Fixed

- **macOS: in `install.sh`, `uninstall.sh` and `release.sh`, paths printed as `~/…` came out as `\~/…` under bash 3.2 — the `/bin/bash`
  macOS still ships — because `${x/#$HOME/\~}` keeps the backslash before bash
  4.3. A `tilde` function replaces it; measured in the `bash:3.2` image.**

## 0.12.4 — 2026-10-04

### Fixed

- **README.md, two places found by a docs-techwriter review:** "If the file will
  not run" is "If the file does not run" (present tense for what the program
  does), and the 63-word sentence about the SQL clause in 0.8.5 is four.

## 0.12.3 — 2026-10-04

### Fixed

- **README.RU.md:** «Read судится по пути», a calque of *is judged by path*
  («судиться» is to go to court), is «для Read решает путь». Found by a
  docs-techwriter review of the Russian READMEs.

## 0.12.2 — 2026-10-04

### Fixed

- **A mask is not masked again.** A line that already carried `<REDACTED:N>`
  — the hook reading its own earlier output, or a tool that masks before
  printing (`ide-history`, the `--sum` digest of ide-sessions) — went through
  tier 2 a second time when the marker sat in quotes after a label, or glued to
  `mysql -p`. The new marker reported the length of the old marker instead of
  the secret (a quoted 8-character mask came back as 12), and the hit made the
  hook tell the model that a secret had been removed from text that held none.
  `is_mask()` in `bin/secrets-redact` and `Test-Mask` in the PowerShell port
  leave a marker as it is; three cases in tests/test_redact.sh, which fail on
  0.12.1.

## 0.12.1 — 2026-10-03

### Fixed

- **The installer says when Codex has not trusted the hooks yet.** Codex runs
  a hook only after the user trusts it in its own UI (the start-up review, or
  `t` in the hooks browser) and records that as a `trusted_hash` under
  `[hooks.state]` in `~/.codex/config.toml`. Until then a freshly wired hook is
  skipped without a word — on 2026-10-03 the new UserPromptSubmit check sat
  installed and inert. `lib/patch_config.py` now reads `[hooks.state]` after
  wiring Codex and prints how many of this tool's hooks are not trusted yet;
  `install.ps1` prints the reminder unconditionally. docs/install.*.md explain
  the trust step and how to check it; two cases in tests/test_install.sh.

## 0.12.0 — 2026-10-03

### Fixed

- **Telegram bot tokens are masked.** A token is the bot id, a colon and 35
  characters starting with `AA`; no tier recognised it. Tier 2 reads a value
  only up to the colon, so even `TELEGRAM_BOT_TOKEN=<token>` left 8-10 digits,
  under the floor of 16, and the whole token went through. On 2026-10-03 one
  reached a session transcript that way. New tier-1 pattern
  `[0-9]{8,10}:AA[A-Za-z0-9_-]{33}` in bin/safe-env, bin/secrets-redact and
  both PowerShell ports; a row in docs/patterns.*.md; three cases in
  tests/test_redact.sh (labelled, inside a Bot API URL, after a wrong label)
  and a row in tests/test_parity_safe_env.sh, both assembled at run time so
  the repository holds no string of the token's shape.
- **A file attached with `@` in a Claude Code prompt is checked.** The client
  reads an attached file itself and puts it in the conversation whole; no tool
  runs, so neither the guard nor the redactor ever saw it, and a Telegram bot
  token reached a transcript that way on 2026-10-03. secrets-guard now also
  answers `UserPromptSubmit`: each `@path` is judged by name against the
  credential stores and by content through `secrets-redact --filter`, and a hit
  blocks the prompt with a reason naming the file, never the value. Both
  implementations; lib/patch_config.py and install.ps1 wire the entry (Claude
  Code and Codex, no matcher) and `--remove` takes it out. Codex has the same
  event and block contract. Opencode, which reads the attachment itself and
  fires no tool hook, gets it masked instead: the redactor plugin answers
  `chat.message` and rewrites the synthetic parts before the message is stored
  or sent. Nine cases in tests/test_guard.sh (POSIX and `--pwsh`), three in
  tests/test_install.sh; checked end to end with `claude -p`.

## 0.11.2 — 2026-10-01

### Fixed

- **Codex now reads the rule.** The installer copied it to
  `~/.codex/memories/secrets-hygiene.md`, but Codex loads a memory file only
  when `~/.codex/AGENTS.md` names it in an `@` line, and nothing wrote that
  line. On the author's machine a second installer — a config canon that also
  shipped the rule — had added it, which hid the gap; anywhere else the Codex
  copy of the rule was never read. `lib/patch_config.py` (`--with-rule`, which
  install.sh passes by default) and `install.ps1` now append the line once,
  matched by file name, and `--remove` drops only that line. Seven cases in
  tests/test_install.sh, one of them through install.ps1.

## 0.11.1 — 2026-10-01

### Fixed

- **A bare label followed only by a space is no longer read as an
  assignment.** `ok  pass  NAME=off` and `expect pass "case name"` — the status
  word of a test report — masked every case name of a pass/fail suite, and the
  hook told the model to rotate values that were variable names. A space now
  separates a value only after a flag (`--pass X`, `-token X`) or in SQL
  (`IDENTIFIED BY`); a bare word needs `=` or `:`. The label alone is skipped,
  so a labelled value later on the same line is still masked. Both ports; five
  cases in tests/test_redact.sh.

## 0.11.0 — 2026-09-30

### Added

- **Pass 0: a shell program in quotes is checked as a command of its own.** The
  quoted argument of `bash -c`, `sh -c`, `zsh -c`, `eval`, `rtk run` and
  `rtk proxy` is shell, and every other pass works on quote-stripped text or
  one sub-command at a time — so `bash -c 'cat ~/.bashrc'` passed while
  `cat ~/.bashrc` was denied. The argument is now handed back to the guard,
  which gives it every pass and denies nothing it would allow on its own:
  `bash -c "echo env"` and `sh -c "set -e; make"` still work. Only a wrapper
  that starts a sub-command counts, so a commit message quoting one is not a
  read; nesting stops at three levels. The PowerShell port recurses in-process,
  the way tests/pwsh_serve.ps1 calls it, so there is no second pwsh startup.

### Fixed

- **A jq program behind a pipe is no longer read as a path.** The first quoted
  argument of a grep-like command is its pattern and is dropped before the
  path check — but "right after the command name and flags" was counted from
  the start of the whole line. In `curl -s URL | jq -r '.key // empty'` the curl
  arguments came first, the program was kept, and `.key` matched the key-file
  pattern, so every REST call parsed with jq was denied. The count now starts
  at the command's own pipeline stage (`|`, `;`, `&`, `(`), in both ports.
- **`sort`, `uniq`, `cut`, `rev` and `column` no longer have a quoted key path
  dropped.** The same rule applied to every extractor, but only grep, rg, ag,
  ack, sed, awk, jq and yq take a pattern or a program first; for the others
  the first operand is a file, so `sort 'server.key'` and `uniq "$HOME/tls.key"`
  passed. They are denied now.
- **`rtk run` and `rtk proxy` no longer carry a dump past the guard.** Pass A
  stepped over `rtk` as a wrapper and then took `run` for the command, so
  `rtk run printenv` and `rtk proxy printenv` went through; pass D did not know
  the quoted form, so `rtk run 'env'` did too. Both are one wrapper of two words
  now, in the POSIX guard and in the PowerShell port — rtk is the same CLI in
  both.

## 0.10.0 — 2026-09-25

### Added

- **Pass E: a file is looked at before a reader prints it.** For `cat`,
  `head`, `tail`, `less`, `bat`, `nl`, `od` and `sed` without `-i`, every
  argument that names an existing file is run through `secrets-redact --filter`
  first; a line it changes denies the command, and the message names the file
  and the line numbers, never the value. Only the lines the command prints
  count — `head -5`, `tail -n 20`, `tail -n +40`, `sed -n '10,20p'` — so a key on
  line 400 does not block a look at the first five. The grep family is left
  alone: it prints matches, not the file. This is the one place a value in an
  ordinary file can be stopped in Codex, whose hooks cannot replace output.
  Files over `SECRETS_GUARD_SCAN_MAX` bytes (1 MiB) and non-literal paths are
  skipped; no redactor, no pass. Both implementations.
- **The Read tool is judged by its path.** Claude Code's guard hook is wired
  for `Bash|Read`, the Opencode plugin for `bash` and `read`. A Read of a known
  credential store — the list `cat` is judged by: `.env`, private keys,
  `~/.aws/credentials` and the rest — is denied before the file is opened. The
  content is not examined, so a file of test keys stays readable and therefore
  editable. Re-running the installer widens an existing `Bash` entry.

### Fixed

- **`--warn-only` no longer counts an Edit's `originalFile`.** Claude Code hands
  the hook the whole file there and keeps none of it: the transcript stores the
  field empty, beside `contentNotInModelContext`. Measured 2026-09-25: an edit
  of a test file drew "17 credential-shaped values, already in the transcript,
  rotate them" for fixtures the session never received. The edited region —
  `oldString`, `newString`, `structuredPatch` — is still read.

## 0.9.0 — 2026-09-21

### Fixed

- **A short password with a label beside it is masked now.** On 2026-09-21 a
  docker-compose comment came back from a remote host through ssh:

  ```
  # - BasicAuth__Password=<10 characters, mixed case and digits>
  ```

  The value reached the transcript. The hook was installed, wired to `Bash` and
  working — three other values in the same session were masked correctly. What
  decided it was length alone: the floor for an unquoted value was 16, and the
  floor had no exception underneath it. That gap was deliberate and had a test
  pinning it (`password=Tr0ub4dor` was asserted to pass through); it stopped
  being acceptable the moment it cost a real credential.

  A short unquoted value is now decided by composition instead: lower case,
  upper case and a digit together is what a generated credential looks like and
  what prose does not. Measured before shipping — 40 transcripts of this
  machine's own sessions: zero new matches; the transcript of the leak: the
  value, twice. `token: deploy_v2`, `secret: utf8mb4`, `key: main-2026` and
  `password = hello-world` still go through, each missing one of the three
  classes. The price is stated rather than hidden, and pinned by a test:
  `token=Release2026` is a tag name and is now masked.

  Above 16 characters nothing changed, and a quoted value is untouched by this:
  inside quotes the writer has already said where the value ends, so its floor
  stays 8 and its composition is not examined.

### Added

- **A journal: `~/.local/state/env2hell/redact.log`.** One line per
  invocation — time, mode, tool, bytes in, whether anything was masked — and
  never a value. It exists because the leak above could not be diagnosed from
  outside: "the hook never ran", "it ran and matched nothing" and "it ran and
  the host ignored the replacement" all leave the same trace, which is none.
  Half a day of investigation went where one line would have answered in a
  second. Failure is silent and never blocks masking; the file rotates at 1 MB.
  `ENV2HELL_LOG=off` disables it, `ENV2HELL_LOG=<path>` moves it, and both
  implementations write the same format to the same place.
- **Two test cases for the shape the leak actually had**: a value inside a
  multi-line tool result, asserting both that the value is gone and that its
  neighbouring lines survived; and a value in the stdout of another process,
  since a result carrying the output of `ssh`, `docker` or `kubectl` is the
  commonest way another machine's configuration enters a session.

## 0.8.6 — 2026-09-19

### Documentation

- **No references to another repository.** Both READMEs, three comments and the
  0.8.5 section below named a separate project as where the SQL rule came from.
  A reader of this repository cannot check such a claim without leaving it, and
  a link between two projects that release independently goes stale on
  whichever side moves first. The reason each rule exists stays beside the
  rule — for the SQL clause that reason is `bin/safe-env`, in this repository,
  which had the rule while the redactor did not.

## 0.8.5 — 2026-09-19

### Added

- **The SQL spelling of a password — `IDENTIFIED BY '…'` — is masked by the
  redactor.** `safe-env` beside it has carried that rule since the first
  commit, and the redactor never had it: the statement is quoted verbatim in
  runbooks, migrations and every "how do I reset it" answer, which is output a
  tool prints and a hook sees. Label tier, so the value still needs to be
  quoted beside it — the clause named in prose is left alone. Both ports, and
  `tests/test_redact.sh` covers both quote characters.

### Documentation

- **Both READMEs now say that a pattern is not added without a test naming the
  shape**, and that the shapes which must not fire are tested too. The SQL
  clause above is the case that shows why: one implementation of a policy had
  the rule, the other did not, and nothing was going to notice. That is the
  same reason `tools/scan-transcripts` calls `secrets-redact --filter` rather
  than holding patterns of its own.

## 0.8.4 — 2026-09-19

### Documentation

- **A heading in the English README was in Russian.** "Как env2hell
  встраивается в ассистента" sat above the table of hooks and matchers; it now
  reads "How env2hell is wired into an assistant". The 0.6.3 entry below shows
  where it came from: that release renamed the pair, wrote the Russian text
  into both files, and its own changelog line records the English heading as
  having been moved "and its English pair" — the pair that never landed. Both
  files were read after the edit, and the English README now carries no Russian
  outside the link to its own translation.

## 0.8.3 — 2026-09-18

### Fixed

- **A `--path` that does not exist reported a clean machine.** `find` printed
  its error into `/dev/null`, the loop never ran, and the tool exited 0 —
  indistinguishable from "nothing found", which is the one distinction a
  scanner exists to make. A missing path is now exit 2, as the documented
  contract always said.
- **A newline in a filename split the scan.** `find` without `-print0` fed one
  name to the loop as two: the file was skipped, its credentials never
  reported, and the error landed among the findings.
- **Two silent truncations now say so.** Twenty excerpts per file was a cap with
  no mention — the header said 30 findings and printed 20 — and files over
  200 MB were skipped without appearing in any figure. Both are counted and
  named.

### Documentation

- The help text said "every store this machine has"; it scans four transcript
  stores, and now says which.

### Tests

- `tests/test_scan.sh`: 16 → 20 cases.

## 0.8.2 — 2026-09-18

### Fixed

- **A git commit SHA in an environment variable was masked.** 40 hex characters
  is exactly the shape the hex fallback was written for, and `GIT_COMMIT`,
  `CI_COMMIT_SHA` and `GITHUB_SHA` are exported by every CI system. Nothing
  leaked; the reader lost a fact and the line read as if a key had been removed.
- **`SECRET_SERVICE_HOST=vault.internal` was masked**, and so was
  `TOKEN_ENDPOINT=https://auth.example/oauth/token` — the name tier fired
  because the name carries `SECRET` or `TOKEN`, and a hostname is configuration.

  Both exemptions are gated on the name **and** the value: a version-control
  name with hex of a git length, an address-suffixed name with a hostname or a
  URL. `COMMIT_TOKEN` with forty non-hex characters is still masked, and
  `DB_URL` with a password inside it is caught by tier 1 before either
  exemption is reached.

  From `review-2026-09-18-safe-env.md`, items A1 and A2. That review also closed
  all six items of the 2026-09-17 pass.

### Tests

- `tests/test_safe_env.sh`: 21 → 27 cases, and the PowerShell port runs the same
  set.
- The sweep that decides whether a masker is too wide: 28 ordinary variables —
  `PATH`, `LANG`, `JAVA_OPTS`, `KUBE_CONTEXT`, `CI_PIPELINE_ID`,
  `npm_config_registry` and the rest — **0 masked**, against 2 before this
  change.

## 0.8.1 — 2026-09-18

### Fixed

- **A password glued to its flag was not masked.** Tier 2 needs a separator
  between the label and the value — a space, an `=` or a colon — and four client
  idioms have none: `mysql -p<password>` (the form the MySQL client documents),
  `redis-cli -a <password>`, `smbclient -U user%password`, and
  `curl -u user:password` with its `--user` spelling. All four now mask the
  value and keep the flag and the user name readable.

  Each rule fires only next to the command that owns it, because the flag
  letters mean other things elsewhere: `ls -p`, `grep -a`, `sort -u` and
  `mysql -p` with no value are untouched, and there are tests for each.

  From `review-2026-09-18-secrets-redact.md`, items A1 and A2. The same review
  closed all eleven items of the 2026-09-16 pass — the 5.6 s/MB filter now does
  1 MB in 352 ms, and the scratch directory is empty at mode 0700.

### Tests

- `tests/test_redact.sh`: 91 → 102 cases. Six masked idioms, five commands that
  must stay untouched. The PowerShell port runs the same new cases.
- The standing check that matters most for a filter: 1195 lines of real machine
  output — `ls -la /usr/bin`, `git log --oneline`, the full README and CLI
  manual — pass through with **zero** changed lines, before and after this
  change.

## 0.8.0 — 2026-09-18

### Fixed

- **A store read inside `$( … )` was invisible to every pass.**
  `echo "$(cat ~/.env)"` printed the file: the splitter cuts on `;`, `&` and `|`
  outside quotes, so that whole thing is one sub-command, and its reader sits in
  a span that pass B strips before it looks. Each substitution body is now
  checked as a command of its own and then collapsed to `CMDSUB` — the loop pass
  C has used for the credential-name rule since 0.6.0, applied to the store
  rule. `review-2026-09-18-secrets-guard.md`, item A13.

  Ordinary substitutions keep working: `echo "$(date +%F)"`,
  `echo "$(git rev-parse HEAD)"` and `rg "$(cat README.md | head -1)" docs/` are
  allowed, because what they read is not a store.

### Tests

- `tests/test_guard.sh`: 171 → 178. Four denied substitutions, three allowed
  ones. Both implementations report 178.

## 0.7.1 — 2026-09-18

### Fixed

- **`grep -i TOKEN ~/.env` passed, because the guard read `-i` as "in-place".**
  0.7.0 added extracting readers with one exception: an in-place edit is not a
  read. The exception matched `-i` for every reader, and `-i` is `--ignore-case`
  for `grep`, `rg`, `ag` and `ack`, and `--ignore-nonprinting` for `sort` — so
  the commonest spelling of a search disabled the check. The command in this
  repository's own founding story is `env | grep -i api`.

  The exception is per command now: `sed` and `perl` with `-i`/`--in-place`,
  `awk` with `-i inplace`. Everything else keeps `-i` as an ordinary flag.
  Found by a re-audit of the guard the same afternoon 0.7.0 shipped —
  `review-2026-09-18-secrets-guard.md`, item A12.

- **`grep -f "$HOME/.env" list.txt` passed.** The first quoted argument of a
  grep-like command is its search pattern and is skipped when looking for a
  path — but `-f` and `--file` take a *file* of patterns, so after either of
  them the span is a path. Both implementations check it now.

### Added

- **`.envrc` is a credential store.** direnv exports variables the way a shell
  profile does, and the name is specific enough to cost nothing in false
  positives. Denied in the two hooks, the PowerShell port and the Opencode
  rules.

### Tests

- `tests/test_guard.sh`: 159 → 171 cases. Eight denied — the five ignore-case
  spellings, `-f` with a store, and `.envrc` two ways — and four that must stay
  allowed: `sed --in-place`, `awk -i inplace`, `perl -i -pe`, `grep -i` on an
  ordinary file. Both implementations report 171.

## 0.7.0 — 2026-09-18

Behaviour change in all four implementations: the guard denies more than it did.
Both items come from `review-2026-09-18-design-docs.md` and
`review-2026-09-18-patterns-docs.md`.

### Fixed

- **The reader list was pagers only, so `grep` read a store freely.** `cat`,
  `less`, `xxd` and eleven more were denied; `grep . ~/.aws/credentials`,
  `sed -n 1,5p ~/.env`, `awk '{print}' ~/.env`, `sort`, `uniq`, `cut` and `rev`
  printed the file and the guard said nothing. The standing rules on a machine
  like this one tell an assistant to reach for `rg`/`grep` when it needs file
  content, so the one open path was also the recommended one. Seventeen
  extracting readers are denied now, in the two hooks, in the PowerShell port
  and in the Opencode rules.

  Two qualifications keep ordinary work working, and both are tested: an
  in-place edit is not a read (`sed -i`, `sed -i.bak`, `awk -i inplace`), and
  the first quoted argument of a grep-like command is its search pattern, not a
  path — `grep -rn "cat .env" docs/` searches for the words, while
  `grep KEY "$HOME/.env"` is denied, because there the quoted span is a path and
  an unquoted pattern precedes it.

- **A file named `prod.env` was not a store.** Only a bare `.env` was denied,
  while the documented list said `*.env` — and Opencode, whose rules are globs,
  denied it all along. All four implementations now deny a filename ending in
  `.env` when the component before it holds no dot. That condition is what keeps
  `jq -r '.permission.bash.env' opencode.json | head` working: there the
  character before `bash` is a dot, and the token is a config key rather than a
  filename.

### Documentation

- Both pages list the readers in full, in two kinds — pagers and extractors —
  with the two qualifications named.
- `docs/design.*` gained `*.key` and `<name>.env` in the store table, a pointer
  to the third masking tier in `docs/patterns.*`, and one more entry under what
  this does not do: an interpreter reads anything, and closing that would mean
  parsing arbitrary code.
- The `*.env` split between implementations is gone, so both pages describe one
  behaviour again.

### Tests

- `tests/test_guard.sh`: 138 → 159 cases. Ten denied reads through extractors,
  three denied `<name>.env` spellings, and eight that must keep passing —
  including `grep -rn "cat .env" docs/`, `sed -i`, and `cat prod.env.example`.
  Both implementations run the same set: `--pwsh` reports the same 159.

## 0.6.4 — 2026-09-18

### Documentation

- **The store list said `*.env`, and only `.env` is denied.** Every other glob
  on that line is a real glob — `cat server.pem`, `cat deploy.key` and
  `cat cert.p12` are all refused — so the entry read as one. The hooks need a
  boundary to the left of `.env`, which is why `cat prod.env`,
  `cat secrets.env` and `head config/production.env` go through while
  `cat .env`, `cat /srv/app/.env` and `cat .env.local` are refused. Both
  languages now write `.env`, list which spellings are covered, and name the
  reason the boundary exists.
- **And the implementations disagree about it.** `SECRET_FILES` in
  `lib/patch_config.py` carries a real `*.env` glob, so Opencode denies
  `cat prod.env` while both hooks allow it. Measured, not inferred:
  `tests/test_policy.sh` reports it as soon as `prod.env` joins the shared
  list. Written into both versions of the page as an open split, with the
  advice to treat only a file named `.env` as covered until it is resolved.
- **A whole masking tier was undocumented** — the one that decides by the
  *name* of a variable. `HW_SECRET_KEY` and `BUILD_ID` holding the same value
  come back differently, and nothing on the page said why. The name list, the
  whole-component rule and the three exemptions are now a section of their own
  in both languages.
- `ATATT…` ships in both implementations and had no row in the format table.
- "Adding a format" named two files; a rule can belong to four places, and
  which one depends on whether it is a prefix, a shape, a name, or something
  the redactor must not have. Plus the parity table, which is what makes "add
  it to both" enforceable.

### Tests

- `tests/test_policy.sh` pins `~/srv/app/.env` as denied — the spelling that
  proves the boundary rule covers a path, not just a bare filename.

## 0.6.3 — 2026-09-18

### Documentation

- Three headings named the subject the reader had to reconstruct from the
  section above: "How it is wired" → "Как env2hell встраивается в ассистента"
  and its English pair, and "Чем от этого отличается запрет команд" → "Чем
  запрет команд отличается от маскирования" with the English side moved the
  same way. Found by a heading check that reads the table of contents as the
  reader does, with no previous line in view. No anchor pointed at the old
  text.

## 0.6.2 — 2026-09-18

### Documentation

- **Long sentences cut by count, not by ear.** A sentence past thirty words is
  nearly always a list joined by semicolons, and the reader reaches its end
  without its beginning. Both READMEs and both manuals were measured and cut in
  pairs: what the hooks cannot do about a transcript already on disk, why the
  PowerShell half of the suite has to run, why `"env"` inside quotes is not
  recoverable, the `--warn-only` hook on a failed command, and the two
  concurrent Windows installers. Two enumerations became lists — where the
  installer puts the rule file for each assistant, and the three conditions
  under which the redaction hook fails open.
- **Four headings opened with a pronoun** and left the subject to be
  reconstructed from the section above: "Зачем это нужно", "Как этим
  пользоваться", "Как это устроено", "Чем за это приходится платить". They name
  env2hell and the masking now, in both languages; the two README links to the
  renamed design document were updated with them.

### Repository

- The audit reviews produced against `bin/` stay out of the repository, and the
  comment that used to point at one names its reason instead.

## 0.6.1 — 2026-09-17

### Fixed

- **`release.sh check` watches the installed commands without being asked.**
  `ENV2HELL_MIRRORS` was the only source of copies to compare, so an unset
  variable meant the commands `install.sh` actually put on this machine went
  unwatched — and `check` said "none configured", which reads as nothing to
  report rather than as nothing looked at.

  Found the way these things are found: at 0.6.0's release the installed guard
  was one commit behind and did not have the sub-command limit, while the check
  reported everything in agreement. The three shipped commands in
  `${ENV2HELL_BIN_DIR:-$HOME/.local/bin}` are compared now whether or not
  anything is set; `install.sh` derives that directory the same way.
  `ENV2HELL_MIRRORS` keeps its job — copies only the machine knows about, such
  as the rule file as a config canon redistributes it, or a second checkout.

## 0.6.0 — 2026-09-17

Four cold reviews — `bin/secrets-guard`, `bin/safe-env` and a parity pass over
each PowerShell port — and every item they raised. The reviews are kept
alongside the checkout as `review-2026-09-17-*.md` rather than committed; what
follows is what changed for someone who uses this.

The headline is not a pattern. **The guard was failing open**, and it was
measured rather than guessed: past roughly 520 sub-commands it was killed by its
own hook timeout, and a killed `PreToolUse` hook does not deny — the command
runs and nothing anywhere says the check never happened. A command of 1208 bytes
was enough. A heredoc writing a file of 550 lines is the ordinary way to reach
that number.

### Fixed

- **The guard finishes.** Its two shell loops forked `sed` and `grep` once per
  sub-command, about 13 ms each; they are one `awk` program now. Two thousand
  sub-commands went from 26.6 s to 0.48 s, fifty thousand take 8.2 s. The hook
  timeout went from 5 s to 30 s in the same change.

- **And when it cannot finish, it denies.** Failing open is right for an
  unexpected payload and stays; a command too large to check is not that. Past
  50 000 sub-commands the guard refuses with a message naming the count, in
  under a second. The limit is a count rather than a clock, so it answers the
  same on every machine and needs no `timeout` binary.

- **`safe-env` printed the body of a multi-line value.** A private key in an
  environment variable came back as a masked header followed by its own base64,
  and the number in `<REDACTED:31>` was the length of that header rather than of
  the value. Values are read as NUL-separated pairs now, so a value containing a
  newline is one record. The PowerShell port never had this; the fix is copied
  from it.

- **A credential name is a whole component, not a substring.** `PASS` matched
  inside `BYPASS_CACHE`, `PASSENGER_ROOT` and `$passed` — so `printf 'passed %d,
  failed %d\n' "$pass" "$fail"` was denied, which is this project's own test
  harness reporting its results. `DB_PASS` and `PASS_FILE` are still denied;
  `PASSWORD`, `PASSWD` and `PASSPHRASE` say it on their own.

- **`.env.example` and its siblings are readable.** `.env.sample`,
  `.env.template`, `.env.dist` and `.env.defaults` too. They are committed
  precisely because they hold no values, and reading one is the first thing
  anybody does in an unfamiliar repository. `.env.production` is still denied.

- **A heredoc body is data, not a list of commands.** Writing a file whose text
  mentions `env` or `cat .env` was denied, which is how this repository came to
  document a workaround for its own guard. `<<<` is untouched.

- **`sk-` needs a boundary.** Unanchored, it masked
  `ANTHROPIC_MODEL=zai-sk-glm-4-6-turbo-preview` — the one variable the
  documentation uses as its example of a value that prints. The boundary counts
  `-` as part of a word, because a plain word boundary changes nothing here: the
  character before `sk-` in that name is a hyphen.

- **Standard base64 is masked.** `+`, `/` and `=` sit outside the alphabet every
  generic fallback used, and any one of them broke a run long enough to match. A
  32-byte secret in base64 is 44 characters and almost always carries one. A
  path is excluded, because `/` is in that alphabet too.

- **Windows: a newline separates sub-commands.** The port split on `;`, `&` and
  `|` and nothing else, so `ls -la` followed by `env` on the next line printed
  the environment there and was denied everywhere else — and, in the other
  direction, a reader on one line with a secret path on another counted as one
  sub-command, which denied ordinary two-line commands.

### Added

- **Fourteen more credential stores are denied**: `gh/hosts.yml`,
  `.terraformrc`, `credentials.tfrc.json`, the three gcloud files,
  `.cargo/credentials`, `.gem/credentials`, `.m2/settings.xml` and
  `settings-security.xml`, `rclone.conf`, `.vault-token`, `.databrickscfg`,
  `.snowflake/config`, `containers/auth.json`, `helm/registry/config.json` —
  and `*.key`. `gh/hosts.yml` is the sharp one: `gh` keeps a token there in
  plain text.

- **`/proc/self/environ`** and `/proc/thread-self/environ`, which are not
  digits and were not matched.

- **A dump reached through something that runs commands.** `bash -c env`,
  `eval env`, `$(env)` and the environment-dumping idiom of Python, Node, Perl
  and Ruby. The payload has to *be* the dump command, so `bash -c "echo env"`
  and `sh -c "set -e; make"` keep working.

- **`FOO=bar env`, `\env` and `/usr/bin/env`.** A leading assignment, an escaped
  name or a directory used to make the guard skip the whole sub-command rather
  than that one token.

- **`printenv -0`** and `--null`, which change the separator and not the scope.

- **A here-string prints its text**, so `cat <<< "$GITHUB_TOKEN"` is denied
  while `grep foo <<< "$line"` is not.

### Changed

- **One policy, asked of every implementation.** The list of credential stores
  lived in four files and disagreed: `cat server.key` was denied in Opencode and
  allowed in Claude Code and Codex, on the same machine, with nothing saying so.
  The credential-name list lived in four more. `tests/test_policy.sh` asks all
  of them the same questions — regular expressions and globs cannot be diffed as
  text, but they can be asked.

- **Two absences are decisions with tests behind them.** `~/.ssh/config` stays
  readable: it holds hostnames and `IdentityFile` paths, not keys. `_FILE` and
  `_PATH` suffixes stay unexempt: the guard has only the name, and exempting
  them would trade a visible false denial for a silent miss.

- **`*credentials*` and `*secrets*` are enforced by Opencode alone**, where they
  ask rather than refuse. As a hard deny in the hooks they would block
  `cat credentials-design.md`.

- **The tests know their own constants.** The rule count and the hook timeouts
  are read from `lib/patch_config.py` rather than written out, after four
  assertions failed for the only reason a test must never fail. The PowerShell
  suites run against one `pwsh` process instead of one per case: the guard's
  suite went from 115 s to 11 s, the redactor's from 72 s to 6 s, the new parity
  run from 380 s to 53 s.

## 0.5.3 — 2026-09-16

Three cold reviews — `lib/patch_config.py`, `bin/secrets-redact` and its
PowerShell port — and the fixes they asked for. The reviews are kept
alongside the checkout as `review-2026-09-1*.md` rather than committed; what
follows is what changed for someone who uses this.

### Added

- **A private key is masked as a block.** Tier 1 matched the `BEGIN … PRIVATE
  KEY` line and nothing else, so a key read through `Read` came back with
  `-----<REDACTED:25>-----` on top and the body intact underneath — which reads
  as handled. The header starts the block, the footer ends it, and the body is
  replaced line for line so a diff against the file still lines up.

- **Three shapes a labelled secret takes and was missed in.** An HTTP header
  (`Authorization: Bearer …`, with the scheme word left readable), a quoted
  password carrying punctuation (`password = "S3cr3t!Pass#2026"` — inside
  quotes the writer has already said where the value ends, so the floor there
  is eight characters rather than sixteen), and the JSON spelling
  (`{"password": "…"}`, where a closing quote sits between the label and the
  colon).

- **`patch_config.py --print`** writes the wiring to stdout for a configuration
  this installer must not rewrite.

- **Four test suites where there were three.** `tests/test_parity.sh` runs the
  same bytes through both redactors and diffs the answers — it exists because
  doing that by hand found three defects no single-port test could have caught.
  `tests/test_release.sh` checks that everything `install.sh` ships is a name
  `release.sh` knows. And `tests/test_install.sh` now runs both installers and
  the uninstaller end to end rather than only driving the patcher.

### Fixed

- **The redactor was slow enough to be switched off by its own timeout.**
  `scrub_labelled` was called twice per line with different separators, which
  misses gawk's compiled-regex cache and recompiles the whole label alternation
  for every line: 10.5 s per megabyte. A killed `PostToolUse` hook replaces
  nothing, so every tool result over about a megabyte reached the model
  unmasked and unannounced. Both separators are one pattern now — 0.4 s per
  megabyte — and the installer gives the hook 60 s rather than 10.

- **The warning under-reported credentials.** `--warn-only` counted matching
  *lines*, so four values on two lines were announced as two, in the one
  message a person reads to decide whether to rotate a key.

- **`--filter` added a byte that was not in the input.** awk terminates every
  line; the hook path had repaired that since it was written and this mode
  never did — and this mode is what the Opencode plugin calls to replace a tool
  result.

- **A killed hook left the whole tool result in `/tmp`.** 74 MB from one kill,
  measured. Everything goes under one directory now, `chmod 700`, swept of
  anything older than an hour by the next run.

- **The installer claimed hooks it did not own.** Ownership was a substring of
  the command, so a user's own `wrap-secrets-guard` was silently repointed at
  this installation and their `secrets-redact-audit` hook was deleted by
  `--remove`. It is the program being run — argv[0] — that says whose entry it
  is.

- **An Opencode `opencode.jsonc` is read now**, comments and all. It is still
  not rewritten while it carries them, because a dump would drop every one:
  the run says so, names the file and offers `--print`. And `install.sh` stops
  discarding the patcher's exit code, so an assistant left unwired is reported
  and the run finishes non-zero.

- **Four ways a patch damaged the file it was patching.** A symlinked
  configuration was replaced by a regular file, detaching a dotfiles
  repository; a 600 file came back 644; a crash between the write and the
  rename left a world-readable copy of the whole configuration beside it; and
  two installers at once shared one temporary filename, so one of them died on
  the rename with its change lost.

- **Backups no longer accumulate without limit** — the three newest are kept —
  **and a patch keeps the file's own indentation**, which was 68 changed lines
  on a configuration of three keys.

- **The Windows installer.** It died on a configuration holding `{}` with
  "The property 'Name' cannot be found on this object" — strict mode treats
  member enumeration over an empty collection as an error — which is what a
  fresh install meets. It was also missing the `Edit|Write|mcp__.*` warning
  entry and had a narrower failure matcher than the POSIX side; the three
  matchers and the timeout are now compared against `lib/patch_config.py` by a
  test rather than by a comment.

- **An installation kept its old timeouts for ever.** Re-running the installer
  repointed the command and widened the matcher of an entry it found, and never
  touched its `timeout` — so the machine this was found on still had every
  redactor entry at 10 s hours after the installer had started writing 60, which
  is exactly the window that number was raised to close. Both installers now
  bring an existing entry up to the current numbers, and say so.

- **`release.sh` could not see the file this repository changes most.**
  `secrets-redact` was shipped on 2026-09-14 and was still not in its list of
  known names, so the mirror check answered "no file of that name is shipped"
  and reported zero recognised mirrors as agreement.

## 0.5.2 — 2026-09-09

### Added

- **Atlassian API tokens are masked.** `ATATT…` — the prefix Jira and
  Confluence Cloud issue — followed by a base64url body and a trailing
  checksum. The generic fallbacks missed it: the body carries `-`, `_` and `=`,
  so it matched neither the hex rule nor the `[A-Za-z0-9_-]{40,}` one. Added to
  `safe-env`, `secrets-redact` and the PowerShell port.

- **`safe-env` masks by variable name when the value's shape says nothing.** A
  classic Atlassian token is 24 characters of letters and digits — the shape of
  a build id, a short hash, a bucket name — so no pattern can claim it without
  masking half an ordinary environment. The name can, and it is visible. Three
  exemptions keep the output readable: a path is configuration
  (`TOKEN_FILE=/etc/creds/jira`), so is a flag
  (`TOKENIZERS_PARALLELISM=false`), and nothing under eight characters is worth
  hiding. Shape still decides first; the name only rules on what is left.

### Fixed

- **A credential handed to another command is no longer read as printing it.**
  `printf "%s" "$(curl -u "$user:$API_TOKEN" …)"` was denied: the guard saw a
  printing command and a credential-named variable on the same line, though
  what reaches the output is curl's response. Command substitutions are now
  peeled innermost-first and each body judged on its own, so the case above
  passes while `echo "$(printf %s "$API_TOKEN")"` stays denied.

## 0.5.1 — 2026-08-22

### Fixed

- **Opencode was silently getting half an installation.** `patch_config.py`
  hardcoded `~/.config/opencode/opencode.json`, and Opencode accepts more than
  one filename — its own startup log shows it trying `opencode.json` and then
  `opencode.jsonc`. On a machine using the second spelling the installer wrote
  the plugin, printed `config not found: …/opencode.json`, and moved on. The
  `permission.bash` deny rules — the layer that works before a plugin is even
  loaded — were never installed, and the line announcing it reads like a note
  rather than a failure.

  The path is now resolved the way Opencode resolves it: first filename that
  exists, and the first of the pair when neither does. On the machine this was
  found on, wiring it afterwards wrote 394 permission rules that had been
  missing since the first install.

## 0.5.0 — 2026-08-22

### Added

- **Codex gets `secrets-redact` after all, as a warning.** 0.4.0 filed Codex
  under "cannot", which was true about redaction and wrong as a conclusion:
  `install.sh` was putting the command on PATH and then wiring nothing, so the
  one assistant that could not mask a secret also said nothing about one.

  `PostToolUseOutcome` still has no field that replaces output. What it does
  have is `additional_contexts`, so `--warn-only` uses it:

  ```
  [secrets-redact] This output contains 1 credential-shaped value(s). Hooks in
  this assistant cannot remove it, so it is already in the transcript. Do not
  repeat it, do not echo the command that produced it, and tell the user the
  value has to be rotated.
  ```

  No value, no command — either would put a second copy in the transcript the
  warning is about. This is not redaction and the flag name says so; what it
  buys is that the leak stops being silent, which is what starts a rotation.

  The mode also reads `tool_response.output`, the field Codex uses for a shell
  result. Claude Code splits the same thing into `stdout` and `stderr`, and the
  redaction path had only ever looked at those two — against a Codex payload it
  would have found nothing to examine.

### Changed

- `lib/patch_config.py` picks the mode per assistant rather than skipping the
  ones it cannot fully serve: `REDACT_IDES` replaces the result, `WARN_IDES`
  reports it.
- Four more cases in `tests/test_redact.sh` (28 total), including one that
  fails if the warning ever contains the value it is warning about, and one
  that fails if `--warn-only` emits `updatedToolOutput` — a field Codex
  ignores, which would make the mode look like protection it is not.

## 0.4.0 — 2026-08-22

### Added

- **`secrets-redact` now covers Opencode too**, through a `tool.execute.after`
  plugin. Opencode hands a plugin a mutable `output`, so the masked string is
  written back in place — a different mechanism from Claude Code's
  `updatedToolOutput`, same policy underneath.

- **`secrets-redact --filter`** — plain text in, masked text out, exit 0 when
  something changed and 1 when nothing did. This is what the plugin calls:
  wrapping a string in the Claude Code payload shape only to unwrap it again
  would be ceremony, and this mode needs no `jq`. It is also the mode to reach
  for by hand, in a pipe.

### Not added, and why

- **Codex cannot redact output, and this is settled rather than assumed.** Its
  `PostToolUseOutcome` (`codex-rs/hooks/src/events/post_tool_use.rs`) carries
  `should_block`, `additional_contexts` and `feedback_message` — nothing that
  replaces a result. A hook there could tell the model that the output it has
  already read contained a password, which is not redaction but a second copy
  of the problem. Codex keeps `secrets-guard`, the half that works there.

  The 0.3.0 notes said no *verified* equivalent existed. It is verified now, in
  both directions: Opencode can, Codex cannot.

### Changed

- `install.sh` installs the second Opencode plugin; `uninstall.sh` removes it.
- Five more cases in `tests/test_redact.sh` (24 total): `--filter` in both
  directions, `--filter` without `jq`, and two that hold the plugin to
  delegating rather than growing its own copy of the pattern list.

## 0.3.0 — 2026-08-22

### Added

- **`secrets-redact` — the output half of the pair.** `secrets-guard` reads a
  command before it runs, so it cannot know what the command will print. A
  program handed a password prints that password back:

  ```
  $ croc send report.pdf
  On the other computer, run:
    croc --relay relay.example:9009 --pass deadbeefdeadbeefdeadbeefdeadbeef quiet-otter-lamp
  ```

  Nothing in that command line says a secret is coming. The new hook runs on
  `PostToolUse` and replaces the result through
  `hookSpecificOutput.updatedToolOutput`, so the masked text is what reaches
  the model.

  Two tiers. Provider shapes (`ghp_`, `glpat-`, `AKIA`, JWT, private key
  headers, credentials in a URL) are masked anywhere — that list is
  character-for-character the one in `safe-env`, and `tests/test_redact.sh`
  diffs the two files so they cannot drift apart unnoticed. A high-entropy run
  with no recognisable prefix is masked only when a label on the same line
  calls it a secret: `--pass`, `--token`, `password=`, `Authorization: Bearer`.

  The label is not decoration. The password this was written for was 32 hex
  characters, exactly like every md5sum in the session; masking bare hex would
  redact every checksum and commit hash the model needs. Both directions are
  asserted in the tests.

  Wired for Claude Code only. Replacing a result after the fact needs
  `updatedToolOutput`, and no verified equivalent exists in the Codex or
  Opencode hook contracts. A hook whose output is ignored reads as protection
  that is not there.

  It fails open on the same reasoning as the guard: no `jq`, unparsable input,
  or a tool result carrying no `stdout`/`stderr` all mean exit 0 with no
  output.

### Changed

- `install.sh` puts three commands on PATH instead of two, and verifies the
  redactor in both directions — a labelled password masked, a bare checksum
  left alone. `uninstall.sh` removes it.
- The "Limits" section of both READMEs no longer says output is out of reach.
  It now says what is actually true: output is covered, but only after the
  command has run, only for labelled values, and the assistant's telemetry
  still records the original.

## 0.2.1 — 2026-08-20

### Fixed

- **A key handed to `ssh` was read as a file being read.** Pass B looked for a
  reader anywhere in the command and a secret path anywhere in the command,
  without requiring the two to be in the same place. So

  ```
  rsync -e "ssh -i ~/.ssh/id.pem" host:/src /dst | head -5
  ```

  was denied: `.pem` is the identity ssh authenticates with, `head` reads
  rsync's output, and neither reads a key. Both passes now split the command
  and require the reader and the path to land in the **same sub-command**.
  Every real case already satisfies that — `cat .env`, `cat .env | grep X`,
  `ls && cat .env` all carry both halves in one piece — so nothing that was
  denied before is allowed now. Four cases were added proving the ssh forms
  pass, and four more proving a genuine read in any sub-command is still
  denied, including when it sits next to one of those ssh commands.

  The split is quote-aware and runs on the raw text: the path is what is being
  matched, quote-stripping would erase a quoted one, and a separator inside
  quotes is not a separator — a quoted `jq` program holding `;` or `|` stays
  whole.

- **The PowerShell port had the same bug and now has the same fix**, verified
  by running the suite against it — `./tests/test_guard.sh --pwsh`, 55 of 55.
  Both ports are tested here for the first time; before this the port was
  shipped on inspection alone.

## 0.2.0 — 2026-08-20

The release that found out `safe-env` had been printing nothing. Restoring this
machine from a backup is what surfaced it, and neither the tool nor its tests
would have said a word.

### Fixed

- **`safe-env` called `env` through PATH, and got the wrong one.** The uv
  installer writes a file of its own named `env` into `~/.local/bin` — a
  PATH-setup snippet meant to be sourced, not run. With `~/.local/bin` first on
  PATH, `safe-env` executed that instead: it set a variable, printed nothing and
  exited 0. So the sanctioned replacement for a bare `env` returned an empty
  environment, and an empty answer here reads like "nothing is set" rather than
  "this is broken". Now `/usr/bin/env` by absolute path, with `/bin/env` as the
  fallback and a real error if neither exists.

### Added

- **`tests/test_safe_env.sh`.** The bug above was silent because nothing
  asserted that the output was non-empty. Five cases: the environment comes
  back at all, a planted `ghp_` token is masked, the masked variable is still
  named, a plain value is untouched, and an unprefixed hex run is masked anyway.
  Verified against the broken copy — 4 of the 5 fail there.

### Changed

- **`release.sh`** checks the changelog, the tag and the installed copies
  against each other, so a mirror that drifted from this checkout is reported
  instead of being discovered later.
- **Work notes are kept out of the published tree.**
- **The Windows path case in the guard tests is marked as intentional shell
  text**, so it stops reading like an escaping mistake.

## 0.1.0 — 2026-08-13

First release. Everything here came out of one incident and the session that
followed it, so the entries are written as what was learned rather than as a
feature list.

### Added

- `bin/secrets-guard` — denies commands that would print the environment or
  read a file holding credentials. Two passes: dump commands are looked for in
  the quote-stripped text, and a secret-file read needs a reader there plus a
  path in the raw text.
- `bin/safe-env` — prints the environment with credential-shaped values
  replaced by `<REDACTED:length>`.
- PowerShell ports of both, for Windows machines with neither Git Bash nor WSL.
  The credential stores are covered in their Windows spelling too: `_netrc`,
  the PowerShell profile, and every path with either separator.
- `install.sh` / `install.ps1` — wire Claude Code, Codex and Opencode; back up
  every file before changing it; idempotent on re-run.
- `uninstall.sh` — reverses all of it, keeping the backups.
- `lib/patch_config.py` — the JSON editing, kept in one place so the three
  assistants cannot drift apart.
- `plugins/opencode/secrets-guard.ts` — `tool.execute.before` plugin that
  delegates to the same guard binary.
- `rules/secrets-hygiene.md` — installed into each assistant so the model knows
  what to use instead of the blocked command, and registered where the assistant
  needs the file listed rather than merely present.
- `tests/test_guard.sh` — 47 cases, runnable against either port.

### Fixed during development

Most of these are defects the guard found in itself, by blocking work it should
not have. The last two were found by a reader asking what a sentence meant.

- **Words inside quotes were read as commands.** A `jq` filter containing
  `test("^(env|printenv|set)")` was split on `|` into the bare words `printenv`
  and `set`, and the guard blocked the command that was editing its own
  configuration. Quoted regions are now stripped before the split.
- **`.env` matched inside an identifier.** `jq -r '.permission.bash.env' … |
  head` was denied because `bash.env` contains `.env` and `head` is a reader.
  The pattern now requires a boundary to the left.
- **Prose was read as a command.** A commit message mentioning `cat .env` was
  denied, because pass B looked for the reading command in the raw text, where
  words inside a quoted argument are indistinguishable from a command. The
  reader is now looked for in the quote-stripped text, and only the path in the
  raw one.
- **A `key.signature` token printed in full.** A value shaped
  `<32 hex>.<16 chars>` matched none of the length-based fallbacks, because the
  dot broke every run. Added as its own pattern.
- **GitLab tokens were masked only by accident.** `glpat-` was absent from the
  list; a long suffix happened to trigger a generic rule. Now explicit.
- **The list of secret files was POSIX by assumption.** Three cloud stores
  accepted a backslash; everything else did not. `.netrc` was listed under the
  name it does not have on Windows, and the PowerShell profile — where a Windows
  user writes `$env:API_KEY = "..."`, exactly what `.bashrc` is used for
  elsewhere — was absent. Added, along with `.git-credentials`, `.npmrc`,
  `.pypirc`, `.pgpass`, `.my.cnf`, `.azure/` and `id_ecdsa`.
- **Opencode never read the rule file.** It reads an instruction file only when
  the file is listed in its `instructions` array; the installer copied the file
  and stopped. On an Opencode-only machine the rule was present, looked
  installed, and did nothing. Claude Code and Codex read their directories, so
  those two hid the problem.

### Documentation

- The opening example was a session asking which model was running — the
  situation this repository came out of, and one most developers never meet. It
  is now an app returning 401, where the assistant checks whether the key is set
  and the check prints the key.
- The demonstration of a too-wide match was an `awk` program containing the word
  `env` in a regular expression. Replaced with four commands people actually
  type, `source env/bin/activate` among them; all four are now test cases.
- The Russian version called the tool «запрет», the word for the act of
  forbidding rather than for a thing. Sentences about the program now name
  `secrets-guard`; the word stays where the sentence is about the act.
- A sample in `docs/patterns` was derived from a token pasted during
  development. Replaced with a synthetic one before the repository was
  published, and the mask length in the example corrected to the measured value.

### Known limits

- The guard inspects commands, not their output.
- It is a filter, not a sandbox.
- A key already in a running assistant's environment stays there until the
  assistant is restarted from a clean shell.
- `/proc/N/environ` is matched on Linux, where it exists; there is no equivalent
  to match on Windows or macOS.
