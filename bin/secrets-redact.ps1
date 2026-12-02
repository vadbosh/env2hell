<#
.SYNOPSIS
    secrets-redact — mask a secret a command already printed, before the model
    reads it. PowerShell port of bin/secrets-redact.

.DESCRIPTION
    secrets-guard stops a command that would *read* a secret. It cannot stop a
    command whose output happens to *contain* one: a program invoked with a
    password prints that password back, and nothing in a PreToolUse hook can
    know that in advance.

    This runs after the tool and replaces the output before the model sees it.
    Two tiers, deliberately:

      tier 1  provider-shaped tokens (ghp_, glpat-, AKIA, JWT, credentials
              inside a URL). Unambiguous — masked anywhere. A private key is
              the one member of this tier that is a *block* rather than a
              match: the header line starts it, the footer ends it, and the
              body between them is replaced line for line.

      tier 2  a high-entropy run only when a label on the same line says it is
              a secret: --pass, --token, password=, Authorization: Bearer, or
              an assignment whose NAME reads like a credential. Tier 1 cannot
              catch an unprefixed hex password, and matching bare hex
              everywhere would redact every md5sum and git SHA the model needs.
              The label is what separates the two.

    Fails open: unparsable input or nothing to mask means exit 0 with no
    output, which leaves the tool result exactly as it was. A hook that breaks
    the session is worse than a hook that misses one secret.

    The exit code means different things in the two roles:

      as a hook (JSON in)     always 0, including "nothing matched". That is
                              the fail-open contract above.
      as a filter (text in)   0 something was masked, 1 the text came through
                              unchanged — grep's convention, so a caller can
                              skip the assignment rather than rewrite a string
                              with itself. In a pipeline that treats non-zero
                              as failure, that 1 is a trap.

.EXAMPLE
    Get-Content out.txt | secrets-redact.ps1 --filter
    secrets-redact.ps1 --self-test
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ── tier 1: provider-shaped tokens ──────────────────────────────────────────
# Character for character the list in bin/safe-env.ps1. The two are kept in
# step by tests/test_redact.sh, which compares them; edit both or neither.
$patterns = @(
    'AKIA[0-9A-Z]{16}'
    '(ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{36,}'
    'github_pat_[A-Za-z0-9_]{22,}'
    'glpat-[A-Za-z0-9_-]{20,}'
    'xox[baprs]-[A-Za-z0-9-]{10,}'
    'tvly-[A-Za-z0-9-]{10,}'
    'AIza[A-Za-z0-9_-]{35}'
    '[0-9]{8,10}:AA[A-Za-z0-9_-]{33}'
    '(sk|rk)_live_[A-Za-z0-9]{20,}'
    '(?<![A-Za-z0-9_-])sk-(or-v1-|proj-|ant-)?[A-Za-z0-9-]{20,}'
    'at-[A-Za-z0-9]{30,}'
    'ATATT[A-Za-z0-9_=.-]{20,}'
    'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.'
    '://[^/:@\s]+:[^/:@\s]{3,}@'
    'BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY'
    'LS0tLS1CRUdJTiB(QUklWQVRFIEtF|SU0EgUFJJVkFURSBL|FQyBQUklWQVRFIEtF|EU0EgUFJJVkFURSBL|PUEVOU1NIIFBSSVZBVEUgS0VZ|FTkNSWVBURUQgUFJJVkFURSBL|QR1AgUFJJVkFURSBL)[A-Za-z0-9+/=]*'
)
# Case-sensitive, like the POSIX version: `akia…` in lower case is not an AWS
# key, and masking it would eat ordinary words.
$patternsRe = [regex]::new(($patterns -join '|'), 'None')

# ── tier 2: what a secret is called, and what one looks like ────────────────
# A flag is a word that begins with a dash: the lookbehind admits `--pass`,
# `-token` and `--db-pass`, and refuses the dash inside `two-pass` or
# `x-secret`, whose next word is prose (F188). Without the dash the label needs
# `=` or `:`, exactly as bin/secrets-redact decides it.
# `(?=-)` before the lookbehind: the group opens with a dash anyway, and without
# the guard the lookbehind ran at every position, scanning back to the start of
# the line. $CredBlock backtracks its leading run through every position, so a
# 200 KB line took minutes (F219).
# passw and pwd are abbreviations, the Russian word labels a note on this
# machine; pw is left out (two letters sit inside too many words). Same list as
# bin/secrets-redact.
$Label = '(?<dash>(?=-)(?<=(?:^|[\s"''])(?:-[^\s"'']*)?)--?)?(pass|passwd|password|passw|pwd|pass-phrase|passphrase|token|secret|пароль|' +
         'api[-_]?key|apikey|auth[-_]?token|access[-_]?key|subs?cription[-_]?key|' +
         'client[-_]?secret|client[-_]?key[-_]?data|private[-_]?key|credential|authorization|' +
         # SQL says it in two words: CREATE USER … IDENTIFIED BY '…', the same
         # spelling in Oracle, MySQL and MariaDB. `bin/safe-env` has carried
         # this rule since the first commit and the redactor did not — the
         # shape of drift two implementations of one policy produce in silence.
         # MySQL may name the auth plugin in between: IDENTIFIED WITH <plugin> BY.
         '(?<sql>identified[ \t]+(?:with[ \t]+[A-Za-z0-9_]+[ \t]+)?by)|' +
         # Cloud keys with no distinctive prefix. AWS is covered by tier 1
         # (AKIA…), Huawei and OpenStack are not: their access key is 20
         # characters of uppercase and digits, the secret 40 of base62 — shapes
         # that also describe a git SHA and half the identifiers in ordinary
         # output. The variable name is the only reliable signal.
         'hw[-_]?(access|secret)([-_]?key)?|huaweicloud?[-_]?[a-z_]*key|' +
         # A label with a key-shaped tail is the same label: awsSecretKey,
         # secretStripeKey, secret-key (F228), as in bin/secrets-redact.
         'os[-_](access|secret)[-_]?key)s?([a-z0-9]*[-_.]?key)?'
# 16 is the floor: an md5 is 32 and a git SHA is 40, so length alone can never
# decide this — only the label can.
$Value = '[A-Za-z0-9+/=_.~-]{16,}'
# A password is the one string that carries punctuation — `S3cr3t!Pass#2026`
# stops at the first `!` in the class above, six characters short of the floor,
# and went through untouched. Inside quotes the writer has already said where
# the value ends, so the quotes are the boundary. 8 is the floor there: a quoted
# run is far less ambiguous than a bare one.
$Quoted = '"[^"\n]{8,}"|''[^''\n]{8,}'''
# Below the floor, and unquoted. The floor of 16 held until 2026-09-21, when a
# 10-character password in a docker-compose comment went through a hook that was
# installed, wired and working. A short value is admitted here and decided by
# composition in Test-KeepBare: lower case, upper case and a digit together is
# what a generated credential looks like and what prose does not.
$Short  = '[A-Za-z0-9._~+/-]{8,15}'
$AnyVal = '(?:' + $Quoted + '|' + $Value + '|' + $Short + ')'

# The label is matched without regard to case. `TOKEN: 6310…` is how a token
# appears in most output there is — an env dump, a config echo, a CI log — and
# the POSIX version missed all of it until 2026-09-14 because awk matches case
# sensitively and the list is written in lower case.
# Named groups, not numbered: $Label carries five parenthesised alternations of
# its own, so the value would land at group 7 and move again the next time a
# cloud vendor is added to the list.
# `"?` in front of the separator: the JSON spelling puts a closing quote between
# the label and the colon — {"password": "…"} — and neither pattern admitted it.
# `(bearer|basic|token) ` after it: an HTTP header puts the scheme between the
# label and the value, and the scheme stays readable for the same reason the
# label does.
$Scheme = '(?:(?:bearer|basic|token)[^\S\n]+)?'
# Both spellings in one pattern rather than two Replace passes over the text:
# `password=X`, `TOKEN: X`, `{"password": X}` and `--pass X`. The POSIX version
# folds them for a different reason — there two dynamic regexes miss gawk's
# compile cache — and here it simply halves the work.
# A bare word and a space is how prose and test reports use these words:
# `ok  pass  NAME=off`, `expect pass "case name"`, "the password field".
# Measured 2026-10-01: a test suite printing pass/fail per case came back with
# every case name masked. A space alone separates a value only after a flag
# (`--pass X`, `-token X`) or in SQL (`IDENTIFIED BY`); a bare label needs `=`
# or `:`. The conditionals refuse the match, so the scan goes on along the line
# exactly as bin/secrets-redact skips the label and keeps looking.
# A bare space is admitted for every label now; whether the value after it
# counts is decided in the evaluator below (single quotes, or a generated
# shape), exactly as bin/secrets-redact decides it. `=>` and `:=` are
# separators too, and a label may close a single quote before one.
# A space is not a separator when the next word holds `=` or `:`: that word
# is a labelled value of its own (`pass   password=…`), and one Replace pass
# would swallow it with the label. bin/secrets-redact skips the label instead.
$Separator = '["'']?(?:[^\S\n]*(?:=>|:=|[=:])[^\S\n]*|[^\S\n]+(?![^\s"'']*[=:]))'
#
# Deliberately not RegexOptions.Compiled. Measured 2026-09-16, ten runs each:
# compiling costs 0.107 s per invocation and saves 0.32 s on a 1.1 MB payload,
# so it pays for itself only above roughly 340 KB. This runs once per tool call,
# and a tool result is usually kilobytes — the common case would pay the
# start-up and never see the saving.
$Labelled  = [regex]::new(
    '(?<head>' + $Label + $Separator + $Scheme + ')(?<val>' + $AnyVal + ')',
    'IgnoreCase')

# Tier 2 fires on a label followed by any long-enough run of token characters,
# and that description also fits a name. Measured 2026-09-14 over 69 Codex
# transcripts: of 51 flagged lines, about 35 were an identifier in source code,
# a metavar in --help output, a Terraform reference or a Kubernetes object name.
# Reading a file with `outputTokens: usage.outputTokens` handed the model
# `<REDACTED:18>` where the name should be.
#
# A credential rarely looks like a name. Each rule is narrow on purpose: the
# metavar rule demands an underscore rather than matching upper case alone,
# because a Huawei access key is 20 characters of uppercase and digits.
$NameShapes = @(
    '^\$'                                  # $VAR, ${VAR}
    '^(var|data|local|module|each|self)\.'  # Terraform reference
    '^[~.]?/'                               # /path ./path ~/path
    '^[A-Za-z_][A-Za-z_.]*\.[A-Za-z_.]*$'   # pkg.field.name
    '^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$'         # ANTHROPIC_API_KEY
    '^[a-z]+(-[a-z]+)+$'                    # prometheus-operator
    '^[a-z][a-z0-9]*(-[a-z][a-z0-9]*)*-v?[0-9]+([.][0-9]+)+(-[a-z0-9.]+)?$'  # victoria-metrics-agent-0.30.0
    '^(?!.*KEY)-+BEGIN( [A-Z]+)*-*$'               # a bare PEM header, no key material
    '^[a-z]+(_[a-z]+)+$'                    # aws_secrets_manager
    # A placeholder in angle brackets: words with a space, or one lower-case or
    # one upper-case word. Same rule and reason as is_name() in the POSIX file.
    '^<([A-Za-z0-9_.:-]* [A-Za-z0-9 _.:-]*|[a-z]+([_-][a-z]+)*|[A-Z]+(_[A-Z]+)*)>$'  # <your-token>
    # A GitHub advisory id, public. Same rule and reason as is_name() in the
    # POSIX file.
    '^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$'  # GHSA-c9hw-wf7x-jp9j
    # A Claude Code project directory in lower case. Same rule and reason as
    # is_name() in the POSIX file.
    '^-[a-z][a-z0-9_]*(-+[a-z0-9_]+)+$'      # -home-repos-env2hell
    # A placeholder, a flag, a private function, a key=True setting. Same
    # rules and reason as is_name() in the POSIX file.
    '^\{[A-Za-z_][A-Za-z0-9_.]*\}$'                         # {db_password}
    '^--?([a-z][a-z0-9-]*|\{[A-Za-z_][A-Za-z0-9_]*\})$'      # --dry-run
    '^_+[a-z][a-z0-9]*(_[a-z0-9]+)*$'                       # _read_token
    '(?i)^[a-z][a-z0-9_]*=(true|false|none|null|yes|no|on|off|[0-9]+)$'  # key=True
    # A keyboard shortcut. Same rule and reason as is_name() in the POSIX file.
    '(?i)^((ctrl|alt|shift|win|cmd|meta|super|option)\+)+([a-z]+|f[0-9]{1,2}|[0-9])[.,;:]?$'  # Alt+Shift+F9
    # An Opencode id. Same rule and reason as is_name() in the POSIX file.
    '^(ses|msg|evt|per|que|tool)_[0-9a-f]{12}[0-9A-Za-z]{14}$'  # ses_ebbc51835ffe60nLNqsTnEjwLA
)

function Test-Name([string]$Value) {
    foreach ($p in $NameShapes) { if ($Value -cmatch $p) { return $true } }
    return $false
}

# The unquoted branch of tier 2. A quoted value is not decided here: the writer
# has already said where it begins and ends, so its floor stays 8 and its
# composition is not examined.
function Test-KeepBare([string]$Value) {
    if (Test-Name $Value)     { return $true }
    if ($Value.Length -ge 16) { return $false }   # the old floor, unchanged
    # Short and unquoted: mask only what reads as generated. `Tr0ub4dor` is a
    # password by this rule and was deliberately left alone before 0.9.0 -- the
    # gap that cost a real credential. `deploy_v2`, `main-2026` and `utf8mb4`
    # are not, because each is missing one of the three classes.
    return -not ($Value -cmatch '[a-z]' -and $Value -cmatch '[A-Z]' -and $Value -cmatch '[0-9]')
}

$script:Hits = 0

function Get-Mask([string]$Value) { "<REDACTED:$($Value.Length)>" }
# Already a mask: masked again it reported the length of the marker instead of
# the secret, and counted as a hit. Same rule as is_mask() in the POSIX file.
function Test-Mask([string]$Value) { $Value -match '^<REDACTED:[0-9]+>$' }

# A credential glued to its flag, or after a colon in a user:password pair.
# The labelled rule above needs a separator; these four client idioms have none,
# and each is gated on the command that owns it because -p, -a and -u mean other
# things elsewhere (ls -p, grep -a, sort -u). The POSIX file carries the same
# four, gated the same way.
$GluedRules = @(
    @{ Cmd = [regex]::new('(^|[^\S\n])(mysql|mariadb|mysqldump|mysqladmin)([^\S\n]|$)', 'IgnoreCase')
       Pat = [regex]::new('(?<head>(^|[^\S\n])-p)(?<val>[^\s]{8,})', 'IgnoreCase') }
    @{ Cmd = [regex]::new('(^|[^\S\n])redis-cli([^\S\n]|$)', 'IgnoreCase')
       Pat = [regex]::new('(?<head>(^|[^\S\n])-a[^\S\n]+)(?<val>[^\s]{8,})', 'IgnoreCase') }
    @{ Cmd = [regex]::new('(^|[^\S\n])smbclient([^\S\n]|$)', 'IgnoreCase')
       Pat = [regex]::new('(?<head>(^|[^\S\n])-U[^\S\n]*[A-Za-z0-9_.@-]+%)(?<val>[^\s]{8,})', 'IgnoreCase') }
    @{ Cmd = [regex]::new('(^|[^\S\n])(curl|wget|http)([^\S\n]|$)|--user[^\S\n]', 'IgnoreCase')
       Pat = [regex]::new('(?<head>(^|[^\S\n])(-u|--user)[^\S\n]+[A-Za-z0-9_.@-]+:)(?<val>[^\s]{8,})', 'IgnoreCase') }
)

function Edit-Glued([string]$Line) {
    foreach ($rule in $GluedRules) {
        if (-not $rule.Cmd.IsMatch($Line)) { continue }
        $Line = $rule.Pat.Replace($Line, {
            param($m)
            if (Test-Mask $m.Groups['val'].Value) { return $m.Value }
            $script:Hits++
            $m.Groups['head'].Value + (Get-Mask $m.Groups['val'].Value)
        })
    }
    return $Line
}

function Edit-Line([string]$Line) {
    if ($Line -eq '') { return $Line }
    $out = $patternsRe.Replace($Line, {
        param($m) $script:Hits++; Get-Mask $m.Value
    })
    # The label itself stays readable: `--pass 6310…` must come back as
    # `--pass <REDACTED:32>`, or the model cannot tell what was removed.
    $out = $Labelled.Replace($out, {
            param($m)
            $v = $m.Groups['val'].Value
            # A quoted value keeps its quotes: they belong to the line, not to
            # the secret, and `password="<REDACTED:20>"` still reads as a
            # quoted field.
            $q = ''
            if ($v.Length -ge 2 -and ($v[0] -eq '"' -or $v[0] -eq "'") -and $v[-1] -eq $v[0]) {
                $q = [string]$v[0]
                $v = $v.Substring(1, $v.Length - 2)
            }
            # JSON puts the scheme inside the quotes: {"Authorization": "Bearer …"}.
            # The scheme stays readable, as it does unquoted, and what follows
            # it clears the quoted floor of 8 on its own.
            $sch = ''
            if ($q -and $v -match '^(?i:bearer|basic|token)[^\S\n]+') {
                $sch = $Matches[0]
                $v = $v.Substring($sch.Length)
            }
            # A space alone between label and value: the value counts in single
            # quotes, as SQL quotes a string, or when it looks generated --
            # lower case, upper case and a digit, no space, not a name. A test
            # report (`pass "a case name"`, `pass NAME=off`) stays readable. A
            # flag (`--pass X`) and IDENTIFIED BY take any value, as before; a
            # dash inside a word (`two-pass`) is prose (F188). Same rule as in
            # bin/secrets-redact.
            $headv = $m.Groups['head'].Value
            if ($headv -notmatch '[=:]' -and -not $m.Groups['dash'].Success -and -not $m.Groups['sql'].Success) {
                $inword = $m.Index -gt 0 -and $out[$m.Index - 1] -eq '-'
                $gen = ($v -notmatch '\s') -and ($v -cmatch '[a-z]') -and ($v -cmatch '[A-Z]') -and ($v -match '[0-9]') -and -not (Test-Name $v)
                # Braces in the single quotes are a program (an awk or jq script).
                # One lower-case word is prose: pass 'passthrough', 'verbose'.
                $sq = $q -eq "'" -and $v -notmatch '[{}]' -and $v -cnotmatch '^[a-z]+$'
                if ($inword -or -not ($sq -or $gen)) { return $m.Value }
            }
            # A quoted value only has to clear Test-Name; an unquoted one is
            # also judged on length and composition.
            # A constant whose value is its own name -- `const string
            # PdfLinkToken = "PdfLinkToken"` -- is a scheme or claim name, not
            # a secret (F201). The name is the word the label ends.
            $lab  = $m.Groups['head'].Value -replace '"?[ \t]*[=:][\s\S]*$', '' -replace '[ \t]+$', ''
            $word = [regex]::Match($out.Substring(0, $m.Index), '[^\s"'']*$').Value
            $self = ($word + $lab) -eq $v
            $keep = if ($q) { (Test-Name $v) -or (Test-Mask $v) -or ($sch -and $v.Length -lt 8) -or $self } else { Test-KeepBare $v }
            if ($keep) { return $m.Value }            # a name, not a value
            $script:Hits++
            $m.Groups['head'].Value + $q + $sch + (Get-Mask $v) + $q
    })
    $out = Edit-Glued $out
    return $out
}

# .NET matches over the whole text in one pass, and that is the only reason
# this port is usable: calling Edit-Line per line costs 143 s per megabyte
# against 2.3 s for a single pass — measured 2026-09-16 on 25 857 lines, where
# the per-line version spends everything on 25 857 function calls and two
# script-block callbacks each.
#
# One pass over the whole text means the patterns have to be line-local by
# construction, since `\s` and `[^"]` both match a newline. Hence `[^\S\n]`
# for the separators above and `[^"\n]` inside the quoted value: a label on one
# line must not reach a value on the next.
#
# A private key is the exception that genuinely spans lines, so it is taken
# first, with a variable-length lookbehind (.NET has them) anchored to the
# header line. Tier 1 matches the BEGIN text and nothing else, so before this
# the result came back with `-----<REDACTED:25>-----` on top and the key itself
# intact underneath — which reads as handled and is not. The body is replaced
# line for line, so a diff of the result against the file still lines up.
$KeyBody = [regex]::new(
    '(?<=^-+BEGIN [A-Z0-9 ]*PRIVATE KEY-+\r?$\n)(?s:.*?)(?=^-+END [A-Z0-9 ]*PRIVATE KEY)',
    'Multiline')

# A credential block in YAML puts the label on the parent line and the values
# under it, keyed by something that is not a label -- `userpass:` and then
# `bosh: <32 characters>`. Measured 2026-10-05: a Hysteria2 config.yaml printed
# over ssh put three passwords into a transcript that way. Same rule as
# scrub_child() in the POSIX file: the parent sets the indent, `\k<ind>[ \t]+`
# admits only deeper lines and blank ones, and each child value is decided by
# the tier 2 rules. Runs after Edit-Line, so a child already masked there is
# seen as a mask -- the POSIX file has the same order.
$CredBlock = [regex]::new(
    '^(?<ind>[ \t]*)(?:-[ \t]+)?["'']?[A-Za-z0-9_.-]*' + $Label +
    '[A-Za-z0-9_.-]*["'']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n' +
    '(?<body>(?:(?:\k<ind>[ \t]+[^\n]*|[ \t\r]*)\n)*(?:\k<ind>[ \t]+[^\n]*)?)',
    'Multiline, IgnoreCase')
$ChildKeyed = [regex]::new('^[ \t]*(?:-[ \t]+)?(?:[^ \t:#"'']+|"[^"]*"|''[^'']*'')[ \t]*:[ \t]+')
$ChildItem  = [regex]::new('^[ \t]*-[ \t]+')

function Edit-Child([string]$Line) {
    $m = $ChildKeyed.Match($Line)
    if (-not $m.Success) { $m = $ChildItem.Match($Line) }
    if (-not $m.Success) { return $Line }
    $head = $m.Value
    $rest = $Line.Substring($m.Length)
    if ($rest.Length -gt 0 -and ($rest[0] -eq '"' -or $rest[0] -eq "'")) {
        $q = [string]$rest[0]
        $end = $rest.IndexOf($q, 1)
        if ($end -lt 0) { return $Line }
        $v = $rest.Substring(1, $end - 1)
        if ($v.Length -lt 8 -or (Test-Name $v) -or (Test-Mask $v)) { return $Line }
        $script:Hits++
        return $head + $q + (Get-Mask $v) + $q + $rest.Substring($end + 1)
    }
    $t = [regex]::Match($rest, '^[^ \t\r]+')
    if (-not $t.Success) { return $Line }
    $v = $t.Value
    if ($v.Length -lt 8 -or (Test-Mask $v) -or $v.Contains('://') -or (Test-KeepBare $v)) { return $Line }
    $script:Hits++
    return $head + (Get-Mask $v) + $rest.Substring($t.Length)
}

# A line that is one credential-shaped token and nothing else is masked by its
# shape alone, with no label anywhere: a file of passwords kept one per line,
# `cut -d= -f1` over it, `cat -n` and `grep -n` of it. Same rule as
# scrub_bare() in the POSIX file, where the measurement and the limits are
# written down: 8 to 128 characters, a lower-case letter, an upper-case letter
# and a digit, only !@#$%^&*()_+=?~.,;:- besides letters and digits, and none
# of the shapes of ordinary output. Runs after Edit-Line, the order of the
# POSIX file.
$BareLine = [regex]::new(
    '^(?<head>[ \t]*(?:[0-9]+[\t:][ \t]*)?)' +
    '(?<val>[A-Za-z0-9!@#$%^&*()_+=?~.,;:-]{8,128})(?<tail>[ \t\r]*)$',
    'Multiline')

# The armor lines of a PGP public key are base64, the shape above when a line
# has no `/`, and the key is published, not secret (F286): an apt source in
# deb822 form came back with 24 lines masked. Same rule as the inpub block in
# bin/secrets-redact: the header may end a line, deb822 writes an empty line as
# ` .`, armor lines are exempt from this rule only, and the block ends at its
# footer or at the first line that is neither armor nor an armor header.
$PubBegin  = [regex]::new('-----BEGIN PGP PUBLIC KEY BLOCK-----[ \t\r]*$')
$PubEnd    = [regex]::new('^[ \t]*(?:[0-9]+[\t:][ \t]*)?-----END PGP PUBLIC KEY BLOCK-----[ \t\r]*$')
$PubArmor  = [regex]::new('^[ \t]*(?:[0-9]+[\t:][ \t]*)?(?:[A-Za-z0-9+/]+=*|=[A-Za-z0-9+/]{4}|\.)?[ \t\r]*$')
$PubHeader = [regex]::new('^[ \t]*(?:[0-9]+[\t:][ \t]*)?[A-Za-z][A-Za-z-]*: ')

# Offsets of the armor lines in $Text: where a $BareLine match starts.
function Get-ArmorStarts([string]$Text) {
    $starts = [System.Collections.Generic.HashSet[int]]::new()
    if ($Text.IndexOf('-----BEGIN PGP PUBLIC KEY BLOCK-----') -lt 0) { return ,$starts }
    $in = $false; $pos = 0
    foreach ($line in $Text.Split([char]10)) {
        if ($in) {
            if ($PubEnd.IsMatch($line)) { $in = $false }
            elseif ($PubArmor.IsMatch($line)) { [void]$starts.Add($pos) }
            elseif (-not $PubHeader.IsMatch($line)) { $in = $false }
        }
        if ($PubBegin.IsMatch($line)) { $in = $true }
        $pos += $line.Length + 1
    }
    return ,$starts
}

function Edit-Bare([string]$Text) {
    $script:ArmorStarts = Get-ArmorStarts $Text
    return $BareLine.Replace($Text, {
        param($m)
        if ($script:ArmorStarts.Contains($m.Index)) { return $m.Value }
        $v = $m.Groups['val'].Value
        $keep = ($v -cnotmatch '[a-z]') -or ($v -cnotmatch '[A-Z]') -or ($v -notmatch '[0-9]') -or
            ($v -match '^[-#~.]') -or ($v -cmatch '^[0-9a-f]+$') -or ($v -match '^[0-9.:,-]+$') -or
            ($v -match '^[A-Za-z_][A-Za-z0-9_.-]*=') -or $v.EndsWith(':') -or ($v -match '\([0-9]+\)$') -or
            ($v -match '\.[A-Za-z][A-Za-z0-9]{0,5}([-:][0-9]+)*[-:]?$') -or
            ($v -match '\.[A-Za-z][A-Za-z0-9]*\.[0-9]+([-_][0-9]+)*$') -or
            # A statement of code alone on its line (F241), as in bin/secrets-redact.
            ($v -match '^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+\([^()]*\);?$') -or
            ($v -match '^[A-Za-z_$][A-Za-z0-9_$]*\([^()]*\);$') -or
            # A call whose one argument is a call (F526).
            ($v -match '^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*\([A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*\([^()]*\)\);?$') -or
            (Test-Name $v) -or (Test-Mask $v)
        if ($keep) { return $m.Value }
        $script:Hits++
        $m.Groups['head'].Value + (Get-Mask $v) + $m.Groups['tail'].Value
    })
}

# A label somewhere on the line and a generated-looking quoted literal in a
# value position on it -- after `:`, `=`, `??` or `return`. Code names the
# secret in its configuration key and keeps the fallback at the far end:
#   return cfg["ConvertApiSecret"] != null ? cfg["ConvertApiSecret"] : "<16>";
# A Codex review printed a real 16-character key that way (F198). Same rule as
# scrub_near() in bin/secrets-redact: 12-64 token characters with lower case,
# upper case and a digit, not itself a name or a label.
$LabelAny  = [regex]::new($Label, 'IgnoreCase')
# `[@$]*` before the quote: C# verbatim and interpolated strings, `: @"…"`.
$NearValue = [regex]::new('(?<=(?:[:=]|\?\?|return)[ \t]*[@$]*)"(?<v>[A-Za-z0-9+/=_.~-]{12,64})"')

function Edit-Near([string]$Text) {
    ($Text.Split([char]10) | ForEach-Object {
        $line = $_
        if (-not $LabelAny.IsMatch($line)) { return $line }
        $NearValue.Replace($line, {
            param($m)
            $v = $m.Groups['v'].Value
            # From 16 characters a letter and a digit are enough; below that
            # lower case, upper case and a digit, as in bin/secrets-redact.
            $mixed = if ($v.Length -ge 16) { $v -match '[A-Za-z]' } else { $v -cmatch '[a-z]' -and $v -cmatch '[A-Z]' }
            if ($mixed -and $v -match '[0-9]' -and
                -not $LabelAny.IsMatch($v) -and -not (Test-Name $v) -and -not (Test-Mask $v) -and
                # A lower-case UUID far from the label is an id, not a key (F215);
                # right after a label it is still masked, as in bin/secrets-redact.
                $v -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
                $script:Hits++; '"' + (Get-Mask $v) + '"'
            } else { $m.Value }
        })
    }) -join "`n"
}

# A configuration key that is only "key", or ends in it with no label before
# (`key:`, `licenseKey:`), is too common a word to be a label — every Kubernetes
# selector prints `key: app.kubernetes.io/name`. The value decides: 32 or more
# hex digits, or 20 or more characters with lower case, upper case and a digit
# and no dot or space (F228). Same rule as scrub_barekey() in bin/secrets-redact.
$BareKey = [regex]::new('^(?<head>[ \t]*(?:-[ \t]+)?["'']?[A-Za-z0-9_.-]*key["'']?[ \t]*[:=][ \t]*["'']?)(?<v>.*?)(?<tail>["'']?[ \t\r]*)$', 'IgnoreCase')

function Edit-BareKey([string]$Text) {
    ($Text.Split([char]10) | ForEach-Object {
        $m = $BareKey.Match($_)
        if (-not $m.Success) { return $_ }
        $v = $m.Groups['v'].Value
        if ($v -eq '' -or (Test-Mask $v)) { return $_ }
        if ($v -match '^[0-9A-Fa-f]+$') { if ($v.Length -lt 32) { return $_ } }
        elseif ($v.Length -lt 20 -or $v -notmatch '^[A-Za-z0-9+/=_-]+$' -or
                $v -cnotmatch '[a-z]' -or $v -cnotmatch '[A-Z]' -or $v -notmatch '[0-9]') { return $_ }
        $script:Hits++
        $m.Groups['head'].Value + (Get-Mask $v) + $m.Groups['tail'].Value
    }) -join "`n"
}

# A value the shell echoes in its own error, and a value alone on the line
# after its label. Same rules as scrub_shellerr() and scrub_afterlabel() in
# bin/secrets-redact, which say where both were measured (2026-12-02: two R2
# keys, plain hex, from a sourced credentials note).
function Test-ShellWord([string]$x) {
    if ((Test-Name $x) -or (Test-Mask $x) -or $x.Contains('://')) { return $false }
    if ($x -notmatch '^[A-Za-z0-9+/=_.~-]+$') { return $false }
    return ($x.Length -ge 16) -or ($x.Length -ge 8 -and -not (Test-KeepBare $x))
}
$ShellErr = [regex]::new('(?m)(?<pre>(?::[^\S\n]line[^\S\n]\d+:[^\S\n]|:[^\S\n]\d+:[^\S\n]))(?<x>[^\s:]+)(?<post>:[^\S\n](?:command not found|not found|No such file or directory)[^\S\n]*)$|(?<pre>:\d+:[^\S\n]command not found:[^\S\n])(?<x>\S+)(?<post>[^\S\n]*)$')
function Edit-ShellErr([string]$Text) {
    return $ShellErr.Replace($Text, {
        param($m)
        $x = $m.Groups['x'].Value
        if (-not (Test-ShellWord $x)) { return $m.Value }
        $script:Hits++
        $m.Groups['pre'].Value + (Get-Mask $x) + $m.Groups['post'].Value
    })
}
$AfterLabel = [regex]::new('(?mi)^(?<lab>[^\n]*?(?:key(?:[ \t]+id)?|secret|token|password|passwd|pwd|passphrase|credentials?|пароль)[ \t]*:?[ \t]*)(?<nl>\r?\n(?:[ \t]*\r?\n)*)(?<ind>[ \t]*)(?<val>[A-Za-z0-9+/=_.~-]+)(?<tail>[ \t\r]*)$')
function Edit-AfterLabel([string]$Text) {
    return $AfterLabel.Replace($Text, {
        param($m)
        $lab = $m.Groups['lab'].Value
        $words = @($lab.Trim() -split '\s+').Count
        if ($lab.Length -gt 60 -or $lab.Contains('=') -or $lab -match '[A-Za-z0-9+/_.~-]{16,}' -or $words -gt 8) { return $m.Value }
        $v = $m.Groups['val'].Value
        if (-not (Test-ShellWord $v)) { return $m.Value }
        $script:Hits++
        $lab + $m.Groups['nl'].Value + $m.Groups['ind'].Value + (Get-Mask $v) + $m.Groups['tail'].Value
    })
}

function Edit-Text([string]$Text) {
    if ($Text -eq '') { return $Text }
    $out = $KeyBody.Replace($Text, {
        param($m)
        ($m.Value.Split([char]10) | ForEach-Object {
            if ($_ -eq '') { $_ } else { $script:Hits++; Get-Mask $_ }
        }) -join "`n"
    })
    $out = Edit-Line $out
    $out = Edit-ShellErr $out
    $out = Edit-AfterLabel $out
    $out = Edit-Bare $out
    $out = Edit-Near $out
    $out = Edit-BareKey $out
    return $CredBlock.Replace($out, {
        param($m)
        $body = $m.Groups['body']
        $lines = $body.Value.Split([char]10) | ForEach-Object { Edit-Child $_ }
        $m.Value.Substring(0, $body.Index - $m.Index) + ($lines -join "`n")
    })
}

function Read-Stdin { $input_ = [Console]::In.ReadToEnd(); return $input_ }

# ── the journal ─────────────────────────────────────────────────────────────
# One line per invocation, never a value. It exists because of 2026-09-21: from
# outside the process, "the hook was never called", "it was called and matched
# nothing" and "it was called and the host ignored the replacement" all look
# identical — like nothing at all. The POSIX side writes the same format to the
# same file, so one reader answers for both.
$script:LogPath = if ($env:ENV2HELL_LOG) { $env:ENV2HELL_LOG }
                  elseif ($env:XDG_STATE_HOME) { Join-Path $env:XDG_STATE_HOME 'env2hell/redact.log' }
                  elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'env2hell\redact.log' }
                  else { Join-Path $HOME '.local/state/env2hell/redact.log' }
function Write-Journal([string]$Mode, [string]$Tool, $Bytes) {
    if ($script:LogPath -eq 'off') { return }
    try {
        $dir = Split-Path -Parent $script:LogPath
        if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        $max = if ($env:ENV2HELL_LOG_MAX) { [int]$env:ENV2HELL_LOG_MAX } else { 1048576 }
        if ((Test-Path $script:LogPath) -and (Get-Item $script:LogPath).Length -gt $max) {
            Move-Item -Force $script:LogPath "$($script:LogPath).1"
        }
        $stamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $masked = if ($script:Hits -gt 0) { 'yes' } else { 'no' }
        Add-Content -Path $script:LogPath -Value "$stamp mode=$Mode tool=$Tool bytes=$Bytes masked=$masked"
    } catch { }      # a read-only log directory must never break masking
}

$mode = if ($args.Count -gt 0) { [string]$args[0] } else { '' }

# ── self-test ───────────────────────────────────────────────────────────────
if ($mode -eq '--self-test') {
    $sample = @(
        'croc --relay h:9009 --pass 00112233445566778899aabbccddeeff code-word'
        'md5sum: deadbeefdeadbeefdeadbeefdeadbeef  big.bin'
        'export GH=ghp_0123456789abcdefghijklmnopqrstuvwxyzAB'
    ) -join "`n"
    Edit-Text $sample
    exit 0
}

# ── --filter: plain text in, masked text out ────────────────────────────────
# What the Opencode plugin calls, and what is usable by hand in a pipe. Exit 0
# means something was masked, 1 means the text came through unchanged, so a
# caller can skip the assignment rather than rewrite a string with itself.
if ($mode -eq '--filter') {
    $text = Read-Stdin
    [Console]::Out.Write((Edit-Text $text))
    Write-Journal 'filter' '-' $text.Length
    exit $(if ($script:Hits -gt 0) { 0 } else { 1 })
}

# ── hook mode ───────────────────────────────────────────────────────────────
$raw = Read-Stdin
if ([string]::IsNullOrEmpty($raw)) { exit 0 }

try { $payload = $raw | ConvertFrom-Json } catch { exit 0 }   # fail open
if ($null -eq $payload) { exit 0 }

# Named before anything can bail out, and written by a trap-equivalent at the
# end of every path below: a call that produced no line is a call that never
# reached the hook, which is exactly the distinction that was missing.
$script:LogMode = if ($mode -eq '--warn-only') { 'warn' } else { 'hook' }
$script:LogTool = try { if ($payload.tool_name) { [string]$payload.tool_name } else { '-' } } catch { '-' }
$script:LogBytes = $raw.Length
# An explicit call rather than a trap or an exiting-event handler: `exit` is not
# a terminating error, so a trap never runs, and the engine-exiting event does
# not fire when the script is dot-sourced into a host -- which is how the test
# suites call it. Every path out of hook mode goes through this.
function Exit-Hook([int]$Code = 0) {
    Write-Journal $script:LogMode $script:LogTool $script:LogBytes
    exit $Code
}

$resp = $null
try { $resp = $payload.tool_response } catch { $resp = $null }

# A failed command carries no tool_response at all: Claude Code routes it to
# PostToolUseFailure, whose output lives in a top-level `error` string. Only
# --warn-only can do anything with that, and only because the failure event has
# no field that would replace a result.
$errText = $null
try { $errText = $payload.error } catch { $errText = $null }
if ($null -eq $resp -and $errText -isnot [string]) { Exit-Hook 0 }

$ctx = '[secrets-redact] A secret-shaped value in this output was replaced ' +
       'with <REDACTED:length>. Do not try to recover it, and do not print ' +
       'the command that produced it.'

function Get-Field($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    if ($Object -isnot [psobject]) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

# ── warn-only, where a result cannot be replaced ────────────────────────────
# Two events land here, and neither can be rewritten. Codex's
# PostToolUseOutcome carries should_block, additional_contexts and
# feedback_message, and nothing that replaces output. Claude Code's
# PostToolUseFailure — the event a non-zero exit fires instead of PostToolUse —
# documents `additionalContext` and nothing else.
#
# So for a failed command there is no masking to be had, and a failing command
# is exactly when a credential surfaces. What is left is to say so: the model
# learns a credential is now in the transcript, which is what turns a silent
# leak into a rotation. The message never repeats the value and never says
# which command produced it — both would put a second copy in the very
# transcript being warned about.
if ($mode -eq '--warn-only') {
    # Every string anywhere in the result, plus the failure event's top-level
    # `error`. Detection can afford a recursive walk where replacement cannot:
    # nothing is rebuilt here, so an unfamiliar schema costs a false positive at
    # worst, never a mangled result. An Edit result carries the file in four
    # places and an MCP result is an array of content blocks whose schema
    # belongs to the server — enumerating those fields would miss the next one.
    function Get-Strings($Node) {
        if ($Node -is [string]) { return @($Node) }
        $out = @()
        if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [string]) {
            foreach ($item in $Node) { $out += Get-Strings $item }
            return $out
        }
        if ($Node -is [psobject]) {
            foreach ($prop in $Node.PSObject.Properties) { $out += Get-Strings $prop.Value }
        }
        return $out
    }

    # `originalFile` is read as well. The transcript does not always store it
    # empty: a Write over an existing file keeps it in full, and 59 of 138 Edit
    # records keep it in full although they carry `contentNotInModelContext`
    # (Claude Code 2.1.294). The flag cannot gate the scan, so it is not used.

    $parts = @()
    if ($errText -is [string]) { $parts += $errText }
    if ($null -ne $resp)       { $parts += Get-Strings $resp }
    $text = ($parts -join "`n")
    if ($text -eq '') { Exit-Hook 0 }
    $null = Edit-Text $text
    if ($script:Hits -le 0) { Exit-Hook 0 }
    $total = $script:Hits

    # Where the text came from decides what the warning may say. `originalFile`
    # and the `structuredPatch` hunks are the file as it was before the call:
    # they reach the transcript on disk but not the model. Hits found only
    # there are "rotate it if real", not "you printed it".
    $freshResp = $resp
    if ($resp -is [psobject] -and ($resp.PSObject.Properties['originalFile'] -or $resp.PSObject.Properties['structuredPatch'])) {
        $freshResp = $resp | Select-Object -Property * -ExcludeProperty originalFile, structuredPatch
    }
    $freshParts = @()
    if ($errText -is [string]) { $freshParts += $errText }
    if ($null -ne $freshResp)  { $freshParts += Get-Strings $freshResp }
    $freshText = ($freshParts -join "`n")
    $script:Hits = 0
    if ($freshText -ne '') { $null = Edit-Text $freshText }
    $fresh = $script:Hits
    $script:Hits = $total

    # Named back exactly as it arrived: a hook wired to PostToolUseFailure that
    # answers "PostToolUse" is answering a question nobody asked, and the reply
    # is dropped.
    $eventName = 'PostToolUse'
    $en = Get-Field $payload 'hook_event_name'
    if ($en -is [string] -and $en -ne '') { $eventName = $en }
    if ($fresh -gt 0) {
        $msg = "[secrets-redact] This output contains $total " +
            'credential-shaped value(s). It cannot be removed here, so it is already ' +
            'in the transcript. Do not repeat it, do not echo the command that ' +
            'produced it, and tell the user the value has to be rotated.'
    } else {
        $msg = "[secrets-redact] $total credential-shaped value(s) found in the previous " +
            'content of the file, which Claude Code keeps in the transcript on disk; ' +
            'the model context did not receive it. Do not repeat it. Rotate it if it ' +
            'is a real credential.'
    }
    @{
        hookSpecificOutput = @{
            hookEventName     = $eventName
            additionalContext = $msg
        }
    } | ConvertTo-Json -Depth 20 -Compress
    Exit-Hook 0
}

# A result arrives in one of four shapes, and they are not interchangeable —
# replacing an output with the wrong schema is worse than not replacing it:
#
#   streams   {"stdout": …, "stderr": …}      a shell call that succeeded
#   file      {"file": {"content": …}, …}     what the Read tool returns
#   content   {"content": "…"}                one blob; Grep returns this
#   string    "…"                             a result handed over whole
#
# The string branch is defensive, not a path any assistant here is known to
# take. A non-zero exit reaches Claude Code's PostToolUseFailure instead, where
# the output is a top-level `error` string and nothing can replace it — see the
# --warn-only branch above.
$stdout = Get-Field $resp 'stdout'
$stderr = Get-Field $resp 'stderr'
$file   = Get-Field $resp 'file'
$fileC  = Get-Field $file 'content'
$content = Get-Field $resp 'content'

$shape =
    if ($resp -is [string])                            { 'string'  }
    elseif ($stdout -is [string] -or $stderr -is [string]) { 'streams' }
    elseif ($fileC -is [string])                       { 'file'    }
    elseif ($content -is [string])                     { 'content' }
    else                                               { 'other'   }

if ($shape -eq 'other' -or $null -eq $resp) { Exit-Hook 0 }

try {
    switch ($shape) {
        'string' {
            $new = Edit-Text $resp
            if ($script:Hits -le 0) { Exit-Hook 0 }
            $updated = $new
        }
        'streams' {
            $o = if ($stdout -is [string]) { $stdout } else { '' }
            $e = if ($stderr -is [string]) { $stderr } else { '' }
            $no = Edit-Text $o
            $ne = Edit-Text $e
            if ($script:Hits -le 0) { Exit-Hook 0 }
            # Rebuild from the original tool_response so fields this hook knows
            # nothing about survive intact.
            $resp.stdout = $no
            $resp.stderr = $ne
            $updated = $resp
        }
        'file' {
            $nf = Edit-Text $fileC
            if ($script:Hits -le 0) { Exit-Hook 0 }
            $file.content = $nf
            $updated = $resp
        }
        'content' {
            $nc = Edit-Text $content
            if ($script:Hits -le 0) { Exit-Hook 0 }
            $resp.content = $nc
            $updated = $resp
        }
    }

    @{
        hookSpecificOutput = @{
            hookEventName     = 'PostToolUse'
            updatedToolOutput = $updated
            additionalContext = $ctx
        }
    } | ConvertTo-Json -Depth 20 -Compress
} catch {
    Exit-Hook 0            # fail open, never break the session
}

Exit-Hook 0
