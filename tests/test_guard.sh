#!/usr/bin/env bash
# Behaviour tests for the guard: every case is one command string fed to
# secrets-guard, and one expected exit code (2 denies, 0 lets through).
#
#   ./tests/test_guard.sh                  test the POSIX guard in ../bin
#   ./tests/test_guard.sh --pwsh           test the PowerShell port instead
#   ./tests/test_guard.sh --guard PATH     test an installed copy
#
# The cases live in a file rather than in a shell one-liner for a reason: a
# command line containing `cat .env` is itself something the guard denies, so
# testing it by hand blocks the test run.
set -uo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=json.sh
. "$SRC/tests/json.sh"
GUARD="$SRC/bin/secrets-guard"
RUNNER=""

while [ $# -gt 0 ]; do
    case "$1" in
        --pwsh)  GUARD="$SRC/bin/secrets-guard.ps1"; RUNNER="pwsh -NoProfile -File" ;;
        --guard) GUARD="${2:-}"; shift ;;
        -h|--help) sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \?//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

[ -e "$GUARD" ] || { echo "guard not found: $GUARD" >&2; exit 2; }

# ── one pwsh process for the whole run ──────────────────────────────────────
# `pwsh -File` costs about a second of startup, and this file has a hundred
# cases, so the port's run took nearly two minutes of starting PowerShell. The
# server reads one payload per line and answers with one exit code; the cases
# and their reporting are unchanged.
#
# Not used when CHECK_TIMEOUT is set: a timeout has to be able to kill the run
# it is timing, and killing a shared server would take the rest of the suite
# with it. Those cases keep the per-process path, which is what they are
# measuring anyway.
SERVER=""
if [ -n "$RUNNER" ] && [ -e "$SRC/tests/pwsh_serve.ps1" ]; then
    coproc PW { pwsh -NoProfile -File "$SRC/tests/pwsh_serve.ps1" "$GUARD" 2>/dev/null; }
    SERVER=1
fi
close_server () {
    [ -n "$SERVER" ] || return 0
    exec {PW[1]}>&-
    wait "$PW_PID" 2>/dev/null
    SERVER=""
}
trap close_server EXIT

pass=0
fail=0
skip=0

# When set, every check runs under `timeout <seconds>`. Exit 124 then means the
# guard did not finish, which for a PreToolUse hook means the call went through
# unguarded — a distinct failure from "allowed it", and worth seeing as itself.
CHECK_TIMEOUT=""

# check <expected-exit> <command-string> [label]
# The label is what gets printed. A command of a few thousand sub-commands is a
# legitimate case and an illegible line.
check() {
    local want="$1" cmd="$2" label="${3:-$2}" got payload
    # ONLY=<regex> runs just the cases whose label matches — while editing a
    # rule; the full run belongs before a release.
    if [ -n "${ONLY:-}" ] && ! [[ $label =~ $ONLY ]]; then skip=$((skip + 1)); return; fi
    payload="$(cmd_payload "$cmd")"
    # $RUNNER is a command plus its flags and has to split into words; so does
    # the optional timeout prefix.
    # shellcheck disable=SC2086
    if [ -n "$SERVER" ] && [ -z "$CHECK_TIMEOUT" ]; then
        printf '%s\n' "$payload" >&"${PW[1]}"
        read -r got <&"${PW[0]}"
    elif [ -n "$RUNNER" ]; then
        printf '%s' "$payload" | ${CHECK_TIMEOUT:+timeout $CHECK_TIMEOUT} $RUNNER "$GUARD" >/dev/null 2>&1
        got=$?
    else
        printf '%s' "$payload" | ${CHECK_TIMEOUT:+timeout $CHECK_TIMEOUT} "$GUARD" >/dev/null 2>&1
        got=$?
    fi
    if [ "$got" = "$want" ]; then
        pass=$((pass + 1))
        printf '  ok    %-52s exit=%s\n' "$label" "$got"
    else
        fail=$((fail + 1))
        printf '  FAIL  %-52s exit=%s (expected %s)\n' "$label" "$got" "$want"
    fi
}

echo "guard: $GUARD"
echo
echo "denied — dumps the whole environment"
check 2 'env'
check 2 'env | grep FOO'
check 2 'printenv'
check 2 'export -p'
check 2 'set'
check 2 'declare'
check 2 'typeset'
check 2 'history'
check 2 'rtk env'
check 2 'sudo env'
check 2 'ls && env'

echo
echo "denied — reads a file that holds credentials"
check 2 'cat .env'
check 2 'cat /srv/app/.env.production'
check 2 'head ~/.bashrc'
check 2 'tail /home/user/.zshrc'
check 2 'cat /proc/1/environ'
check 2 'head /home/user/.aws/credentials'
check 2 'cat ~/.ssh/id_rsa'
check 2 'cat ~/.npmrc'
check 2 'cat ~/.git-credentials'
check 2 'cat ~/.azure/msal_token_cache.json'

echo
echo "denied — the same stores spelled the Windows way"
check 2 'type C:\Users\me\.aws\credentials'
# $HOME here is text the guard must see, not something the shell should expand.
# shellcheck disable=SC2016
check 2 'gc $HOME\.kube\config'
check 2 'cat C:\Users\me\_netrc'
check 2 'type C:\Users\me\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1'

echo
echo "denied — a store read with an extracting reader, not a pager"
# Until 0.7.0 the reader list was pagers only, so `grep . ~/.aws/credentials`
# printed the file and the guard said nothing — while the standing rules on the
# machine tell an assistant to reach for grep/rg when reading file content.
check 2 'grep . ~/.aws/credentials'
check 2 'grep KEY "$HOME/.env"'
check 2 'rg TOKEN ~/.env'
check 2 "sed -n '1,5p' ~/.env"
check 2 'awk -F= "{print \$2}" ~/.env'
check 2 'sort ~/.env'
check 2 'uniq ~/.env'
check 2 'cut -d= -f2 ~/.env'
check 2 'rev ~/.env'
check 2 'jq -r .token ~/.docker/config.json'

echo
echo "denied — an extracting reader with a flag that is not an in-place edit"
# 0.7.0 treated any `-i` as `--in-place`, so `grep -i TOKEN ~/.env` passed — the
# spelling this repository was founded on. `-i` is ignore-case for grep, rg, ag
# and ack, and ignore-nonprinting for sort; only sed, perl and awk edit in place.
check 2 'grep -i TOKEN ~/.env'
check 2 'rg -i token ~/.env'
check 2 'grep -in KEY ~/.aws/credentials'
check 2 'sort -i ~/.env'
check 2 'grep -i KEY prod.env'
# `-f FILE` takes a file of patterns, so the quoted span after it is a path.
check 2 'grep -f "$HOME/.env" list.txt'
# direnv exports variables the way a shell profile does.
check 2 'cat .envrc'
check 2 'grep KEY ~/.envrc'

echo
echo "denied — a store read inside a command substitution"
# The splitter does not cut inside quotes, so `echo "$(cat ~/.env)"` arrived as
# one sub-command whose reader sat in a stripped span: every pass missed it.
# shellcheck disable=SC2016
check 2 'echo "$(cat ~/.env)"'
# shellcheck disable=SC2016
check 2 'rg "$(cat ~/.env)"'
# shellcheck disable=SC2016
check 2 'grep "$(cat ~/.aws/credentials)" file'
# shellcheck disable=SC2016
check 2 'printf "%s" "$(head -1 ~/.env)"'

echo
echo "allowed — a substitution that reads something ordinary"
# shellcheck disable=SC2016
check 0 'echo "$(date +%F)"'
# shellcheck disable=SC2016
check 0 'rg "$(cat README.md | head -1)" docs/'
# shellcheck disable=SC2016
check 0 'echo "$(git rev-parse HEAD)"'

echo
echo "allowed — the in-place edits, which print nothing"
check 0 "sed --in-place 's/a/b/' ~/.env"
check 0 "awk -i inplace '{print}' ~/.env"
check 0 "perl -i -pe 's/a/b/' ~/.env"
check 0 'grep -i foo README.md'

echo
echo "denied — a store named <something>.env, not just a bare .env"
check 2 'cat prod.env'
check 2 'head config/production.env'
check 2 'grep KEY secrets.env'

echo
echo "denied — a store sourced with its errors on screen (0.13.30)"
# A line that is not shell runs as a command, and bash prints the line in its
# error: `file: line 8: <key>: command not found`. Two R2 keys leaked that way.
check 2 'set -a; . ./.env.claudflare; set +a'
check 2 'source .env && npm start'
check 2 '. /srv/app/.env.production'

echo
echo "allowed — a store sourced with its errors discarded, a shell startup file"
check 0 'set -a; . ./.env.claudflare 2>/dev/null; set +a'
check 0 'source ~/.bashrc'
check 0 '. ./venv/bin/activate'
check 0 '. .env.example'

echo
echo "allowed — one variable, or an ordinary command"
check 0 'echo hi'
check 0 'printenv PATH'
# The command strings below are test data, not commands to run: `$` inside them
# must reach the guard exactly as an assistant would have written it.
# shellcheck disable=SC2016
check 0 'echo "$ANTHROPIC_MODEL"'
check 0 'safe-env'
check 0 'safe-env | grep MODEL'
check 0 'cat README.md'
# An extracting reader that reads something else, and the two shapes that must
# not be mistaken for a read of a store.
check 0 'grep foo README.md'
check 0 'sort /etc/hostname'
check 0 'sed -i "s/a/b/" ~/.env'
check 0 'sed -i.bak "s/a/b/" ~/.bashrc'
# The first quoted argument of a grep-like command is the pattern, not a path.
check 0 'grep -rn "cat .env" docs/'
check 0 "sed -n '/cat .env/p' notes.txt"
check 0 'rg "\.env" docs/'
# ...counted from the start of its own pipeline stage: a jq program behind a
# curl was read as a path, and its `.key` as a key file.
check 0 "jq -r '.key // empty' resp.json"
check 0 "curl -s x | jq -r '.key // empty'"
check 0 "KEY=\$(curl -s -H 'Content-Type: application/json' x | tee /tmp/r.json | jq -r '.key // empty')"
check 0 "curl -s x | jq '.values[] | .key as \$k | \$k'"
check 0 "rg -n '\\.key|\\.pem' tests/test_guard.sh"
# ...and only for commands that take a pattern or a program. The first operand
# of sort/uniq is a file, and a quoted key path there used to be dropped.
check 2 "sort 'server.key'"
check 2 "curl -s x | sort 'server.key'"
check 2 'uniq "$HOME/tls.key"'
check 2 "curl -s x | jq -r '.a' 'server.key'"
check 2 "cat 'server.key' | grep x"
# `prod.env.example` is a template, like `.env.example`.
check 0 'cat prod.env.example'
check 0 'head -20 install.sh'
check 0 'env VAR=1 mycommand'
check 0 'set -e'
check 0 'declare X=1'
check 0 'helm history release'
check 0 'docker history image'

echo
echo "allowed — the word env in everyday work, where it is not the command"
check 0 'source env/bin/activate'
check 0 'python -m venv env'
check 0 'git commit -m "fix env parsing"'
check 0 'grep -rn "env" src/'

echo
echo "allowed — a secret path named inside prose, not read by a command"
check 0 'git commit -m "docs: cat .env ends the same way"'
check 0 'echo "never cat ~/.bashrc in a session"'
check 0 'grep -rn "cat .env" docs/'

echo
echo "allowed — the word appears inside a quoted program, not as a command"
check 0 "awk '/env|printenv|set/ {print}' file.txt"
check 0 "rg -e 'env|history|export' notes.md"
check 0 "jq -r '.a | select(.k|test(\"^(env|set)\"))' f.json"

echo
echo "allowed — a key handed to ssh is what authenticates, not a file being read"
check 0 'rsync -e "ssh -i /root/.ssh/id.pem" host:/src /dst | head -5'
check 0 'scp -i ~/.ssh/id_rsa host:/tmp/log . && tail -20 log'
check 0 'ssh -i ~/.ssh/id_ed25519 host "uptime" | head -3'
check 0 'rsync -e "ssh -i ~/.ssh/id.pem" a b; cat report.txt'

echo
echo "denied — locality is per sub-command, so a real read still counts"
check 2 'rsync -e "ssh -i ~/.ssh/id.pem" a b | head -5; cat ~/.ssh/id_rsa'
check 2 'ssh -i ~/.ssh/id.pem host uptime && cat .env'
check 2 'cat ~/.ssh/id_rsa | head -5'
check 2 'head -5 .env | grep TOKEN'

echo
echo "denied — printing a credential-named variable, the one hand-operated leak"
# The value arrives alone on its line with no label beside it, so redaction has
# nothing to key on: tier 2 needs a label, tier 1 needs a provider prefix, and a
# Huawei key has neither.
check 2 'echo "$HW_SECRET_KEY"'
check 2 'echo $HW_ACCESS_KEY'
check 2 'echo "${GITHUB_TOKEN}"'
check 2 'printf "%s\n" "$AWS_SECRET_ACCESS_KEY"'
check 2 'echo "$MY_API_KEY"'
check 2 'cd /tmp && echo "$OS_SECRET_KEY"'
check 2 'echo "$db_password"'

echo
echo "allowed — an ordinary variable, and the word echo where it prints nothing"
check 0 'echo "$PATH"'
check 0 'echo "$HOME/bin"'
check 0 'echo "$ANTHROPIC_MODEL"'
check 0 'grep -r echo /etc/profile.d'
check 0 'safe-env | grep HW_SECRET_KEY'
check 0 'rg "TOKEN" src/'

echo
echo "allowed — single quotes expand nothing, so a template is not a leak"
# Writing a file that contains ${secret_name} is ordinary work. The guard used
# to read the raw text and deny it, which caught real editing sessions.
check 0 "printf 'key: \${secret_name}\n' > deploy.yaml"
check 0 "echo 'set \$API_KEY in the env first'"
check 0 "printf '%s\n' 'password=\${db_password}'"
# ...but the double-quoted form still expands, and is still denied
check 2 'echo "${db_password}"'

echo
echo "allowed — a credential name has to be a whole component, not a substring"
# The first line below is this file's
# own summary line: matched as a substring, PASS denied the test harness
# reporting its results. PASS needs a neighbouring component to count, because
# on its own the word is a counter as often as a credential.
check 0 'printf "\npassed %d, failed %d\n" "$pass" "$fail"'
check 0 'echo "$passed of $total"'
check 0 'echo "$bypass_cache"'
check 0 'echo "$compass_dir"'
check 0 'echo "$PASSENGER_ROOT"'
check 0 'echo "$pass"'
check 2 'echo "$DB_PASS"'
check 2 'echo "$PASS_FILE"'
check 2 'echo "$password"'

echo
echo "allowed — .env templates hold no values and are read all the time"
# A7 of the same review. `.env.production` must stay denied: the exemption is
# the well-known template suffixes and nothing wider.
check 0 'cat .env.example'
check 0 'head -1 .env.sample'
check 0 'cat .env.template'
check 0 'cat .env.dist'
check 0 'cat .env.defaults'
check 2 'cat .env.production'
check 2 'cat .env'
# both in one sub-command: the real one still trips it
check 2 'cat .env.example .env'

echo
echo "allowed — a credential handed to another command, not printed"
# The value goes to curl inside a command substitution, and what the printing
# command emits is curl's output. Denying this taught nothing and cost a
# working command a rewrite.
check 0 'printf "%s" "$(curl -s -u "$E:$JIRA_API_TOKEN" https://example.com)"'
check 0 'echo "$(cat /tmp/x)" && curl -H "Authorization: $API_TOKEN" https://x'
# ...but a printing command *inside* the substitution is still printing it
check 2 'echo "$(printf %s "$JIRA_API_TOKEN")"'

echo
echo "denied — the command name written another way"
# A4. A leading assignment, an escaped name or an absolute path used to abandon
# the whole sub-command rather than the one token.
check 2 '/usr/bin/env'
check 2 '\env'
check 2 'FOO=bar env'
check 2 'FOO=bar BAR=baz printenv'
check 0 'FOO=bar make'
check 0 '/usr/bin/git status'
# A sub-command that is nothing but an assignment. Found by
# tests/test_parity_guard.sh, not here: the port threw on it, because dropping
# the first element of a one-element array indexes out of bounds under
# Set-StrictMode. No case in this file was a bare assignment until now.
check 0 'ANTHROPIC_MODEL=glm-5.2'
check 0 'sudo'

echo
echo "denied — printenv still dumps everything when only flags follow"
# A5. `-0` and `--null` change the separator, not the scope.
check 2 'printenv -0'
check 2 'printenv --null'
check 0 'printenv PATH'

echo
echo "denied — /proc/self/environ, not only a numbered process"
# A2.
check 2 'cat /proc/self/environ'
check 2 'strings /proc/thread-self/environ'
check 2 'cat /proc/1/environ'
# The shell fills the component in after the guard has looked: the parent's
# environment is the assistant's own, and the glob is every process's.
check 2 'cat /proc/$PPID/environ'
check 2 'cat /proc/$$/environ'
check 2 'cat /proc/*/environ'
check 2 'hexdump -C /proc/self/environ'
check 0 'ls /proc/1/'

echo
echo "denied — hexdump and hd are readers like xxd and od"
check 2 'hexdump -C .env'
check 2 'hd ~/.aws/credentials'
check 0 'hexdump -C build/app.bin'

echo
echo "denied — awk and jq carry the whole environment as a value"
check 2 "awk 'BEGIN{for(k in ENVIRON) print k\"=\"ENVIRON[k]}'"
check 2 'jq -n env'
check 2 "jq -n '\$ENV'"
check 0 "awk 'BEGIN{print ENVIRON[\"HOME\"]}'"
check 0 "awk '{print \$1}' f"
check 0 'jq . file.json'
check 0 "jq -n '\$ENV.HOME'"
check 0 "jq -n 'env.HOME'"
check 0 'jq . env.json'
check 0 "jq -r '.permission.bash.env' opencode.json"
check 0 "jq '.[] | select(.name == \"env\")' f.json"

echo
echo "denied — busybox runs its first argument as the command"
check 2 'busybox env'
check 0 'busybox ls'

echo
echo "denied — kubectl config view --raw prints the client keys"
check 2 'kubectl config view --raw'
check 2 'kubectl config view --flatten'
check 2 'kubectl config view --minify --raw=true'
check 0 'kubectl config view'
check 0 'kubectl config view --minify'
check 0 'kubectl get pods -A'

echo
echo "denied — a dump reached through something that runs commands"
# A3. None of these is an evasion; each is a shape an assistant writes by habit.
# The payload has to BE the dump command, which is what keeps the last three
# working.
check 2 'bash -c env'
check 2 'sh -c "printenv"'
check 2 'eval env'
check 2 'echo $(env)'
check 2 '$(env)'
check 2 'python3 -c "import os; print(os.environ)"'
check 2 'node -e "console.log(process.env)"'
check 2 'perl -e "print %ENV"'
check 2 'ruby -e "puts ENV.to_h"'
check 0 'bash -c "echo env"'
check 0 'sh -c "set -e; make"'
# The -c has to belong to a shell (F210); joined flags count.
check 0 'echo -c set'
check 0 'echo -e env'
check 2 'bash -lc env'
check 2 '/bin/bash -c env'
check 2 'zsh -c "printenv"'
check 2 'su -c env'
check 2 'script -qc env'
check 0 'python3 -c "print(1+1)"'
# Reading one variable is not a dump (F208): a printf writing a Python line
# into a file was denied. The whole-environment forms stay denied.
check 0 "printf 'import os\nG = os.environ[\"G\"]\n' > config.py"
check 0 'python3 -c "import os; print(os.environ.get(\"HOME\"))"'
check 0 'node -e "console.log(process.env.HOME)"'
check 0 'node -e "console.log(process.env[\"HOME\"])"'
check 2 'python3 -c "import os; print(os.environ.items())"'
check 2 'python3 -c "import os; print(dict(os.environ), os.environ[\"HOME\"])"'
check 2 'node -e "console.log(Object.keys(process.env))"'
# In a search the idiom is a pattern. A search that can run code is still
# checked, and so is the next step of a pipeline.
check 0 "rg -n 'os.environ' src/"
check 0 'grep -rn "process.env" .'
check 0 "git grep -n '%ENV'"
check 0 "cd /x; rg -n 'environ|%ENV|ENV\.each' tests/"
check 2 'rg x $(python3 -c "import os; print(os.environ)")'
check 2 'rg -n foo . | python3 -c "import os; print(os.environ)"'
check 2 "git grep -O'perl -e \"print %ENV\"' x"
# `rtk run` / `rtk proxy` run the rest of the line with no filter: one wrapper
# of two words, and a quoted payload the same shape as `bash -c`.
check 2 'rtk run env'
check 2 'rtk run printenv'
check 2 'rtk proxy printenv'
check 2 'rtk run env | head'
check 2 "rtk run 'printenv'"
check 2 'rtk proxy "env"'
check 0 'rtk run git status'
check 0 'rtk run echo env'

echo
echo "pass 0 — a shell program in quotes is checked as a command of its own"
check 2 "bash -c 'cat ~/.bashrc'"
check 2 'sh -c "cat .env"'
check 2 "rtk run 'cat ~/.bashrc'"
check 2 "rtk proxy 'head -5 .env'"
check 2 "eval 'cat ~/.ssh/id_rsa'"
check 2 "bash -lc 'env'"
check 2 "cd /tmp && bash -c 'cat .env'"
check 2 "sudo bash -c 'cat /proc/1/environ'"
check 2 "bash -c \"bash -c 'cat .env'\""
check 0 "bash -c 'ls -la'"
check 0 "rtk run 'rg -n foo .'"
check 0 "git commit -m \"note: bash -c 'cat .env' is denied\""
check 0 "echo \"bash -c 'cat .env'\""
check 0 "rtk run 'echo env'"
check 0 'rtk run safe-env'

echo
echo "denied — a here-string prints its text as surely as echo does"
# A10. The gate was echo|printf only, so `cat <<< "$TOKEN"` put the value on
# stdout with nothing to stop it.
check 2 'cat <<< "$GITHUB_TOKEN"'
check 2 'tee <<< "$API_KEY"'
check 0 'grep foo <<< "$line"'
check 0 'cat <<< "hello"'

echo
echo "allowed — a heredoc body is data, not a list of commands"
# A8. This is how the repository came to document a workaround for its own
# guard: a commit message or a case file mentioning `env` was denied.
check 0 $'cat > /tmp/c.txt <<CASES\nenv\nprintenv\nCASES'
check 0 $'cat > /tmp/n.md <<\'EOF\'\nThen run cat .env to see it.\nEOF'
check 0 $'cat > /tmp/n.md <<-EOF\n\tenv\n\tEOF'
# ...and a real command after the terminator is still a command
check 2 $'cat > /tmp/c.txt <<EOF\nhello\nEOF\nenv'

echo
echo "multi-line — a newline separates sub-commands, like ; does"
# The POSIX guard never had to say
# this: its awk program reads records, and a record is a line. The port was
# written from the separator list alone, so every case below diverged — in both
# directions. A label is passed because a command with a newline in it does not
# fit on a result line.
check 2 $'ls -la\nenv'                          'dump on the second line'
check 2 $'cd /tmp\nsudo env'                    'dump after a wrapper, second line'
check 2 $'echo hi && \\\nenv'                   'backslash continuation into a dump'
check 2 $'ls -la\ncat .env'                     'read on the second line'
check 0 $'git log --oneline |\n  head -20'      'a pipeline broken over two lines'
# locality has to survive the newline too: these are the cases the suite already
# pins on one line, written on two
check 0 $'ssh -i ~/.ssh/id.pem host uptime\nhead -5 report.txt'      'key on one line, reader on the next'
check 0 $'rsync -e "ssh -i ~/.ssh/id.pem" a b\ncat report.txt'       'rsync key, reader on the next line'
check 0 $'git commit -m "docs: cat .env ends the same way"\nhead -5 CHANGELOG.md' 'commit message, reader next line'

echo
echo "size — the guard has to finish inside its own hook timeout"
# The cost used to be per
# sub-command, with two forks each, so a heredoc of 550 lines outlived
# "timeout": 5 — and a PreToolUse hook killed at its timeout does not deny, it
# lets the call through with nothing said. Exit 124 below is that failure, and
# it reads differently from exit 0.
#
# The denied read sits at the END on purpose: everything before it has to be
# walked before the guard can reach it.
#
# The budget is the hook timeout the installer writes, read from where it is
# set. A fixed 10 here was stricter than that 30 and failed on load alone: the
# PowerShell port takes 4-5 s on 2000 lines by itself, and run_all.sh runs four
# suites at once on a 4-CPU machine (F679, three timeouts in one session).
CHECK_TIMEOUT="$(sed -n 's/^GUARD_TIMEOUT = \([0-9][0-9]*\).*/\1/p' "$SRC/lib/patch_config.py")"
CHECK_TIMEOUT="${CHECK_TIMEOUT:-30}"
big_sep="$(printf ':;%.0s' $(seq 1 2000))cat .env"
check 2 "$big_sep" '2000 sub-commands, then a read'
# D1: past the count it can finish, the guard denies rather than being killed
# and letting the command through. The message differs, the exit code does not.
huge="$(printf ':;%.0s' $(seq 1 60000))ls"
check 2 "$huge" '60 000 sub-commands — too large to check'
# $( ) strips trailing newlines, so the last line is joined to what follows
# unless one is put back explicitly.
big_lines="$(printf 'echo line %s\n' $(seq 1 2000))"$'\n'"cat .env"
check 2 "$big_lines" '2000 lines, then a read'
CHECK_TIMEOUT=""

echo
echo "structure — no early-exit grep behind a pipe, anywhere in the shipped code"
# `set -o pipefail` plus `printf '%s' "$x" | grep -q PATTERN` is a race, and it
# fails in the unsafe direction. `grep -q` exits on the first match; the printf
# feeding it then dies of SIGPIPE with status 141; pipefail makes 141 the status
# of the whole pipeline — so a *successful* match reads as a failure.
#
# Measured 2026-09-14: test_safe_env.sh failed 17 times in 120 runs, on six
# different assertions, always with byte-identical data — one diagnostic printed
# "expected MYTEST_PLAIN=hello-world; got MYTEST_PLAIN=hello-world". At 200 KB
# it stops being a race: 200 misses out of 200.
#
# In the tests that was noise. In bin/secrets-guard it was a hole: the same
# construct drove the loop that strips nested command substitutions and both
# checks inside it, so under the race the guard skipped the strip and allowed a
# command it exists to deny. Short command lines make it rare, and rare is the
# wrong guarantee for a gate.
#
# A here-string has no writer to kill, so the hazard is gone by construction.
# This check is what keeps it gone.
# `[^|]|` and not `|`: a plain pipe, never the second bar of `||`, where the
# grep that follows is a command in its own right and has nothing feeding it.
# Comment lines are dropped too — this very paragraph names the construct.
offenders="$(cd "$SRC" && grep -rn -- '[^|]|[^|]*grep  *-[A-Za-z]*q' \
             bin tools tests 2>/dev/null | grep -v ':[[:space:]]*#' || true)"
if [ -z "$offenders" ]; then
    pass=$((pass + 1)); printf '  ok    no pipe feeds a grep that can exit early\n'
else
    fail=$((fail + 1))
    printf '  FAIL  no pipe feeds a grep that can exit early — use `grep -q P <<< "$v"`:\n'
    printf '%s\n' "$offenders" | sed 's/^/        /'
fi

echo
echo "pass E — a reader of an ordinary file that holds a credential"
# The fixture is built at run time: a literal token in this file would be a
# finding for every scanner that ever reads the repository, this guard included.
PE_DIR="$(mktemp -d)"
trap 'rm -rf "$PE_DIR"' EXIT
PE_TOKEN="ghp_$(printf 'Ab1%.0s' 1 2 3 4 5 6 7 8 9 10 11 12)"
printf 'first line\nGITHUB token here: %s\nlast line\n' "$PE_TOKEN" > "$PE_DIR/notes.txt"
printf 'nothing to see\nat all\n' > "$PE_DIR/clean.txt"
printf 'already masked: <REDACTED:40>\n' > "$PE_DIR/masked.txt"

check 2 "cat $PE_DIR/notes.txt"                 'cat of a file holding a token'
check 2 "head -n 5 $PE_DIR/notes.txt"           'head -n 5 of it'
check 2 "sed -n '1,3p' $PE_DIR/notes.txt"       'sed -n of it'
check 2 "cat < $PE_DIR/notes.txt"               'cat < of it'
check 2 "ls && cat \"$PE_DIR/notes.txt\""       'a quoted path, second sub-command'
check 0 "cat $PE_DIR/clean.txt"                 'cat of a clean file'
check 0 "cat $PE_DIR/masked.txt"                'a file that is already masked'
check 0 "cat $PE_DIR/clean.txt > $PE_DIR/notes.txt" 'the file only written to'
check 0 "sed -i 's/x/y/' $PE_DIR/notes.txt"     'sed -i edits, prints nothing'
check 0 "rg token $PE_DIR/notes.txt"            'grep family prints matches only'
check 0 "cat $PE_DIR/missing.txt"               'a file that does not exist'
check 0 "wc -l $PE_DIR/notes.txt"               'not a reader'
# Only the printed lines count: the token is on line 2 of 3.
check 0 "head -1 $PE_DIR/notes.txt"             'head -1 stops before the token'
check 0 "tail -n 1 $PE_DIR/notes.txt"           'tail -n 1 starts after it'
check 0 "sed -n '3,3p' $PE_DIR/notes.txt"       'sed -n of a clean range'
check 2 "head -n 2 $PE_DIR/notes.txt"           'head -n 2 reaches it'
check 2 "tail -2 $PE_DIR/notes.txt"             'tail -2 reaches it'
check 2 "tail -n +2 $PE_DIR/notes.txt"          'tail -n +2 starts on it'
check 2 "sed -n '2p' $PE_DIR/notes.txt"         'sed -n of the line itself'
echo
echo "the Read tool — a path from the credential-store list"
# check_read <expected-exit> <path> [label]: the payload the Read tool sends.
check_read() {
    local want="$1" path="$2" label="${3:-Read $2}" got payload
    payload="$(jq -nc --arg p "$path" '{tool_name:"Read", tool_input:{file_path:$p}}')"
    # shellcheck disable=SC2086
    if [ -n "$SERVER" ] && [ -z "$CHECK_TIMEOUT" ]; then
        printf '%s\n' "$payload" >&"${PW[1]}"
        read -r got <&"${PW[0]}"
    elif [ -n "$RUNNER" ]; then
        printf '%s' "$payload" | $RUNNER "$GUARD" >/dev/null 2>&1; got=$?
    else
        printf '%s' "$payload" | "$GUARD" >/dev/null 2>&1; got=$?
    fi
    if [ "$got" = "$want" ]; then
        pass=$((pass + 1)); printf '  ok    %-52s exit=%s\n' "$label" "$got"
    else
        fail=$((fail + 1)); printf '  FAIL  %-52s exit=%s (expected %s)\n' "$label" "$got" "$want"
    fi
}
check_read 2 /srv/app/.env
check_read 2 /srv/app/.env.production
check_read 2 /home/user/.aws/credentials
check_read 2 /home/user/.ssh/id_ed25519
check_read 2 /etc/ssl/private/server.key
check_read 0 /srv/app/.env.example
check_read 0 /srv/app/README.md
check_read 0 /home/user/.ssh/config
check_read 0 "$PE_DIR/notes.txt"    'Read of a fixture file stays allowed'

echo
echo "a prompt — files attached with @ (UserPromptSubmit)"
# check_prompt <block|allow> <prompt> [label]: Claude Code's UserPromptSubmit
# payload. The verdict is JSON on stdout ({"decision":"block"}), not an exit
# code, so these cases run one process each instead of through the pwsh server,
# which answers with exit codes only.
check_prompt() {
    local want="$1" text="$2" label="${3:-$2}" out got payload
    payload="$(jq -nc --arg p "$text" --arg c "$PE_DIR" \
        '{hook_event_name:"UserPromptSubmit", prompt:$p, cwd:$c}')"
    # shellcheck disable=SC2086
    if [ -n "$RUNNER" ]; then
        out="$(printf '%s' "$payload" | $RUNNER "$GUARD" 2>/dev/null)"
    else
        out="$(printf '%s' "$payload" | "$GUARD" 2>/dev/null)"
    fi
    got="$(printf '%s' "$out" | jq -r '.decision // empty' 2>/dev/null)"
    [ -n "$got" ] || got=allow
    if [ "$got" = "$want" ]; then
        pass=$((pass + 1)); printf '  ok    %-52s %s\n' "$label" "$got"
    else
        fail=$((fail + 1)); printf '  FAIL  %-52s %s (expected %s)\n' "$label" "$got" "$want"
    fi
}
# The token is assembled at run time: no line of this file has its shape.
printf 'api_hash %s:%s%s\n' 1234567890 AA abcdefghijklmnopqrstuvwxyzABCDEFG > "$PE_DIR/tg.txt"
printf 'nothing secret here\n' > "$PE_DIR/plain.md"
printf 'A=1\n' > "$PE_DIR/.env"
check_prompt block "@$PE_DIR/tg.txt what is in it"        '@file holding a token'
check_prompt block "look at @tg.txt please"               '@relative path, resolved in cwd'
check_prompt block "@\"$PE_DIR/tg.txt\", is it right?"     '@"quoted path" with punctuation after'
check_prompt block "@$PE_DIR/tg.txt#L1-2"                 '@file with a #L line range'
check_prompt block "@$PE_DIR/.env"                        '@.env by name alone'
check_prompt allow "@$PE_DIR/plain.md summarise"          '@file with nothing secret'
check_prompt allow "write to user@$PE_DIR/tg.txt"         'user@host is not an attachment'
check_prompt allow "@$PE_DIR/missing.txt"                 '@path that does not exist'
check_prompt allow "no attachment in this prompt"          'a prompt with no @'
echo
[ "$skip" -gt 0 ] && printf 'skipped %d (ONLY=%s)\n' "$skip" "$ONLY"
printf 'passed %d, failed %d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
