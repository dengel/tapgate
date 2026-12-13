# tapgate

A YubiKey/FIDO2-gated approval layer for Claude Code `PreToolUse` hooks.

**Goal:** make selected tool calls (first target: `git push`) require a physical tap on a hardware key before the hook approves them.

**Threat model (v1 is advisory):** it guards against a prompt-injected or misbehaving agent that runs as your user and cannot touch the key. Against a same-user agent that is actively working around it, v1 is a speed bump, not a wall. It is defeated by:

- same-user writes to `~/.claude/settings.json` (removing the hook), the hook script, the installed venv `~/.local/share/tapgate/venv` and the launcher beside it (`tapgate`, `fido2`), or the credential store;
- push paths the Bash hook never sees: a script file, a git alias, or another tool.

An attacker who holds your key is outside the v1 threat model.

**Tapgate Broker** (`tapgate-broker`) is under development as a separate project with its own repository planned. The design gives a dedicated OS account exclusive access to the push credential. The broker would perform the approved push itself and return the result while keeping the credential private. Tapgate v1 works independently and provides no such isolation.

**Failure behavior** — The hook denies invalid signatures and missing keys. Keep `onFailure: "block"` in the [example settings](docs/settings.example.json) so Claude Code blocks a failed or timed-out hook. The example allows 70 seconds for the hook, which sets its own 55-second deadline.

**Status** — Early development. See the [v1 stabilization checklist](TODO.md) for release criteria and a known issue with cancellation during audit logging.

## Audit log

Approvals are appended to `~/.config/tapgate/approvals.log` (directory 0700, file 0600). It holds the **full command text** you approved, so treat it as sensitive. Credentials embedded in URLs (`https://user:token@host/...`) are replaced with `***` before writing. Other secrets in a command (tokens in arguments or headers, environment values) are not redacted. Every entry also records `auth_data` and `signature` (hex), so a checker can re-verify it against the enrolled public key: the signature is over `auth_data || challenge`. If nothing was redacted (`"redacted": false`) the entry includes `canonical`, the exact signed bytes, and `sha256(canonical) == challenge` ties the signature to the action. If something was redacted (`"redacted": true`), `canonical` is omitted: the entry proves the key signed that challenge at that counter, but not which action it was. An entry means "the key signed this challenge". It does not mean the tool call ran: a later timeout, signal or error can still have denied the call after the tap, and Claude Code may still refuse it. The log is for humans and later audits only: tapgate never reads it to decide anything.

## Install and use

Requires macOS and Python 3.11+. These are your steps; nothing here edits your Claude Code settings for you, and an agent should not run them.

1. **Install** with the installer script, run by you from a checkout:

   ```sh
   scripts/install.sh
   ```

   It creates `~/.local/share/tapgate/venv`, installs the dependencies from `requirements.lock` (exact versions, sha256 hashes, `pip install --require-hashes --no-deps -r requirements.lock`), then installs this repository with a non-editable `pip install --no-deps --no-build-isolation .`, and copies `bin/tapgate-hook` to `~/.local/share/tapgate/bin/tapgate-hook`. Re-run it to update; to change the location set `TAPGATE_PREFIX`, and to pick the interpreter set `TAPGATE_INSTALL_PYTHON` (the default is the one the repo's `.venv` uses, else `python3`). If `requirements.lock` is missing or has no hashes the installer refuses; it never falls back to an unpinned install. `--no-build-isolation` is deliberate: with build isolation pip would fetch the build backend (`setuptools`) outside the hash check, so `setuptools` is pinned in the lock instead and is used from there (it stays in the venv; it is hash-checked like the rest).

   Install from a **clean, reviewed commit**. The installer copies the working tree, so it refuses to run if `git status` shows any uncommitted or untracked change, or if the directory is not a git checkout (override only with `TAPGATE_ALLOW_DIRTY=1`, which records `(dirty)` or `unknown`). The installed commit is printed and written to `~/.local/share/tapgate/INSTALLED_FROM`.

   **Never point the hook at a dev checkout or an editable install** (`pip install -e`, the repo `.venv`). The hook would then run code that an agent working in that checkout can edit, and edits made with the Edit tool are not seen by the Bash hook. The installed copy under `~/.local/share/tapgate` is the code the hook runs. The launcher in a source checkout has no `venv` beside it and fails closed (exit 2).

2. **Enroll your key** (one touch; a non-resident ES256 credential for the rpId `tapgate.local` is created and its id and public key are stored in `~/.config/tapgate/`, never in the repo):

   ```sh
   ~/.local/share/tapgate/venv/bin/python -I -m tapgate enroll   # prints "Touch your security key to enroll..."
   ~/.local/share/tapgate/venv/bin/python -I -m tapgate status   # enrolled?, credential id prefix, signCount; never touches the key
   ```

   `enroll --overwrite` replaces an existing credential. With no credential, every gated command is denied.

3. **Add the hook** to `~/.claude/settings.json` (or a project's `.claude/settings.json`) by copying the entry from [`docs/settings.example.json`](docs/settings.example.json) and replacing `/Users/YOU` with your home directory. Leaving the placeholder blocks every Bash call, which is the safe failure.

   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash",
           "hooks": [
             {
               "type": "command",
               "command": "/Users/YOU/.local/share/tapgate/bin/tapgate-hook",
               "timeout": 70,
               "onFailure": "block"
             }
           ]
         }
       ]
     }
   }
   ```

   Field names are from the Claude Code hooks reference (https://code.claude.com/docs/en/hooks.md, checked against Claude Code 2.1.332): `hooks.PreToolUse[].matcher` (here the tool name `Bash`), and in each handler `type: "command"`, `command`, `timeout` (seconds) and `onFailure` (`"continue"` or `"block"`, Claude Code 2.1.295 or later; see "Block the action when a hook fails"). Without `onFailure: "block"` a crashed or timed-out hook lets the tool call go ahead. `timeout: 70` sits above tapgate's own 55-second deadline plus interpreter startup.

   **tapgate must be the only `PreToolUse` hook on `Bash` that can return `updatedInput`.** If another hook rewrites the command after (or before) tapgate runs, Claude Code would execute a command other than the one you approved. Keep other Bash hooks to observation or blocking.

   `bin/tapgate-hook` runs `python -I -m tapgate hook` from `/` (the installed venv unless `TAPGATE_PYTHON` is set, which must be an absolute path). Isolated mode matters: the hook's working directory is the agent's project, and without `-I` a `tapgate/` or `fido2/` directory there, or `PYTHONPATH`, would be imported instead of the real code. The hook itself refuses to run unless Python is in isolated mode, and a bare `python -m tapgate` prints usage and exits 2. The launcher forwards TERM, HUP and INT to the child and blocks, and turns every nonzero exit, including a missing interpreter, a crash before tapgate starts, or death by signal, into exit 2, which blocks.

4. **What a tap looks like.** When Claude runs a gated command (first target: `git push`), a dialog appears with the full command and parameters. Click **Tap key to approve**, then touch the key while it blinks. Anything else (Deny, closing the dialog, waiting too long, a wrong or missing key) denies. An approved call runs without Claude Code's own permission prompt, so only click approve for commands you have read.

5. **Remove it.** Delete the hook entry from your settings. Optionally delete `~/.local/share/tapgate/` (the installed copy) and `~/.config/tapgate/` (credential, counter, audit log). The credential is non-resident, so nothing is stored on the key itself.

## Using the approval

When a gated command (first target: `git push`) is about to run, tapgate shows a dialog with the tool, directory, a short session id, a short fingerprint of the challenge, and the full command (control and bidi characters are shown as escapes). Everything the key signs is shown: the command, then every other `tool_input` field as an escaped `key: value` line (so `dangerouslyDisableSandbox`, `timeout`, `run_in_background` and the rest are visible), a **WARNING: runs OUTSIDE the sandbox** line when the sandbox is disabled, and the agent's `description` labelled as unverified. Only one approval is in flight at a time; a second request waits for the first. Only the button **Tap key to approve** goes on to the key; **Deny** (the default button), closing the dialog, or a timeout denies without touching the key. Commands whose escaped text is longer than 1500 characters are denied rather than shown truncated, so a gated command with a long heredoc commit message is denied; shorten it or use a file (`git commit -F`).

A tap is user presence only. The key signs a hash and shows nothing. **Only tap when you clicked approve yourself and read the command in the dialog.** The physical tap is the factor; the dialog is the display.

## Regenerating the lock

`requirements.lock` pins every dependency of the installed hook (`fido2`, `cryptography`, `cffi`, `pycparser`) and the build backend (`setuptools`) to an exact version with the sha256 of every published file. It is generated from `requirements.in` with pip-tools in a throwaway virtual environment, so no tool is added to the project's dependencies:

```sh
python3 -m venv /tmp/piptools && /tmp/piptools/bin/pip install pip-tools
/tmp/piptools/bin/pip-compile --generate-hashes --allow-unsafe --strip-extras \\
    --output-file=requirements.lock requirements.in
```

Keep the first line of `requirements.in` in step with `dependencies` in `pyproject.toml` (a test checks this). Review the diff of `requirements.lock` like code: new or changed packages and hashes are what the hook will run. To upgrade a single package use `pip-compile --upgrade-package NAME ...`. The installer uses the lock with `--require-hashes --no-deps`, then builds the package with `--no-deps --no-build-isolation`; any file whose hash does not match makes pip abort and the install fails.

## Known gaps

The policy is text matching on the Bash command. That is **not sound against a same-user agent that is trying to get around it**: an obfuscated or indirect push can bypass it. Over-gating is accepted; under-gating is the bug, but it cannot be ruled out. Paths not covered:

- a same-user agent with Accessibility / UI-scripting rights can click "Tap key to approve" itself, and then the key blinks for a tap you did not ask for; this is why you only tap after clicking approve yourself and reading the command;
- git aliases outside the subcommand rule (any subcommand not on the non-transmitting allowlist is gated, but aliases defined in config and invoked from a script are not seen);
- script files, `make` targets and anything else that pushes from inside another file;
- interpreters (python, node, ruby, perl, ...) are gated only when the command text mentions git; a script file that does the push is not seen;
- `gh api`, `gh repo sync` and other CLIs that push, and direct HTTPS calls to the forge API;
- git hooks (a `commit` or `fetch` can trigger a hook that pushes), and config files edited directly rather than through `git config`: `git diff --ext-diff` and `git rebase -i` run programs named in config (`diff.external`, `sequence.editor`), and they are not gated;
- the virtualenv and the repository checkout are writable by a same-user agent (this is the "same-user writes" case in the threat model above, not a separate gap). Shadowing by files in the agent's working directory or by `PYTHON*` environment variables is NOT a gap: the hook runs isolated from `/`;
- cross-call state: if the Bash tool keeps shell state between calls, an `export GIT_*=`, alias or function defined in an earlier call that contains no git text changes what a later plain git command does (same class as the renamed-binary gap);
- a renamed, copied or symlinked git binary that is later run without the text `git` appearing in the same command (for example `./g send-pack` after the link was made in an earlier call), and remote or unknown runners (`ssh`, `tmux`, `uv run`, `npx`, ...), which are gated only when the command text mentions git;
- content stored through a message sink and executed in a later call: `git commit -F - <<'EOF'` keeps its message in `.git/COMMIT_EDITMSG` and the log, and a later, separate command can read it back and run it (the same class as the script-file gap; within one command it is gated, see below).

`git config` writes are gated; only the explicit read forms (`--get`, `--get-all`, `--get-regexp`, `--list`/`-l`) pass. `git fetch/pull/clone` options that run commands or inject config (`--upload-pack`, `-u`, `--receive-pack`, `--exec`, `-c`, `--config`), unrecognised merge strategies, `bisect run`, and `GIT_*=` environment assignments alongside a git mention are gated.

**Heredocs.** Here-document bodies are cut out of the command before it is analysed, so a Python or text body is not mistaken for a pile of shell commands. What a body is depends on the command that receives it, and "data" is the exception, not the default:

- **Data** only for an allowlisted message sink: `git commit`/`tag`/`notes` reading the message from stdin (`-F -`, `--file=-`, `-F /dev/stdin`), `gh ... --body-file -`, or a plain `cat` with no output redirect, pipe, `tee`, `dd` or executor anywhere in the command. **The invariant: a heredoc body is exempt only for a lone, final message-sink command.** A sink stores its body and a later command can read it back and run it (`git commit -F - <<'EOF' && cat .git/COMMIT_EDITMSG > p && ./p`), and a redirect or group around `cat` turns it into a file write (`( cat <<'EOF' ) > p`, `cat <<'EOF' 1<>p`). So the exemption needs: no `>` anywhere in the command (which also rules out `<>`), no unquoted group, subshell or backtick, and nothing after the sink except the closing `)"` of `"$(cat <<'EOF' ... EOF)"`: no later command on its line, none after the terminator. Commands before the sink are fine (`git add -A && git commit -m "$(cat <<'EOF' ...)"`). Anything else is analysed as a script. New sinks must be added deliberately, in `_receiver_kind`. An unquoted delimiter leaves `$( )` and backticks live, so those are still analysed.
- **Interpreter** (`python`, `node`, `ruby`, `perl`, `osascript`, ...): gated if the body mentions git; the body is not treated as shell lines.
- **Everything else** (`cat`/`tee`/`dd` with a redirect, `at`, `batch`, `ssh`, a shell, unknown commands): the body might be written to a file and run, or handed to a shell, so it is analysed as a script. A body line that starts with a glob, bracket or variable (a possible command word, for example a markdown `* bullet`) therefore gates; plain prose and code lines pass.

The scanner follows shell quoting, comments, `$'...'`, `${...}`, command substitutions and backticks, and falls back to the raw, over-gating checks whenever it is unsure: an unterminated heredoc, `<<` near arithmetic or `[[ ]]`, inside `${...}` or after a `#` on the same line, and any body inside `$( )` or backticks that contains `)` or a backtick (bash 3.2, the macOS `/bin/bash`, ends the substitution at that `)` while zsh does not; a commit message with parentheses therefore takes the raw path, where "git" together with "push" in it gates). The test suite runs the hostile cases under `/bin/zsh`, `/bin/bash` (3.2), Homebrew bash and `sh` with a stub `git`, and requires the policy to gate every case where any of them really runs a push. It is still a lexical approximation of the shell, not the shell: a construct it misreads in a way that hides a command is a possible bypass, which is one more reason v1 is advisory.

A `passthrough` outcome means tapgate stays out of the way. In auto, acceptEdits and bypass permission modes, or under a `Bash(*)` allow rule, passthrough runs **without any prompt**, so Claude Code's own prompt is not a defense here.

## License

MIT. See [LICENSE](LICENSE).
