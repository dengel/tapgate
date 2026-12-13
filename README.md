# tapgate

A YubiKey/FIDO2-gated approval layer for Claude Code `PreToolUse` hooks.

**Goal:** make selected tool calls (first target: `git push`) require a physical tap on a hardware key before the hook approves them.

**Threat model (v1 is advisory):** it guards against a prompt-injected or misbehaving agent that runs as your user and cannot touch the key. Against a same-user agent that is actively working around it, v1 is a speed bump, not a wall. It is defeated by:

- same-user writes to `~/.claude/settings.json` (removing the hook), the hook script, `.venv/site-packages` (`tapgate`, `fido2`), or the credential store;
- push paths the Bash hook never sees: a script file, a git alias, or another tool.

Real enforcement needs the v2 broker: a separate process, running as a different user, holds the secrets an action needs (e.g. the git push token) and releases them only after a valid signed approval. Out of scope: an attacker who holds your key.

**Failure behavior:** the hook code turns every error, bad signature, or missing key into a deny. A hook timeout only blocks the call if you use the shipped settings (`timeout: 60`, `onFailure: "block"`); otherwise Claude Code lets the call proceed.

Status: early development.

## Audit log

Approvals are appended to `~/.config/tapgate/approvals.log` (directory 0700, file 0600). It holds the **full command text** you approved, so treat it as sensitive. Credentials embedded in URLs (`https://user:token@host/...`) are replaced with `***` before writing. Other secrets in a command (tokens in arguments or headers, environment values) are not redacted. Every entry also records `auth_data` and `signature` (hex), so a checker can re-verify it against the enrolled public key: the signature is over `auth_data || challenge`. If nothing was redacted (`"redacted": false`) the entry includes `canonical`, the exact signed bytes, and `sha256(canonical) == challenge` ties the signature to the action. If something was redacted (`"redacted": true`), `canonical` is omitted: the entry proves the key signed that challenge at that counter, but not which action it was. An entry means "the key signed this challenge". It does not mean the tool call ran: a later timeout, signal or error can still have denied the call after the tap, and Claude Code may still refuse it. The log is for humans and later audits only: tapgate never reads it to decide anything.

## Using the approval

When a gated command (first target: `git push`) is about to run, tapgate shows a dialog with the tool, directory, a short session id, a short fingerprint of the challenge, and the full command (control and bidi characters are shown as escapes). Everything the key signs is shown: the command, then every other `tool_input` field as an escaped `key: value` line (so `dangerouslyDisableSandbox`, `timeout`, `run_in_background` and the rest are visible), a **WARNING: runs OUTSIDE the sandbox** line when the sandbox is disabled, and the agent's `description` labelled as unverified. Only one approval is in flight at a time; a second request waits for the first. Only the button **Tap key to approve** goes on to the key; **Deny** (the default button), closing the dialog, or a timeout denies without touching the key. Commands whose escaped text is longer than 1500 characters are denied rather than shown truncated, so a gated command with a long heredoc commit message is denied; shorten it or use a file (`git commit -F`).

A tap is user presence only. The key signs a hash and shows nothing. **Only tap when you clicked approve yourself and read the command in the dialog.** The physical tap is the factor; the dialog is the display.

## Known gaps

The policy is text matching on the Bash command. That is **not sound against a same-user agent that is trying to get around it**: an obfuscated or indirect push can bypass it. Over-gating is accepted; under-gating is the bug, but it cannot be ruled out. Paths not covered:

- a same-user agent with Accessibility / UI-scripting rights can click "Tap key to approve" itself, and then the key blinks for a tap you did not ask for; this is why you only tap after clicking approve yourself and reading the command;
- git aliases outside the subcommand rule (any subcommand not on the non-transmitting allowlist is gated, but aliases defined in config and invoked from a script are not seen);
- script files, `make` targets and anything else that pushes from inside another file;
- interpreters (python, node, ruby, perl, ...) are gated only when the command text mentions git; a script file that does the push is not seen;
- `gh api`, `gh repo sync` and other CLIs that push, and direct HTTPS calls to the forge API;
- git hooks (a `commit` or `fetch` can trigger a hook that pushes), and config files edited directly rather than through `git config`: `git diff --ext-diff` and `git rebase -i` run programs named in config (`diff.external`, `sequence.editor`), and they are not gated;
- cross-call state: if the Bash tool keeps shell state between calls, an `export GIT_*=`, alias or function defined in an earlier call that contains no git text changes what a later plain git command does (same class as the renamed-binary gap);
- a renamed, copied or symlinked git binary that is later run without the text `git` appearing in the same command (for example `./g send-pack` after the link was made in an earlier call), and remote or unknown runners (`ssh`, `tmux`, `uv run`, `npx`, ...), which are gated only when the command text mentions git.

`git config` writes are gated; only the explicit read forms (`--get`, `--get-all`, `--get-regexp`, `--list`/`-l`) pass. `git fetch/pull/clone` options that run commands or inject config (`--upload-pack`, `-u`, `--receive-pack`, `--exec`, `-c`, `--config`), unrecognised merge strategies, `bisect run`, and `GIT_*=` environment assignments alongside a git mention are gated.

A `passthrough` outcome means tapgate stays out of the way. In auto, acceptEdits and bypass permission modes, or under a `Bash(*)` allow rule, passthrough runs **without any prompt**, so Claude Code's own prompt is not a defense here.

## License

MIT. See [LICENSE](LICENSE).
