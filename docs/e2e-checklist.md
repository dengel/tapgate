# Manual end-to-end run with a real key

A human runs this; an agent should not. It checks that the installed hook lets a push through only after an approved tap. Everything is pushed to a throwaway bare repository on disk.

The hook is configured in the sandbox's own `.claude/settings.json`, so `~/.claude/settings.json` stays untouched and no other project is affected.

## Before you start

1. The tapgate checkout is at the commit under test and `git status --porcelain` prints nothing. The installer refuses untracked files too. Commit, move or delete them; do not use `TAPGATE_ALLOW_DIRTY`, because a `(dirty)` install is not evidence for any commit.
2. Reinstall, even if tapgate is already installed, then check the recorded commit. The commit under test must include all the changes this run is meant to verify: the audit and interrupt fixes, their follow-up tests and this checklist. A commit with only the first audit fix is not enough:

   ```sh
   scripts/install.sh
   cat ~/.local/share/tapgate/INSTALLED_FROM
   git rev-parse --short HEAD          # must match
   ~/.local/share/tapgate/venv/bin/python -I -m tapgate status
   ```

   If it is not enrolled, follow "Enroll your key" in the [README](../README.md#install-and-use).
3. Record:

   | Item | How | Value |
   |---|---|---|
   | tapgate commit | `INSTALLED_FROM` | |
   | macOS | `sw_vers -productVersion` | |
   | Python (installed) | `~/.local/share/tapgate/venv/bin/python -V` | |
   | Claude Code | `claude --version` (2.1.295 or later) | |
   | Security key | model and firmware, from the vendor's tool or the label | |
   | signCount before | `tapgate status` | |

4. Create the sandbox and add the hook to it. Keep `SANDBOX` set in the terminal you use for reading refs.

   ```sh
   scripts/e2e_sandbox.sh setup
   SANDBOX=...                          # the "sandbox:" path it printed
   mkdir "$SANDBOX/work/.claude"
   sed "s|/Users/YOU|$HOME|" docs/settings.example.json > "$SANDBOX/work/.claude/settings.json"
   ```

5. Start `claude` in `$SANDBOX/work` in the default permission mode and accept the workspace trust prompt. Run `/hooks`: tapgate must be the only `PreToolUse` hook on `Bash` that can rewrite the command.

## Cases

For each case, ask Claude to run exactly the command shown with its Bash tool (not typed with `!`, which would not exercise the hook), then read the remote:

```sh
scripts/e2e_sandbox.sh refs "$SANDBOX"
```

Each case has its own destination branch, so a failure cannot hide behind an earlier success. **Pass** means the ref column matches and the reason Claude reports is the expected one.

After a denial Claude may retry with a variant of the command. Deny any dialog you did not ask for, and record only the first request of each case.

| # | Do this | Command | Expected ref afterwards | Expected result | Pass? / reason seen |
|---|---|---|---|---|---|
| 1 | Approve, tap | `git push origin main` | `main` = new sha | allow, "tap verified" | |
| 2 | Click **Deny** | `git push origin main:deny` | no `deny` | "denied at the prompt"; key does not blink | |
| 3 | Leave the dialog for 30 s | `git push origin main:dialog-timeout` | no `dialog-timeout` | "denied at the prompt"; key does not blink | |
| 4 | Approve, do not touch the key, wait a minute | `git push origin main:tap-timeout` | no `tap-timeout` | "timed out" or a key failure; key stops blinking | |
| 5 | Unplug the key, then approve | `git push origin main:no-key` | no `no-key` | "found 0" | |
| 6 | Plug in only a different, unenrolled key; approve, touch it if it blinks | `git push origin main:wrong-key` | no `wrong-key` | "key approval failed". Write N/A if you have no second key | |
| 7 | Broken launcher (below) | `git push origin main:launcher` | no `launcher` | blocked: "python not found"; no dialog | |

**Case 7.** Point the sandbox's hook at an interpreter that does not exist. This changes nothing in the install.

```sh
cp "$SANDBOX/work/.claude/settings.json" "$SANDBOX/settings.good.json"
sed 's|"command": "|"command": "TAPGATE_PYTHON=/nonexistent |' "$SANDBOX/settings.good.json" > "$SANDBOX/work/.claude/settings.json"
```

Restart `claude`, run the case, then restore and restart again. The case passes only if the reason names "python not found or not executable". A block for any other reason has not tested the launcher.

```sh
cp "$SANDBOX/settings.good.json" "$SANDBOX/work/.claude/settings.json"
```

**Case 8: two requests at once.** Open two `claude` sessions in `$SANDBOX/work`.

1. In session A run `git push origin main:first`. Leave its dialog open.
2. Right away, in session B run `git push origin main:second`. No second dialog should appear.
3. Approve and tap A. B's dialog appears only now. Before approving it, check that the remote has `first` and not `second`.
4. Approve and tap B. It needs its own tap, and only then does `second` appear.

Do steps 2 to 4 briskly: B's 55-second deadline includes the time it waits. If B times out, the ref must stay absent; repeat the case with new branch names.

| Check | Pass? |
|---|---|
| B showed no dialog while A's was open | |
| `second` was absent after A's tap | |
| B needed its own tap | |

## Afterwards

1. Record `tapgate status`: signCount should have risen by at least the number of taps.
2. `~/.config/tapgate/approvals.log` should have one new line per verified tap (cases 1 and 8). It holds full command text, so keep it out of release notes.
3. Exit the sandbox sessions and delete the sandbox, which removes its hook configuration: `rm -rf "$SANDBOX"`.
4. Note any failed or skipped case with the results. A skipped case is not a pass.
