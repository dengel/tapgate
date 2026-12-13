# tapgate

A YubiKey/FIDO2-gated approval layer for Claude Code `PreToolUse` hooks.

**Goal:** make selected tool calls (first target: `git push`) require a physical tap on a hardware key before the hook approves them.

**Threat model (v1 is advisory):** it guards against a prompt-injected or misbehaving agent that runs as your user and cannot touch the key. Against a same-user agent that is actively working around it, v1 is a speed bump, not a wall. It is defeated by:

- same-user writes to `~/.claude/settings.json` (removing the hook), the hook script, `.venv/site-packages` (`tapgate`, `fido2`), or the credential store;
- push paths the Bash hook never sees: a script file, a git alias, or another tool.

Real enforcement needs the v2 broker: a separate process, running as a different user, holds the secrets an action needs (e.g. the git push token) and releases them only after a valid signed approval. Out of scope: an attacker who holds your key.

**Failure behavior:** the hook code turns every error, bad signature, or missing key into a deny. A hook timeout only blocks the call if you use the shipped settings (`timeout: 60`, `onFailure: "block"`); otherwise Claude Code lets the call proceed.

Status: early development.

## License

MIT. See [LICENSE](LICENSE).
