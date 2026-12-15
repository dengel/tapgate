# Tapgate v1 stabilization

V1 is an advisory approval hook for supervised Claude Code sessions on macOS. The goal is to make approval predictable, failures safe, and upgrades recoverable. Keep the [known gaps](README.md#known-gaps) visible when describing what v1 protects.

## P0 — Fix before calling v1 stable

- [x] **Honor cancellation during audit logging.** A verified tap can still produce `allow` if a timeout or termination lands inside the broad exception handler in [Store.audit](src/tapgate/fido.py). Reproduce both cases with the software key in [the gate tests](tests/test_gate.py). Raise `HookTimeout` and `HookTerminated` from inside the audit block and assert that the hook denies each request. Propagate both exceptions, keep the advanced counter, and test that an ordinary log write failure remains best effort.
- [ ] **Keep the last working installation during upgrades.** [The installer](scripts/install.sh) clears the active venv before installing dependencies. Build and smoke-test a new release in its own directory, then switch the launcher and release metadata together. Extend [installer tests](tests/test_install.py) to simulate a failed download, package build and import check. In each case the previous hook must still run and `INSTALLED_FROM` must still identify it. Verify a successful upgrade and document rollback.
- [ ] **Verify the installed hook end to end.** Have a human run the [installation steps](README.md#install-and-use) with a real key, a disposable repository and a local bare remote. Record the macOS, Python, Claude Code and key versions. Confirm that one approved push updates the expected ref and that denial, dialog timeout, missing or wrong key, and a failed launcher leave it unchanged. Confirm that a second simultaneous request waits and needs its own approval.

## P1 — Reduce friction and make releases repeatable

- [ ] **Measure unnecessary prompts.** Add a small fixture of routine commands to [policy tests](tests/test_policy.py). Include `rg 'git push' README.md` and `git commit -m 'fix push notification layout'`, both currently gated. Record which prompts are intentional. Only narrow a rule when the real-shell tests still catch executable pushes. Avoid expanding the shell parser without a concrete regression.
- [ ] **Check the dialog on real displays.** Verify that the destination, end of the command, extra parameters and sandbox warning remain readable near the 1,500-character limit. Try long unbroken strings and scaled displays. If content clips, adjust the display or reject the request. Verify that Enter and Escape deny.
- [ ] **Keep timeout guidance consistent.** The [settings example](docs/settings.example.json) uses 70 seconds with `onFailure: "block"`. The hook deadline is 55 seconds. Update the stale 60-second comment in [hook.py](src/tapgate/hook.py) and extend [documentation tests](tests/test_docs.py) to check the deadline margin and failure setting.
- [ ] **Record release evidence.** Run `.venv/bin/python -m pytest -q` on the candidate commit. Record the commit, test results, shell coverage, manual checks and unresolved limitations in release notes. Keep commands containing secrets and raw approval logs out of those notes.

## Separate project — Tapgate Broker

Work on `tapgate-broker` is underway separately. Its first milestone simulates an approved Git ref update offline. The longer-term design puts credentials under a dedicated OS identity and binds approval to a specific repository, destination, ref, and old and new commit IDs. Enforcement depends on the agent having no other write path.

- [ ] Link the broker repository here and in the README once its GitHub location is confirmed.
- [ ] When the broker has a usable client, document how the two projects can coexist and which component performs the push. Keep v1 installable and testable on its own.

Broker delivery is independent of the v1 release. Keep credential custody, service installation and the broker protocol in the broker project.
