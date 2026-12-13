"""The approval flow for a gated tool call: bind, ask the human, ask the key, verify.

Order matters:
  0. take the approval lock: only one approval in flight, so dialogs cannot stack
     (a second caller waits; the hook's own timeout turns a long wait into a deny)
  1. not enrolled (or unreadable store)  -> deny, no dialog (nothing could approve)
  2. bind the action to a fresh nonce    -> the challenge
  3. dialog showing the full action      -> Deny / close / timeout / error = deny, no key call
  4. key assertion over the challenge, verified against this in-memory binding
Only a verified tap returns allow. Everything else is a deny.
HookTimeout / HookTerminated are not caught here; decide() turns them into a deny.
"""

from __future__ import annotations

from typing import Any, Callable

from tapgate import fido, prompt
from tapgate.binding import BindingError, bind
from tapgate.fido import FidoError, Store
from tapgate.hook import Decision, allow, deny
from tapgate.prompt import PromptError


def make_gate(
    store: Store | None = None,
    confirm: prompt.Confirm | None = None,
    auth_factory: Callable[[], fido.Authenticator] | None = None,
    dialog_seconds: int = prompt.DIALOG_SECONDS,
) -> Callable[[dict[str, Any]], Decision]:
    """Build the gate policy.evaluate calls for gated commands.

    Arguments default to the real store, dialog and key, looked up at call time.
    """

    def gate(event: dict[str, Any]) -> Decision:
        st = store or Store()
        ask = confirm or prompt.confirm_osascript
        open_key = auth_factory or fido.open_authenticator
        with st.approval_lock():
            try:
                st.load_credential()
                st.load_counter()
            except FidoError as exc:
                return deny(f"tapgate: not ready to approve ({exc}); enroll with `python -I -m tapgate enroll` from the installed venv")
            try:
                binding = bind(event)
            except BindingError as exc:
                return deny(f"tapgate: cannot bind action ({exc})")
            try:
                title, body = prompt.build_message(binding)
                if not ask(title, body, dialog_seconds):
                    return deny("tapgate: denied at the prompt")
            except PromptError as exc:
                return deny(f"tapgate: {exc}")
            try:
                approval = fido.approve(open_key(), binding, st)
            except FidoError as exc:
                return deny(f"tapgate: key approval failed ({exc})")
            return allow(
                f"tapgate: tap verified (signCount {approval.counter}, fingerprint {approval.challenge[:8]})"
            )

    return gate
