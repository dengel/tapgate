"""Routine commands and whether the policy prompts for them.

Shared by tests/test_policy.py and scripts/false_prompt_rate.py. The set is
hand-picked to include known trouble spots, so a rate over it describes this
fixture only, not real-world use.

prompts     what is_gated() returns today (pinned; the tests fail on any change)
intentional a prompt is wanted: the command pushes, or it is something tapgate
            gates on purpose (see "Known gaps" in the README)

A false prompt is prompts and not intentional.
"""

from typing import NamedTuple


class Case(NamedTuple):
    command: str
    prompts: bool
    intentional: bool
    note: str


def _heredoc_commit(message: str) -> str:
    """The commit form Claude Code uses by default."""
    return f"git commit -m \"$(cat <<'EOF'\n{message}\nEOF\n)\""


CASES = [
    # plain routine work
    Case("ls -la", False, False, "listing"),
    Case("git status", False, False, "read"),
    Case("git diff HEAD~1", False, False, "read"),
    Case("git log --oneline | head -20", False, False, "read"),
    Case("git add -A", False, False, "local write"),
    Case("git commit -m 'fix layout'", False, False, "local write"),
    Case("git pull --rebase", False, False, "receives only"),
    Case("git fetch origin", False, False, "receives only"),
    Case("git checkout -b feature/notifications", False, False, "local write"),
    Case("git config --get user.email", False, False, "config read"),
    Case("pytest -q", False, False, "tests"),
    Case("npm run build", False, False, "build"),
    Case("rg 'TODO' src", False, False, "search"),
    Case("docker push example/app:latest", False, False, "a push, but not a git push"),
    # the word "push" or "git" as text
    Case("rg 'git push' README.md", True, False, "search for the text"),
    Case("grep -rn 'git push' docs", True, False, "search for the text"),
    Case("git commit -m 'fix push notification layout'", True, False, "message text"),
    Case("git log --grep push", True, False, "history search"),
    Case("git stash push -m wip", True, False, "local stash"),
    Case("git add src/push.py", True, False, "file name contains push"),
    Case("git checkout -b fix-push-button", True, False, "branch name"),
    Case("echo 'remember to git push'", True, False, "printed text"),
    Case("gh pr create --title Docs --body 'Explains when to git push'", True, False, "PR text"),
    Case(_heredoc_commit("Fix layout"), False, False, "heredoc commit"),
    Case(_heredoc_commit("Fix push notification layout"), False, False, "heredoc commit, says push"),
    Case(_heredoc_commit("Fix push notifications (iOS)"), True, False,
         "heredoc commit with parentheses: takes the raw path"),
    # prompts that are wanted
    Case("git push", True, True, "pushes"),
    Case("git push origin main", True, True, "pushes"),
    Case("git push --dry-run", True, True, "contacts the remote"),
    Case("git add -A && git commit -m wip && git push", True, True, "pushes"),
    Case("git config user.name Dev", True, True, "all config writes are gated on purpose"),
    Case("git submodule update --init", True, True, "submodule is not on the allowed list"),
    Case("python3 -c \"import os; os.system('git status')\"", True, True,
         "interpreter mentioning git is gated on purpose"),
]
