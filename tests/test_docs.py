"""The README must keep saying the things the security argument depends on."""

from pathlib import Path

README = (Path(__file__).resolve().parent.parent / "README.md").read_text()


def test_install_is_the_installer_script_and_never_editable():
    assert "scripts/install.sh" in README
    assert "Never point the hook at a dev checkout or an editable install" in README
    assert "~/.local/share/tapgate" in README


def test_only_updatedInput_hook_rule_is_documented():
    assert "only `PreToolUse` hook on `Bash` that can return `updatedInput`" in README


def test_settings_snippet_matches_the_example_file():
    import json

    snippet = README.split("```json")[1].split("```")[0]
    example = (Path(__file__).resolve().parent.parent / "docs" / "settings.example.json").read_text()
    assert json.loads(snippet) == json.loads(example)


def test_known_gaps_are_present():
    for needle in ("Known gaps", "not sound against a same-user agent", "Accessibility", "Audit log", "1500"):
        assert needle in README


def test_install_from_a_clean_reviewed_commit_is_documented():
    assert "clean, reviewed commit" in README and "INSTALLED_FROM" in README and "TAPGATE_ALLOW_DIRTY=1" in README


def test_hook_deadline_is_inside_the_example_timeout_and_failure_blocks():
    import json

    from tapgate.hook import SELF_TIMEOUT_SECONDS

    example = (Path(__file__).resolve().parent.parent / "docs" / "settings.example.json").read_text()
    handler = json.loads(example)["hooks"]["PreToolUse"][0]["hooks"][0]
    assert handler["timeout"] - SELF_TIMEOUT_SECONDS >= 10  # room for interpreter startup
    assert handler["onFailure"] == "block"
