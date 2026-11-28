#!/usr/bin/env python3
"""
AF zone path coverage (2026-11-27).

Proves a bounded claim for the three-zone AF layout:

    For the file types the guard scans, a file under ~/af-work/inbox,
    ~/af-work/work, or ~/af-bridge/inbox gets content detection through the
    hook, with no exemption in effect, whether the path is written absolute,
    with a leading ~, or with an environment variable.

It is NOT a claim that every file in those folders is scanned. The known gaps
(unsupported extensions, extensionless files, documentation basenames, skipped
directory components, shell globs, `cd` followed by a relative path, recursive
Bash searches) are pinned in TestKnownGaps so that a change in either
direction is noticed.

Every fixture is synthetic. Paths are simulated under a temporary HOME; the
real ~/af-work and ~/af-bridge are never touched.

Run: python3 tests/test_af_zone_paths.py
"""

import json
import os
import site
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = str(Path(__file__).parent.parent / "claude-code" / "pii_guardian.py")

ZONES = ("af-work/inbox", "af-work/work", "af-bridge/inbox")

# Synthetic. An SSN is critical with a hard confidence floor, so it blocks on
# its own regardless of context or file size.
SSN = "123-45-6789"
DIRTY_ROWS = [("name", "ssn"), ("Example Student", SSN)]
CLEAN_ROWS = [("item", "quantity"), ("pencils", "12")]

TEXT_FORMATS = (".csv", ".tsv", ".txt", ".log", ".json", ".md", ".html")
BINARY_FORMATS = (".xlsx", ".pdf", ".docx")
READER_MODULE = {".xlsx": "openpyxl", ".pdf": "pymupdf", ".docx": "docx"}

_REAL_USER_BASE = site.getuserbase()

_ENV_KEYS = ("FERPA_GUARD_ALLOW", "FERPA_GUARD_CACHE", "FERPA_GUARD_STRICT",
             "FERPA_GUARD_SKIP_PATTERNS", "FERPA_GUARD_HARD_DENY",
             "PII_GUARDIAN_ALLOW")


def run_hook(tool_name, tool_input, home, env_extra=None):
    """Run the hook as Claude Code would, with a clean operator environment."""
    env = os.environ.copy()
    for k in _ENV_KEYS:
        env.pop(k, None)
    env["HOME"] = str(home)
    # The optional readers (openpyxl, pymupdf, python-docx) may live in the
    # user site-packages, which Python locates through HOME. Pin it so the
    # simulated HOME does not hide them and turn every binary read into
    # SCAN_READER_UNAVAILABLE.
    env["PYTHONUSERBASE"] = _REAL_USER_BASE
    if env_extra:
        env.update(env_extra)
    payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input})
    return subprocess.run([sys.executable, SCRIPT], input=payload,
                          capture_output=True, text=True, env=env,
                          cwd=str(home))


def audit_records(home):
    log = Path(home) / ".claude" / "logs" / "ferpa-guard-audit.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines()
            if line.strip()]


def _text_body(ext, rows):
    if ext == ".tsv":
        return "\n".join("\t".join(r) for r in rows) + "\n"
    if ext == ".json":
        keys = rows[0]
        return json.dumps([dict(zip(keys, r)) for r in rows[1:]]) + "\n"
    if ext == ".html":
        cells = "".join(
            "<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
        return f"<html><body><table>{cells}</table></body></html>\n"
    if ext == ".md":
        head = "| " + " | ".join(rows[0]) + " |\n| --- | --- |\n"
        return head + "".join("| " + " | ".join(r) + " |\n" for r in rows[1:])
    return "\n".join(",".join(r) for r in rows) + "\n"


def write_fixture(path, rows):
    """Write a synthetic fixture in the format implied by the suffix."""
    path.parent.mkdir(parents=True, exist_ok=True)
    ext = path.suffix.lower()
    if ext == ".xlsx":
        import openpyxl
        wb = openpyxl.Workbook()
        for r in rows:
            wb.active.append(list(r))
        wb.save(str(path))
    elif ext == ".pdf":
        import pymupdf
        doc = pymupdf.open()
        page = doc.new_page()
        page.insert_text((72, 72), "\n".join(", ".join(r) for r in rows))
        doc.save(str(path))
        doc.close()
    elif ext == ".docx":
        import docx
        d = docx.Document()
        for r in rows:
            d.add_paragraph(", ".join(r))
        d.save(str(path))
    else:
        path.write_text(_text_body(ext, rows))
    return str(path)


def _have(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False


class ZoneCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name).resolve()

    def tearDown(self):
        self._tmp.cleanup()

    def hook(self, tool_name, tool_input, env_extra=None):
        """Run the hook; return (result, block events this call added)."""
        before = len(audit_records(self.home))
        result = run_hook(tool_name, tool_input, self.home, env_extra)
        added = audit_records(self.home)[before:]
        return result, [r for r in added if r["action"] == "block"]

    def dirty(self, relpath):
        return write_fixture(self.home / relpath, DIRTY_ROWS)

    def dirty_text(self, relpath):
        """CSV-shaped dirty text under any name, for the gap tests."""
        path = self.home / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_text_body(".csv", DIRTY_ROWS))
        return str(path)

    def assert_blocked_on_ssn(self, outcome, what):
        result, blocks = outcome
        self.assertEqual(result.returncode, 2, msg=f"{what}: {result.stderr}")
        self.assertTrue(blocks, msg=f"no block audit event for {what}")
        self.assertIn("SSN", blocks[-1]["patterns"],
                      msg=f"{what} blocked, but not on content: {blocks[-1]}")

    def assert_allowed_unaudited(self, outcome, what):
        result, blocks = outcome
        self.assertEqual(result.returncode, 0, msg=f"{what}: {result.stderr}")
        self.assertEqual(blocks, [], msg=f"{what} wrote a block event")


class TestSupportedFormatsAreScanned(ZoneCase):
    """Dirty fixtures block on the named pattern; clean controls pass."""

    def _formats(self):
        yield from TEXT_FORMATS
        for ext in BINARY_FORMATS:
            if _have(READER_MODULE[ext]):
                yield ext

    def test_binary_readers_are_installed(self):
        """A missing reader would silently shrink the matrix below."""
        for ext, module in READER_MODULE.items():
            with self.subTest(ext=ext):
                self.assertTrue(_have(module), msg=f"{module} not installed")

    def test_dirty_fixture_blocks_on_ssn_in_every_zone(self):
        for zone in ZONES:
            for ext in self._formats():
                with self.subTest(zone=zone, ext=ext):
                    path = self.dirty(f"{zone}/roster{ext}")
                    self.assert_blocked_on_ssn(
                        self.hook("Read", {"file_path": path}), path)

    def test_clean_control_is_allowed_in_every_zone(self):
        for zone in ZONES:
            for ext in self._formats():
                with self.subTest(zone=zone, ext=ext):
                    path = write_fixture(
                        self.home / zone / f"supplies{ext}", CLEAN_ROWS)
                    self.assert_allowed_unaudited(
                        self.hook("Read", {"file_path": path}), path)

    def test_bash_cat_of_dirty_file_blocks(self):
        for zone in ZONES:
            with self.subTest(zone=zone):
                path = self.dirty(f"{zone}/roster.csv")
                self.assert_blocked_on_ssn(
                    self.hook("Bash", {"command": f"cat {path}"}), path)

    def test_native_grep_over_zone_directory_is_denied(self):
        for zone in ZONES:
            with self.subTest(zone=zone):
                self.dirty(f"{zone}/roster.csv")
                result, blocks = self.hook(
                    "Grep", {"pattern": "Example", "output_mode": "content",
                             "path": str(self.home / zone)})
                self.assertEqual(result.returncode, 2, msg=result.stderr)
                self.assertEqual(blocks[-1]["patterns"], ["GREP_SCOPE"])


class TestHomeRelativePathForms(ZoneCase):
    """A path written with ~ or $HOME reaches the same file as the absolute
    path, so it must get the same scan. Before 2026-11-27 these forms were
    left unexpanded, resolved against the working directory, found nothing,
    and were allowed."""

    def test_bash_tilde_path_blocks(self):
        for zone in ZONES:
            with self.subTest(zone=zone):
                self.dirty(f"{zone}/roster.csv")
                cmd = f"cat ~/{zone}/roster.csv"
                self.assert_blocked_on_ssn(
                    self.hook("Bash", {"command": cmd}), cmd)

    def test_bash_home_variable_path_blocks(self):
        self.dirty("af-work/inbox/roster.csv")
        for cmd in ("cat $HOME/af-work/inbox/roster.csv",
                    "cat ${HOME}/af-work/inbox/roster.csv",
                    'head -5 "$HOME/af-work/inbox/roster.csv"'):
            with self.subTest(cmd=cmd):
                self.assert_blocked_on_ssn(
                    self.hook("Bash", {"command": cmd}), cmd)

    def test_bash_other_variable_path_blocks(self):
        self.dirty("af-work/work/roster.csv")
        cmd = "cat $AF_WORK/work/roster.csv"
        outcome = self.hook("Bash", {"command": cmd},
                            env_extra={"AF_WORK": str(self.home / "af-work")})
        self.assert_blocked_on_ssn(outcome, cmd)

    def test_read_tilde_path_blocks(self):
        self.dirty("af-work/inbox/roster.csv")
        self.assert_blocked_on_ssn(
            self.hook("Read", {"file_path": "~/af-work/inbox/roster.csv"}),
            "Read ~")

    def test_grep_tilde_directory_scope_is_denied(self):
        self.dirty("af-work/inbox/roster.csv")
        result, blocks = self.hook(
            "Grep", {"pattern": "Example", "output_mode": "content",
                     "path": "~/af-work/inbox"})
        self.assertEqual(result.returncode, 2, msg=result.stderr)

    def test_grep_tilde_file_scope_blocks_on_content(self):
        self.dirty("af-work/inbox/roster.csv")
        self.assert_blocked_on_ssn(
            self.hook("Grep", {"pattern": "Example", "output_mode": "content",
                               "path": "~/af-work/inbox/roster.csv"}),
            "Grep ~ file")

    def test_tilde_clean_control_is_allowed(self):
        write_fixture(self.home / "af-work/inbox/supplies.csv", CLEAN_ROWS)
        self.assert_allowed_unaudited(
            self.hook("Bash", {"command": "cat ~/af-work/inbox/supplies.csv"}),
            "clean ~")

    def test_unset_variable_stays_literal_and_is_allowed(self):
        """An unknown variable cannot be resolved; the hook must not crash."""
        self.dirty("af-work/inbox/roster.csv")
        self.assert_allowed_unaudited(
            self.hook("Bash",
                      {"command": "cat $NOT_SET_ANYWHERE/inbox/roster.csv"}),
            "unset var")


class TestExpansionDoesNotOpenBypasses(ZoneCase):
    """The hook is not a shell. Where its reading of a path can differ from
    what the tool or shell actually opens, both readings must be scanned, and
    the splitter must not be steered into hiding a later command.
    (Security review of the first version of this change, 2026-11-28.)"""

    def test_quoted_brace_in_parameter_expansion_cannot_hide_a_command(self):
        """`${x:-'}'}` must not be closed at the quoted brace; that would
        swallow `; cat roster.csv;` into a phantom quoted string."""
        path = self.dirty("af-work/inbox/roster.csv")
        for cmd in (f"""ls ${{x:-'}}'}}; cat {path}; ls "'" """,
                    f"""ls ${{x:-"}}"}}; cat {path}; ls '"' """,
                    f"""echo ${{x:-$(echo }})}}; cat {path}"""):
            with self.subTest(cmd=cmd):
                self.assert_blocked_on_ssn(
                    self.hook("Bash", {"command": cmd}), cmd)

    def test_plain_brace_variable_after_another_command_still_blocks(self):
        self.dirty("af-work/inbox/roster.csv")
        cmd = "ls ${HOME}; cat ${HOME}/af-work/inbox/roster.csv"
        self.assert_blocked_on_ssn(self.hook("Bash", {"command": cmd}), cmd)

    def test_literal_dollar_directory_is_scanned_by_read(self):
        """Read opens the literal path. Expanding it must not replace it."""
        path = self.dirty("af-work/inbox/$X/roster.csv")
        self.assert_blocked_on_ssn(
            self.hook("Read", {"file_path": path},
                      env_extra={"X": "/nonexistent"}), path)

    def test_literal_dollar_directory_is_scanned_in_single_quotes(self):
        """Single quotes suppress shell expansion; the literal file is read."""
        path = self.dirty("af-work/inbox/$X/roster.csv")
        cmd = f"cat '{path}'"
        self.assert_blocked_on_ssn(
            self.hook("Bash", {"command": cmd},
                      env_extra={"X": "/nonexistent"}), cmd)

    def test_literal_dollar_directory_is_denied_for_grep_scope(self):
        self.dirty("af-work/inbox/$X/roster.csv")
        scope = str(self.home / "af-work/inbox/$X")
        clean = self.home / "clean"
        clean.mkdir()
        (clean / "note.py").write_text("x = 1\n")
        result, blocks = self.hook(
            "Grep", {"pattern": "Example", "output_mode": "content",
                     "path": scope}, env_extra={"X": str(clean)})
        self.assertEqual(result.returncode, 2, msg=result.stderr)

    def test_literal_dollar_file_is_scanned_for_grep_file_scope(self):
        path = self.dirty("af-work/inbox/$X/roster.csv")
        self.assert_blocked_on_ssn(
            self.hook("Grep", {"pattern": "Example", "output_mode": "content",
                               "path": path},
                      env_extra={"X": "/nonexistent"}), path)


class TestEveryReadingIsDecided(ZoneCase):
    """Second security review, 2026-11-28: hard-deny roots and mixed
    file/directory Grep scopes must consider every reading of the path."""

    def _hard_deny(self):
        root = self.home / "protected"
        root.mkdir()
        (root / "note.py").write_text("x = 1\n")
        return {"FERPA_GUARD_HARD_DENY": str(root)}

    def test_hard_deny_root_catches_home_relative_forms(self):
        env = self._hard_deny()
        cases = [
            ("Grep", {"pattern": "x", "path": "~/protected"}),
            ("Grep", {"pattern": "x", "path": "$HOME/protected",
                      "output_mode": "content"}),
            ("Read", {"file_path": "~/protected/note.py"}),
            ("Bash", {"command": "ls ~/protected"}),
            ("Bash", {"command": "ls ${HOME}/protected"}),
        ]
        for tool, tool_input in cases:
            with self.subTest(tool=tool, tool_input=tool_input):
                result, _ = self.hook(tool, tool_input, env_extra=env)
                self.assertEqual(result.returncode, 2, msg=result.stderr)

    def test_hard_deny_root_still_catches_absolute_path(self):
        env = self._hard_deny()
        result, _ = self.hook(
            "Read", {"file_path": str(self.home / "protected/note.py")},
            env_extra=env)
        self.assertEqual(result.returncode, 2, msg=result.stderr)

    def test_grep_file_reading_does_not_excuse_directory_reading(self):
        """Literal scope is a clean FILE named `$X`; expanded scope is a
        directory holding a roster. The directory reading must still be
        denied."""
        self.dirty("af-work/inbox/roster.csv")
        literal = self.home / "$X"
        literal.write_text("x = 1\n")
        result, blocks = self.hook(
            "Grep", {"pattern": "Example", "output_mode": "content",
                     "path": str(literal)},
            env_extra={"X": "af-work/inbox"})  # <home>/$X -> <home>/af-work/inbox
        self.assertEqual(result.returncode, 2, msg=result.stderr)
        self.assertEqual(blocks[-1]["patterns"], ["GREP_SCOPE"])

    def test_grep_clean_file_scope_is_still_allowed(self):
        path = write_fixture(self.home / "af-work/inbox/supplies.csv", CLEAN_ROWS)
        self.assert_allowed_unaudited(
            self.hook("Grep", {"pattern": "pencils", "output_mode": "content",
                               "path": path}), path)


class TestExemptions(ZoneCase):
    """What does and does not switch scanning off for the new paths."""

    def test_legacy_pii_guardian_allow_is_inert(self):
        """The pre-rename variable must not exempt the new paths."""
        for zone in ZONES:
            with self.subTest(zone=zone):
                path = self.dirty(f"{zone}/roster.csv")
                zone_dir = str(self.home / zone) + "/"
                self.assert_blocked_on_ssn(
                    self.hook("Read", {"file_path": path},
                              env_extra={"PII_GUARDIAN_ALLOW": zone_dir}), path)

    def test_allow_for_old_afri_paths_does_not_reach_new_paths(self):
        """The stale value seen in live sessions on 2026-11-27."""
        path = self.dirty("af-work/work/roster.csv")
        stale = (f"{self.home}/clients/AFRI/inbox/,"
                 f"{self.home}/clients/AFRI/work/")
        for var in ("PII_GUARDIAN_ALLOW", "FERPA_GUARD_ALLOW"):
            with self.subTest(var=var):
                self.assert_blocked_on_ssn(
                    self.hook("Read", {"file_path": path},
                              env_extra={var: stale}), path)

    def test_ferpa_guard_allow_is_the_real_exemption(self):
        """Documents the live switch so nobody sets it for a zone by accident."""
        path = self.dirty("af-work/inbox/roster.csv")
        zone_dir = str(self.home / "af-work/inbox") + "/"
        result, blocks = self.hook("Read", {"file_path": path},
                                   env_extra={"FERPA_GUARD_ALLOW": zone_dir})
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertEqual(blocks, [])
        self.assertEqual([r["action"] for r in audit_records(self.home)],
                         ["bypass"])

    def test_empty_allow_file_exempts_nothing(self):
        path = self.dirty("af-bridge/inbox/roster.csv")
        claude_dir = self.home / ".claude"
        claude_dir.mkdir()
        (claude_dir / "ferpa-guard-allow.txt").write_text("")
        self.assert_blocked_on_ssn(
            self.hook("Read", {"file_path": path}), path)


class TestKnownGaps(ZoneCase):
    """Current behavior the AF zones must cover by rule, not by the hook.

    These assert that the guard does NOT scan. They are pinned on purpose:
    ~/af-work/CLAUDE.md tells sessions not to read these classes, or use
    these command shapes, without review. If a gap closes, update that rule
    and this test together.
    """

    def test_unsupported_extensions_are_not_scanned(self):
        for ext in (".pptx", ".doc", ".png", ".gz", ".py"):
            with self.subTest(ext=ext):
                path = self.dirty_text(f"af-work/work/roster{ext}")
                self.assert_allowed_unaudited(
                    self.hook("Read", {"file_path": path}), path)

    def test_extensionless_file_is_not_scanned(self):
        path = self.dirty_text("af-work/inbox/roster")
        self.assert_allowed_unaudited(
            self.hook("Read", {"file_path": path}), path)

    def test_documentation_basenames_are_not_scanned(self):
        for name in ("README.md", "CLAUDE.md", "AGENTS.md"):
            with self.subTest(name=name):
                path = self.dirty_text(f"af-work/work/{name}")
                self.assert_allowed_unaudited(
                    self.hook("Read", {"file_path": path}), path)

    def test_skipped_directory_components_are_not_scanned(self):
        for part in (".claude", ".backups", ".planning"):
            with self.subTest(part=part):
                path = self.dirty_text(f"af-work/work/{part}/roster.csv")
                self.assert_allowed_unaudited(
                    self.hook("Read", {"file_path": path}), path)

    def test_shell_glob_is_not_expanded(self):
        self.dirty("af-work/inbox/roster.csv")
        zone = self.home / "af-work/inbox"
        cmd = f"head -5 {zone}/*.csv"
        self.assert_allowed_unaudited(self.hook("Bash", {"command": cmd}), cmd)

    def test_cd_then_relative_path_is_not_followed(self):
        self.dirty("af-work/inbox/roster.csv")
        zone = self.home / "af-work/inbox"
        cmd = f"cd {zone} && cat roster.csv"
        self.assert_allowed_unaudited(self.hook("Bash", {"command": cmd}), cmd)

    def test_recursive_bash_grep_over_zone_is_not_scanned(self):
        """Why the AF rule bans recursive Bash content search over inbox/work."""
        self.dirty("af-work/inbox/roster.csv")
        zone = self.home / "af-work/inbox"
        cmd = f"grep -r Example {zone}"
        self.assert_allowed_unaudited(self.hook("Bash", {"command": cmd}), cmd)


if __name__ == "__main__":
    unittest.main(verbosity=1)
