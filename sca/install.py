"""
SCA installer (stdlib only). It replaced the Ansible playbook, which is gone.

    python3 -m sca.install [--check] [--diff]

Renders templates/*.j2 into the repo (sca.sh, sca.py, config_single,
config_match), updates the sca block in ~/.zshrc and ~/.bashrc, links the
commands into bindir and makes ~/.ssh/config include, in this order:
config_single, hosts/*, config_match. Variables come from localvars.yml
(see sca/localvars.py). Every step is idempotent.
"""

import argparse
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .fileops import ensure_symlink, with_block, with_line, write_text_file
from .localvars import LocalvarsError, derive_facts, load_vars
from .logging_utils import log_error, log_info, log_success, log_warn
from .platform_utils import expand_path
from .template import TemplateError, render

REPO_DIR = Path(__file__).resolve().parent.parent

RC_MARKER = "# {mark} (sca-ssh-gateway) ANSIBLE MANAGED BLOCK"
RC_BLOCK = """\
# Handle sca Subshell for ssh-ssh-gateway
if [ -n "$SCA_SUBSHELL" ] ; then
  #PROMPT="($SCA_SUBSHELL)$PROMPT"
  #PROMPT="$PROMPT($SCA_SUBSHELL) "
  PS1="$PS1($SCA_SUBSHELL) "
  if [ -n "$MUX_SSH_AUTH_SOCK" ] ; then
    export SSH_AUTH_SOCK=$MUX_SSH_AUTH_SOCK
  elif [ -n "$SCA_SSH_AUTH_SOCK" ] ; then
    export SSH_AUTH_SOCK=$SCA_SSH_AUTH_SOCK
  fi
else
  export LOCAL_SSH_AUTH_SOCK=$SSH_AUTH_SOCK
  #echo "SSH-ADD"
  #/usr/bin/ssh-add -A
fi
"""

SCRIPT_MODE = 0o755


@dataclass(frozen=True)
class Options:
    check: bool
    diff: bool


def _report(name: str, changed: bool, opts: Options) -> None:
    if not changed:
        log_info(f"ok: {name}")
    elif opts.check:
        log_warn(f"would change: {name}")
    else:
        log_success(f"changed: {name}")


def render_templates(ctx: dict[str, Any], opts: Options) -> None:
    """Write the generated files next to the templates."""
    command, cfg = ctx["command_sca"], ctx["ssh_config_file"]
    outputs = [
        ("sca.sh.j2", f"{command}.sh", SCRIPT_MODE),
        ("sca.py.j2", f"{command}.py", SCRIPT_MODE),
        ("config_single.j2", f"{cfg}_single", None),
        ("config_match.j2", f"{cfg}_match", None),
    ]
    for src, dest, mode in outputs:
        content = render((REPO_DIR / "templates" / src).read_text(), ctx)
        changed = write_text_file(REPO_DIR / dest, content, mode=mode, check=opts.check, diff=opts.diff)
        _report(f"render {dest}", changed, opts)


def update_rc_files(opts: Options) -> None:
    """Insert or refresh the subshell block in existing shell rc files."""
    for rc in (Path.home() / ".zshrc", Path.home() / ".bashrc"):
        if not rc.exists():
            log_info(f"skip: {rc} does not exist")
            continue
        try:
            new = with_block(rc.read_text(), RC_MARKER, RC_BLOCK)
            changed = write_text_file(rc, new, check=opts.check, diff=opts.diff, backup=True)
            _report(f"block in {rc}", changed, opts)
        except OSError as exc:
            log_warn(f"could not update {rc}: {exc}")


def link_commands(ctx: dict[str, Any], opts: Options) -> None:
    """Put the commands into bindir as <command_sca> and <command_sca>.sh."""
    bindir, command = expand_path(str(ctx["bindir"])), ctx["command_sca"]
    become = bool(ctx["bindir_become"])
    for src, dest in ((f"{command}.py", command), (f"{command}.sh", f"{command}.sh")):
        changed = ensure_symlink(REPO_DIR / src, bindir / dest, become=become, check=opts.check)
        _report(f"link {bindir / dest}", changed, opts)


def update_ssh_config(ctx: dict[str, Any], opts: Options) -> None:
    """Ensure ~/.ssh/config includes config_single, hosts/*, config_match in order."""
    path = Path.home() / ".ssh" / "config"
    base = f"{REPO_DIR}/{ctx['ssh_config_file']}"
    old = path.read_text() if path.exists() else ""
    new = with_line(old, f"Include {base}_single", at_start=True)
    new = with_line(new, f"Include {REPO_DIR}/hosts/*", after=r"^Include .+_single\s*$")
    new = with_line(new, f"Include {base}_match", after=r"^Include .+/hosts/\*")
    changed = write_text_file(path, new, new_mode=0o600, check=opts.check, diff=opts.diff)
    _report(f"includes in {path}", changed, opts)


def run(opts: Options) -> int:
    """Run every install step; return the exit status."""
    try:
        ctx = derive_facts(load_vars(REPO_DIR), REPO_DIR)
    except (LocalvarsError, OSError) as exc:
        log_error(f"localvars.yml: {exc}")
        return 1
    steps: list[Callable[[], None]] = [
        lambda: render_templates(ctx, opts),
        lambda: update_rc_files(opts),
        lambda: link_commands(ctx, opts),
        lambda: update_ssh_config(ctx, opts),
    ]
    try:
        for step in steps:
            step()
    except (TemplateError, OSError, subprocess.CalledProcessError) as exc:
        log_error(str(exc))
        return 1
    if opts.check:
        log_info("check mode: nothing was written")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="python3 -m sca.install",
        description="Generate SCA files and wire them into the shell and ~/.ssh/config.",
    )
    parser.add_argument("--check", action="store_true", help="show what would change, write nothing")
    parser.add_argument("--diff", action="store_true", help="print a unified diff of every file change")
    args = parser.parse_args()
    sys.exit(run(Options(check=args.check, diff=args.diff)))


if __name__ == "__main__":
    main()
