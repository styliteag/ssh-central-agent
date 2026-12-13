#!/usr/bin/env python3
"""
Render the sca-server templates with values from config.env.

Reads config.env (or the file given with --config), replaces @NAME@ in every
*.in file under key-server/ and vtpm-backend/ and writes the result to out/.
Files whose name contains @LEVEL@ are rendered once per level in SCA_LEVELS;
in them, a value NAME_L<level> (e.g. SCA_JUMP_HOST_L2) is also available as @NAME@.
Other files are copied unchanged. Nothing is installed; review out/ and copy
the files to the hosts by hand (see README.md).
"""
import argparse
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = ("key-server", "vtpm-backend")
PLACEHOLDER = re.compile(r"@([A-Z][A-Z0-9_]*)@")

# The values are pasted into unit files, sshd configuration, authorized_keys options and shell
# scripts, so each must have the form its place expects. Per-level names (NAME_L<level>) use the
# rule of NAME. A name without a rule may only hold harmless characters.
_NAME = r"[a-z_][a-z0-9_-]{0,30}"
_HOST = r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|[0-9A-Fa-f:.]{2,45}"
_PATH = r"/[A-Za-z0-9._/+-]+"
_PORT = r"[1-9][0-9]{0,4}"
RULES = {
    "SCA_LEVELS": r"[0-9]+( [0-9]+)*",
    "SCA_LEVEL_GROUP_PREFIX": _NAME,
    "SCA_MUX_USER_PREFIX": _NAME,
    "SCA_MUX_ORDER": r"[a-z]+( [a-z]+)*",
    "SCA_VTPM_HOST": _HOST,
    "SCA_VTPM_PORT": _PORT,
    "SCA_VTPM_KNOWN_HOSTS": _PATH,
    "SCA_KEY_SERVER_ADDR": r"[0-9A-Fa-f:./,*?!]+",  # from= pattern list: addresses, CIDR, wildcards
    "SCA_VTPM_USER_PREFIX": _NAME,
    "SCA_VTPM_GROUP_PREFIX": _NAME,
    "SCA_PKCS11_MODULE": _PATH,
    "SCA_TPM_PRIMARY_HANDLE": r"0x[0-9A-Fa-f]{1,8}",
    "SCA_CA_USER": _NAME,
    "SCA_JUMP_HOST": _HOST,
    "SCA_JUMP_PORT": _PORT,
}
DEFAULT_RULE = r"[A-Za-z0-9 ._:/,@+=-]*"


def check_value(key: str, value: str) -> bool:
    rule = RULES.get(key) or RULES.get(re.sub(r"_L[0-9]+$", "", key)) or DEFAULT_RULE
    return re.fullmatch(rule, value) is not None


def read_config(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError(f"{path}:{number}: expected KEY=value")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not check_value(key, value):
            raise ValueError(f"{path}:{number}: {key}: value not allowed here: {value!r}")
        values[key] = value
    return values


def substitute(text: str, values: dict[str, str], where: str) -> str:
    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            raise KeyError(f"{where}: no value for @{name}@")
        return values[name]
    return PLACEHOLDER.sub(repl, text)


def render(config: Path, out: Path) -> int:
    values = read_config(config)
    levels = values.get("SCA_LEVELS", "").split()
    if not levels or not all(level.isdigit() for level in levels):
        raise ValueError("SCA_LEVELS must list level numbers, e.g. \"1 2 3\"")
    if out.exists():
        shutil.rmtree(out)
    count = 0
    for source in SOURCES:
        for path in sorted((HERE / source).rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(HERE)
            per_level = "@LEVEL@" in path.name
            for level in levels if per_level else [None]:
                name = str(rel).removesuffix(".in")
                if level is not None:
                    name = name.replace("@LEVEL@", level)
                target = out / name
                target.parent.mkdir(parents=True, exist_ok=True)
                if path.suffix == ".in":
                    local = dict(values, LEVEL=level or "@LEVEL@")
                    if level is not None:
                        local["SCA_MUX_ORDER_LINES"] = mux_order_lines(values, level)
                        # per-level values: NAME_L<level> is available as @NAME@ in per-level files
                        suffix = f"_L{level}"
                        local.update({k.removesuffix(suffix): v for k, v in values.items() if k.endswith(suffix)})
                    target.write_text(substitute(path.read_text(encoding="utf-8"), local, str(rel)),
                                      encoding="utf-8")
                else:
                    shutil.copyfile(path, target)
                target.chmod(path.stat().st_mode & 0o777)
                count += 1
    print(f"Rendered {count} files to {out}", file=sys.stderr)
    return 0


def mux_order_lines(values: dict[str, str], level: str) -> str:
    sockets = {
        "vtpm": f"/run/sca-mux/vtpm-{level}/agent.sock",
        "yubikey": f"/run/yubikey-agent/yubikey-agent-level{level}.sock",
    }
    lines = []
    for label in values.get("SCA_MUX_ORDER", "vtpm yubikey").split():
        if label not in sockets:
            raise ValueError(f"SCA_MUX_ORDER: unknown label {label!r} (use vtpm, yubikey)")
        lines.append(f"{label} {sockets[label]}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Render sca-server templates into out/")
    parser.add_argument("--config", type=Path, default=HERE / "config.env")
    parser.add_argument("--out", type=Path, default=HERE / "out")
    args = parser.parse_args()
    if not args.config.is_file():
        print(f"{args.config} not found: copy config.example.env to config.env first", file=sys.stderr)
        return 2
    try:
        return render(args.config, args.out)
    except (ValueError, KeyError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
