#!/usr/bin/env python3
"""Verify the complete x86_64 kernel config against the image's reason files."""

import argparse
from pathlib import Path
import re


KERNEL_DIR = Path(__file__).resolve().parents[1] / "image/kernel"
SYMBOL = r"CONFIG_[A-Za-z0-9_]+"
ASSIGNMENT = re.compile(rf'({SYMBOL})=(y|m|n|-?[0-9]+|0[xX][0-9a-fA-F]+|"(?:[^"\\]|\\.)*")')
DISABLED = re.compile(rf"# ({SYMBOL}) is not set")


def parse_config(path):
    """Return literal Kconfig values, with '# ... is not set' read as n."""
    values = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        match = DISABLED.fullmatch(line)
        if match:
            name, value = match[1], "n"
        else:
            if line.startswith("#") and not line.startswith("# CONFIG_"):
                continue
            match = ASSIGNMENT.fullmatch(line)
            if not match:
                raise ValueError(f"{path}:{number}: malformed configuration line: {line!r}")
            name, value = match.groups()
        if name in values:
            raise ValueError(f"{path}:{number}: duplicate option {name}")
        values[name] = value
    return values


def parse_reasons(path):
    reasons = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        name, tab, reason = line.partition("\t")
        if not tab or not re.fullmatch(SYMBOL, name) or not reason.strip():
            raise ValueError(f"{path}:{number}: expected CONFIG_name, a tab and a reason")
        if name in reasons:
            raise ValueError(f"{path}:{number}: duplicate option {name}")
        reasons[name] = reason.strip()
    if not reasons:
        raise ValueError(f"{path}: no option reasons")
    return reasons


def check_config(config, reason_dir):
    values = parse_config(config)
    hardware = parse_reasons(reason_dir / "hardware.why")
    required = parse_reasons(reason_dir / "required.why")
    forbidden = parse_reasons(reason_dir / "forbidden.why")
    conflicts = sorted((hardware.keys() | required.keys()) & forbidden.keys())
    if conflicts:
        raise ValueError(f"options both required and forbidden: {', '.join(conflicts)}")

    errors = []
    for reason_file, reasons in (("hardware.why", hardware), ("required.why", required)):
        for name, reason in reasons.items():
            value = values.get(name, "missing")
            if value != "y":
                errors.append(f"{reason_file}: {name} must be built in (found {value}): {reason}")
    for name, reason in forbidden.items():
        value = values.get(name, "n")
        if value != "n":
            errors.append(f"forbidden.why: {name} must be disabled (found {value}): {reason}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", nargs="?", type=Path, default=KERNEL_DIR / "config.x86_64")
    parser.add_argument("--reason-dir", type=Path, default=KERNEL_DIR)
    args = parser.parse_args()
    try:
        errors = check_config(args.config, args.reason_dir)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    if errors:
        parser.exit(1, "\n".join(errors) + "\n")
    print(f"{args.config} satisfies the kernel reason files")


if __name__ == "__main__":
    main()
