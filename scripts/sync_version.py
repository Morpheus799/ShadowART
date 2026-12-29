#!/usr/bin/env python3
"""Read root VERSION file and sync version fields across module files."""
import argparse, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION_FILE = ROOT / "VERSION"
MODULE_PROP = ROOT / "module" / "module.prop"
WEBROOT_INDEX = ROOT / "module" / "webroot" / "index.html"


def read_version(version_file: pathlib.Path = VERSION_FILE) -> tuple[str, int]:
    if not version_file.is_file():
        raise FileNotFoundError(f"Missing VERSION file: {version_file}")
    kv: dict[str, str] = {}
    for raw in version_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        kv[k.strip()] = v.strip()
    name = kv.get("VERSION_NAME", "").strip()
    code_str = kv.get("VERSION_CODE", "").strip()
    if not name:
        raise ValueError("VERSION_NAME is missing or empty in VERSION")
    if not re.fullmatch(r"[0-9]+", code_str) or int(code_str) <= 0:
        raise ValueError(f"VERSION_CODE must be a positive integer, got: {code_str!r}")
    return name, int(code_str)


def sync_all(write: bool = True) -> list[str]:
    name, code = read_version()
    changed: list[str] = []

    # 1. module/module.prop
    prop_orig = MODULE_PROP.read_text(encoding="utf-8")
    prop_new = re.sub(r"(?m)^version=.*$", f"version={name}", prop_orig)
    prop_new = re.sub(r"(?m)^versionCode=.*$", f"versionCode={code}", prop_new)
    if prop_new != prop_orig:
        changed.append(str(MODULE_PROP.relative_to(ROOT)))
        if write:
            MODULE_PROP.write_text(prop_new, encoding="utf-8", newline="\n")

    # 2. module/webroot/index.html
    html_orig = WEBROOT_INDEX.read_text(encoding="utf-8")
    html_new = re.sub(
        r'(<span[^>]*id="versionPill"[^>]*>)[^<]*(</span>)',
        rf"\g<1>{name}\g<2>",
        html_orig,
    )
    html_new = re.sub(
        r'(<span[^>]*id="aboutVer"[^>]*>)[^<]*(</span>)',
        rf"\g<1>{name}\g<2>",
        html_new,
    )
    if html_new != html_orig:
        changed.append(str(WEBROOT_INDEX.relative_to(ROOT)))
        if write:
            WEBROOT_INDEX.write_text(html_new, encoding="utf-8", newline="\n")

    return changed


def main() -> None:
    ap = argparse.ArgumentParser(description="Sync version strings from root VERSION file")
    ap.add_argument("--check", action="store_true", help="Exit non-zero if any file is out of sync")
    ap.add_argument("--print-name", action="store_true", help="Print VERSION_NAME and exit")
    ap.add_argument("--print-code", action="store_true", help="Print VERSION_CODE and exit")
    args = ap.parse_args()

    name, code = read_version()
    if args.print_name:
        print(name)
        return
    if args.print_code:
        print(code)
        return

    changed = sync_all(write=not args.check)
    if args.check:
        if changed:
            print(f"Out of sync with VERSION ({name} / {code}): {', '.join(changed)}", file=sys.stderr)
            sys.exit(1)
        print(f"All files in sync with VERSION ({name} / {code})")
    else:
        if changed:
            print(f"Synced VERSION ({name} / {code}) to: {', '.join(changed)}")
        else:
            print(f"Already in sync with VERSION ({name} / {code})")


if __name__ == "__main__":
    main()
