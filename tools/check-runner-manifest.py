"""Report whether a Windows runner manifest declares Common Controls v6.

TaskDialogIndirect exists only in comctl32 v6, which the loader binds only
when the process manifest declares the Microsoft.Windows.Common-Controls
6.0.0.0 dependency (docs/quick-support-native-ui.md, D3 and D5).

Usage: check-runner-manifest.py [MANIFEST]
MANIFEST defaults to flutter/windows/runner/runner.exe.manifest. The Windows
build lane also passes the manifest it extracts from the built rustdesk.exe.

Exit codes: 0 declared, 1 not declared, 2 unreadable or not a manifest.
"""

from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ASM_V1 = "urn:schemas-microsoft-com:asm.v1"
NS = {"asm": ASM_V1}
NAME = "Microsoft.Windows.Common-Controls"
VERSION = "6.0.0.0"
PUBLIC_KEY_TOKEN = "6595b64144ccf1df"
DEFAULT = Path(__file__).resolve().parents[1] / "flutter/windows/runner/runner.exe.manifest"


def common_controls_identities(root):
    path = "asm:dependency/asm:dependentAssembly/asm:assemblyIdentity"
    return [
        identity
        for identity in root.findall(path, NS)
        if (identity.get("name") or "").lower() == NAME.lower()
    ]


def is_v6(identity):
    return (
        identity.get("version") == VERSION
        and (identity.get("type") or "").lower() == "win32"
        and (identity.get("publicKeyToken") or "").lower() == PUBLIC_KEY_TOKEN
    )


def main(argv):
    if len(argv) > 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    manifest = Path(argv[1]) if len(argv) == 2 else DEFAULT
    try:
        root = ET.parse(manifest).getroot()
    except (OSError, ET.ParseError) as error:
        print(f"{manifest}: cannot read manifest: {error}", file=sys.stderr)
        return 2
    if root.tag != f"{{{ASM_V1}}}assembly":
        print(f"{manifest}: root element is {root.tag}, not an asm.v1 assembly", file=sys.stderr)
        return 2

    identities = common_controls_identities(root)
    if any(is_v6(identity) for identity in identities):
        print(f"{manifest}: declares {NAME} {VERSION}.")
        return 0
    for identity in identities:
        print(f"{manifest}: found {NAME} with non-v6 or incomplete identity {dict(identity.attrib)}.")
    print(
        f"{manifest}: does not declare {NAME} {VERSION} "
        f"(type win32, publicKeyToken {PUBLIC_KEY_TOKEN})."
    )
    return 1


if __name__ == "__main__":
    # An uncaught exception would exit 1, which means "not declared"; any
    # unexpected failure (e.g. an unknown XML encoding) must read as unreadable.
    try:
        code = main(sys.argv)
    except Exception as error:  # noqa: BLE001 - fail closed to "unreadable"
        try:
            print(f"cannot check manifest: {error!r}", file=sys.stderr)
        except Exception:  # noqa: BLE001 - the exit code is what matters
            pass
        code = 2
    sys.exit(code)
