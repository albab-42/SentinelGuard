"""Create or complete flask/.env (called by setup.ps1; works on any OS:  python flask/setup_env.py).

* generates a random SECRET_KEY if there is none
* asks (optionally) for a VirusTotal API key
* never overwrites values that are already set
"""
import os
import secrets
import sys

ENV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")


def read_env(path):
    values, lines = {}, []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        for line in lines:
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    return values, lines


def main():
    values, lines = read_env(ENV_PATH)
    added = []
    if not values.get("SECRET_KEY"):
        lines = [l for l in lines if not l.strip().startswith("SECRET_KEY")]
        lines.append(f"SECRET_KEY={secrets.token_hex(32)}")
        added.append("SECRET_KEY (random)")
    if not (values.get("VIRUSTOTAL_API_KEY") or values.get("API_KEY")):
        key = ""
        if sys.stdin and sys.stdin.isatty():
            try:
                key = input("VirusTotal API key for file/URL scanning (Enter to skip, add later in flask/.env): ").strip()
            except EOFError:   # no keyboard input available (automated run)
                key = ""
        lines = [l for l in lines if not l.strip().startswith("VIRUSTOTAL_API_KEY")]
        lines.append(f"VIRUSTOTAL_API_KEY={key}")
        if key:
            added.append("VIRUSTOTAL_API_KEY")
    if added or not os.path.exists(ENV_PATH):
        with open(ENV_PATH, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    print("flask/.env: " + (("added " + ", ".join(added)) if added else "already configured"))


if __name__ == "__main__":
    main()
