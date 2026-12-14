"""Check the Token Factory settings in .env without printing the key.

    python scripts/check_llm.py
"""

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

ENV = Path(__file__).resolve().parent.parent / ".env"


def read_env() -> dict:
    lines = ENV.read_text(encoding="utf-8-sig").splitlines()
    pairs = (line.split("=", 1) for line in lines if "=" in line and not line.lstrip().startswith("#"))
    return {name.strip(): value.strip().strip("\"'") for name, value in pairs}


def main() -> int:
    if not ENV.exists():
        print("FAIL: there is no .env file")
        return 1
    env = read_env()
    key, base, model = env.get("TF_API_KEY", ""), env.get("TF_BASE_URL", ""), env.get("TF_MODEL", "")
    print(f"TF_API_KEY   {len(key)} characters")
    print(f"TF_BASE_URL  {base}")
    print(f"TF_MODEL     {model}")
    if not (key and base and model):
        print("FAIL: one of the three is empty")
        return 1
    if not base.startswith("https://"):
        print("FAIL: TF_BASE_URL must start with https://")
        return 1

    request = urllib.request.Request(base.rstrip("/") + "/models",
                                     headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            models = [m["id"] for m in json.load(response)["data"]]
    except urllib.error.HTTPError as error:
        hint = " (the server rejects the key)" if error.code == 401 else ""
        print(f"FAIL: HTTP {error.code}{hint}")
        return 1
    except (OSError, ValueError, KeyError) as error:
        print(f"FAIL: could not reach the server ({type(error).__name__}). Check TF_BASE_URL.")
        return 1

    if model not in models:
        print("FAIL: the key works, but TF_MODEL is not in the list. Available models:")
        print("\n".join(f"  {name}" for name in sorted(models)))
        return 1
    print("OK: key, URL and model all work")
    return 0


if __name__ == "__main__":
    sys.exit(main())
