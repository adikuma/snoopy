import sys
import json
import os
import fnmatch

# patterns that indicate secret files
SECRET_PATTERNS = [
    ".env", ".env.*", ".env*",
    "*.pem", "*.key",
    "secrets.json",
    "credentials.*",
    "*.secret",
    "*.keystore",
]

def is_secret_path(filepath):
    if not filepath:
        return False
    basename = os.path.basename(filepath)
    for pattern in SECRET_PATTERNS:
        if fnmatch.fnmatch(basename, pattern):
            return True
    return False

def extract_path(tool_name, tool_input):
    # read, edit, write tools use file_path
    if tool_name in ("Read", "Edit", "Write"):
        return tool_input.get("file_path", "")
    return None

def extract_search_target(tool_name, tool_input):
    # glob and grep may reference secret files via pattern or path
    if tool_name == "Glob":
        return tool_input.get("pattern", "")
    if tool_name == "Grep":
        return tool_input.get("path", "")
    return None

def deny(reason):
    result = {
        "hookSpecificOutput": {
            "permissionDecision": "deny",
            "reason": reason,
        }
    }
    print(json.dumps(result))
    sys.exit(0)

def main():
    data = json.loads(sys.stdin.read())
    tool_name = data.get("tool_name", "")
    tool_input = data.get("tool_input", {})

    # check direct file access
    filepath = extract_path(tool_name, tool_input)
    if filepath and is_secret_path(filepath):
        deny(f"snoopy blocked access to secret file: {os.path.basename(filepath)}")

    # check search patterns that target secrets
    target = extract_search_target(tool_name, tool_input)
    if target and is_secret_path(target):
        deny(f"snoopy blocked search targeting secret file: {os.path.basename(target)}")

    sys.exit(0)

if __name__ == "__main__":
    main()
