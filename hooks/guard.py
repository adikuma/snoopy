import sys
import json
import os
import re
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

# shell commands that read files
FILE_READ_COMMANDS = ["cat", "less", "head", "tail", "more", "type"]

# regex patterns for bash commands touching secrets
BASH_SECRET_PATTERNS = [
    # commands reading secret files directly
    re.compile(
        r"\b(" + "|".join(FILE_READ_COMMANDS) + r")\s+\S*\.env\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(" + "|".join(FILE_READ_COMMANDS) + r")\s+\S*\.(pem|key|secret|keystore)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(" + "|".join(FILE_READ_COMMANDS) + r")\s+\S*secrets\.json\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(" + "|".join(FILE_READ_COMMANDS) + r")\s+\S*credentials\.\w+\b",
        re.IGNORECASE,
    ),
    # printing environment variables that may hold secrets
    re.compile(r"\becho\s+\$[A-Z_]*SECRET[A-Z_]*\b", re.IGNORECASE),
    re.compile(r"\becho\s+\$[A-Z_]*PASSWORD[A-Z_]*\b", re.IGNORECASE),
    re.compile(r"\becho\s+\$[A-Z_]*TOKEN[A-Z_]*\b", re.IGNORECASE),
    re.compile(r"\becho\s+\$[A-Z_]*API_KEY[A-Z_]*\b", re.IGNORECASE),
    re.compile(r"\bprintenv\b", re.IGNORECASE),
]

def check_bash_command(command):
    # scan a bash command string for secret access patterns
    if not command:
        return None
    for pattern in BASH_SECRET_PATTERNS:
        match = pattern.search(command)
        if match:
            return match.group(0)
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

    # check bash commands for secret access
    if tool_name == "Bash":
        command = tool_input.get("command", "")
        matched = check_bash_command(command)
        if matched:
            deny(f"snoopy blocked bash command accessing secrets: {matched}")

    sys.exit(0)

if __name__ == "__main__":
    main()
