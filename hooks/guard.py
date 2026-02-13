import fnmatch
import json
import os
import re
import sys

CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".snoopy", "config.json")

DEFAULT_BLOCKED = [
    ".env",
    ".env.*",
    ".env*",
    "*.pem",
    "*.key",
    "secrets.json",
    "credentials.*",
    "*.secret",
    "*.keystore",
]

DEFAULT_ALLOWED = [
    ".env.example",
    ".env.template",
    ".env.sample",
]

# shell commands that read files
FILE_READ_COMMANDS = ["cat", "less", "head", "tail", "more", "type"]

# regex patterns for bash commands touching env vars
ENV_VAR_PATTERNS = [
    re.compile(r"\becho\s+\$[A-Z_]*SECRET[A-Z_]*\b", re.IGNORECASE),
    re.compile(r"\becho\s+\$[A-Z_]*PASSWORD[A-Z_]*\b", re.IGNORECASE),
    re.compile(r"\becho\s+\$[A-Z_]*TOKEN[A-Z_]*\b", re.IGNORECASE),
    re.compile(r"\becho\s+\$[A-Z_]*API_KEY[A-Z_]*\b", re.IGNORECASE),
    re.compile(r"\bprintenv\b", re.IGNORECASE),
]


def load_config():
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            pass
    return {"blocked": DEFAULT_BLOCKED, "allowed": DEFAULT_ALLOWED}


def is_allowed(basename, allowed):
    for pattern in allowed:
        if fnmatch.fnmatch(basename, pattern):
            return True
    return False


def is_blocked(basename, blocked):
    for pattern in blocked:
        if fnmatch.fnmatch(basename, pattern):
            return True
    return False


def check_path(filepath, config):
    if not filepath:
        return None
    basename = os.path.basename(filepath)
    if is_allowed(basename, config.get("allowed", [])):
        return None
    if is_blocked(basename, config.get("blocked", [])):
        return basename
    return None


def extract_path(tool_name, tool_input):
    if tool_name in ("Read", "Edit", "Write"):
        return tool_input.get("file_path", "")
    return None


def extract_search_target(tool_name, tool_input):
    if tool_name == "Glob":
        return tool_input.get("pattern", "")
    if tool_name == "Grep":
        return tool_input.get("path", "")
    return None


def build_bash_patterns(blocked):
    # build regex patterns for file read commands targeting blocked patterns
    patterns = list(ENV_VAR_PATTERNS)
    for bp in blocked:
        # convert glob to a loose regex fragment
        escaped = re.escape(bp).replace(r"\*", r"\S*").replace(r"\.", r"\.")
        cmd_pattern = (
            r"\b(" + "|".join(FILE_READ_COMMANDS) + r")\s+" + r"\S*" + escaped + r"\b"
        )
        try:
            patterns.append(re.compile(cmd_pattern, re.IGNORECASE))
        except re.error:
            pass
    return patterns


def check_bash_command(command, config):
    if not command:
        return None
    patterns = build_bash_patterns(config.get("blocked", []))
    for pattern in patterns:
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
    config = load_config()

    # check direct file access
    filepath = extract_path(tool_name, tool_input)
    matched = check_path(filepath, config)
    if matched:
        deny(f"snoopy blocked access to secret file: {matched}")

    # check search patterns that target secrets
    target = extract_search_target(tool_name, tool_input)
    matched = check_path(target, config)
    if matched:
        deny(f"snoopy blocked search targeting secret file: {matched}")

    # check bash commands
    if tool_name == "Bash":
        command = tool_input.get("command", "")
        matched = check_bash_command(command, config)
        if matched:
            deny(f"snoopy blocked bash command accessing secrets: {matched}")

    sys.exit(0)


if __name__ == "__main__":
    main()
