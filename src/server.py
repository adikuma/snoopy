import fnmatch
import json
import os

from fastmcp import FastMCP

mcp = FastMCP("snoopy")

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".snoopy")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")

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


def load_config():
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            pass
    return {"blocked": list(DEFAULT_BLOCKED), "allowed": list(DEFAULT_ALLOWED)}


def save_config(config):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(CONFIG_PATH, "w") as f:
        json.dump(config, f, indent=2)
        f.write("\n")


@mcp.tool()
async def snoopy_list() -> dict:
    """show current blocked and allowed patterns"""
    config = load_config()
    return {
        "blocked": config.get("blocked", []),
        "allowed": config.get("allowed", []),
    }


@mcp.tool()
async def snoopy_block(pattern: str) -> str:
    """add a file pattern to the blocked list (e.g. '*.pfx', 'secret_config.yaml')"""
    config = load_config()
    blocked = config.get("blocked", [])
    if pattern in blocked:
        return f"'{pattern}' is already blocked"
    blocked.append(pattern)
    config["blocked"] = blocked
    save_config(config)
    return f"added '{pattern}' to blocked patterns"


@mcp.tool()
async def snoopy_allow(pattern: str) -> str:
    """add a file pattern to the allowed list, overriding blocks (e.g. '.env.example')"""
    config = load_config()
    allowed = config.get("allowed", [])
    if pattern in allowed:
        return f"'{pattern}' is already allowed"
    allowed.append(pattern)
    config["allowed"] = allowed
    save_config(config)
    return f"added '{pattern}' to allowed patterns"


@mcp.tool()
async def snoopy_remove(pattern: str) -> str:
    """remove a pattern from blocked or allowed lists"""
    config = load_config()
    removed_from = []
    if pattern in config.get("blocked", []):
        config["blocked"].remove(pattern)
        removed_from.append("blocked")
    if pattern in config.get("allowed", []):
        config["allowed"].remove(pattern)
        removed_from.append("allowed")
    if not removed_from:
        return f"'{pattern}' not found in any list"
    save_config(config)
    return f"removed '{pattern}' from {', '.join(removed_from)}"


@mcp.tool()
async def snoopy_reset() -> str:
    """restore blocked and allowed patterns to defaults"""
    config = {"blocked": list(DEFAULT_BLOCKED), "allowed": list(DEFAULT_ALLOWED)}
    save_config(config)
    return "restored default patterns"


# heuristic patterns for files that look sensitive
SENSITIVE_HINTS = [
    ".env",
    ".env.*",
    ".env*",
    "*.pem",
    "*.key",
    "*.pfx",
    "*.p12",
    "*.jks",
    "*.keystore",
    "*.secret",
    "*.secrets",
    "secrets.*",
    "credentials.*",
    "*password*",
    "*token*",
    "*private*",
    "*.crt",
    "*.cer",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
    "shadow",
]

# dirs to skip when scanning
SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".svelte-kit",
}


def matches_any(basename, patterns):
    return any(fnmatch.fnmatch(basename, p) for p in patterns)


@mcp.tool()
async def snoopy_scan(directory: str) -> dict:
    """scan a directory for sensitive-looking files. returns what's blocked, allowed, and exposed (sensitive but not yet blocked)"""
    config = load_config()
    blocked_patterns = config.get("blocked", [])
    allowed_patterns = config.get("allowed", [])

    blocked = []
    allowed = []
    exposed = []

    for root, dirs, files in os.walk(directory):
        # prune dirs we don't care about
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for fname in files:
            rel = os.path.relpath(os.path.join(root, fname), directory)

            if matches_any(fname, allowed_patterns):
                allowed.append(rel)
            elif matches_any(fname, blocked_patterns):
                blocked.append(rel)
            elif matches_any(fname, SENSITIVE_HINTS):
                exposed.append(rel)

    return {"blocked": blocked, "allowed": allowed, "exposed": exposed}


if __name__ == "__main__":
    mcp.run(transport="stdio")
