# snoopy

secret sentinel plugin for claude code. prevents credential leakage by blocking reads to .env files and other secret files before they reach the model context.

## the problem

claude code tools can read any file on disk, including `.env`, `.pem`, `.key`, and other files containing secrets. once a secret enters the context window, it can be inadvertently echoed back, logged, or sent to external services. this is a known risk (github #9637, CVE-2025-55284).

## how it works

snoopy installs a PreToolUse hook that intercepts file-access tools before they execute. when a tool attempts to read, edit, write, search, or glob a file matching a secret pattern, snoopy denies the operation with a clear reason.

intercepted tools: `Read`, `Edit`, `Write`, `Glob`, `Grep`, `Bash`

### file patterns blocked

- `.env`, `.env.*`, `.env.local`, `.env.production`, etc.
- `*.pem`, `*.key`
- `secrets.json`
- `credentials.*`
- `*.secret`, `*.keystore`

### bash command scanning

snoopy also scans bash commands for attempts to read secret files via shell commands like `cat`, `less`, `head`, `tail`, `more`, and `type`. it also blocks `echo $SECRET_*`, `echo $PASSWORD_*`, `echo $TOKEN_*`, `echo $API_KEY_*`, and `printenv`.

## installation

```bash
claude --plugin-dir /path/to/snoopy
```

## what happens when something is blocked

the tool call is denied and claude receives a message like:

```
snoopy blocked access to secret file: .env.production
```

no secret content ever enters the context window.
