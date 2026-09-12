# BreachProbe

Offline CLI tool for checking whether an email, password, or username pattern shows up in local breach datasets, without any network calls and without sending credentials anywhere.

**Status: paused, in progress.** The core logic (hashing, input validation, error handling, risk-scoring config) is built. The CLI entry point and the actual breach-matching and pattern-detection engines are not implemented yet, so this isn't runnable end to end right now. I'm documenting it as-is rather than overstating where it's at.

## Why offline

Most breach-checking tools require sending an email or password to a third-party API. BreachProbe is designed around the opposite assumption: nothing leaves the machine. Emails and passwords are hashed locally (SHA-256) and checked against local JSONL datasets, never transmitted anywhere. `OFFLINE_MODE` is on by default in config.

## What's actually built

- **Hashing module** (`src/hasher.py`): SHA-256 hashing for emails, passwords, and patterns, plus hash verification and format checks
- **Input validation** (`src/validator.py`): validates email format, password length, username length, and batch file input against defined limits
- **Exception hierarchy** (`src/exceptions.py`): a `BreachProbeError` base class with specific subclasses (`ValidationError`, `DatasetError`, `ScanError`, `HashError`, `PatternAnalysisError`, `BreachScanError`, `RiskScoringError`, `ConfigError`, `FileOperationError`, `MemoryError`, `TimeoutError`), each carrying a user-facing message, a suggestion, and an exit code
- **Configuration** (`src/config.py`): centralizes risk thresholds, scoring weights, dataset paths, logging, CLI defaults, and the ethics/usage disclaimer

## Design: risk scoring

Risk is planned as a weighted combination of three signals:

- Breach presence (60%): whether the hashed credential appears in a known-breach dataset, with a base score plus a capped bonus for appearing in multiple breaches
- Pattern weakness (35%): whether the password matches known weak patterns (username-in-password, reversed username, leet substitutions, dictionary words, keyboard walks, date patterns, short length), each pattern weighted individually
- Frequency (5%): how common the password is against a default word list

Scores map to LOW / MEDIUM / HIGH / CRITICAL bands with a recommendation message for each.

## Not yet built

- The CLI entry point (`main.py` is currently empty)
- The actual breach-dataset lookup and pattern-detection engines that would use the hasher/validator/config pieces above
- Dataset ingestion for the local JSONL breach and pattern files
- Dependency list (`requirements.txt`) and packaging (`pyproject.toml`)

## Ethics

Built as a personal security-auditing tool, not for looking up other people's credentials. The config module includes an explicit usage disclaimer: no targeting or harassment, no using recovered credentials for unauthorized access, no reselling credential data.

## Stack

Python, SHA-256 hashing, local JSONL datasets, no external API calls.
