# Agent Handoff Documentation (`docs/agent_handoff/`)

This directory provides persistent, Git-tracked context for the **Network Threat Detection System** so that a new Antigravity account (or any future AI coding agent) can resume development accurately without relying on prior chat history.

## Purpose

- Preserve project state, architecture, environment facts, technical decisions, task history, and known issues inside the repository.
- Archive exact user prompts and key agent responses from accessible conversation history without inventing missing details.
- Distinguish clearly between **user decisions**, **AI recommendations**, and **verified implementation/test results**.
- Prevent accidental drift, duplicated work, or unauthorized architectural changes when switching accounts.

## How a New Antigravity Account Should Use These Files

1. Read the root [`AGENTS.md`](../../AGENTS.md) **first** — it contains binding project rules, safety boundaries, coding standards, and workflow constraints.
2. Read the files in `docs/agent_handoff/` in the order listed below.
3. Inspect the actual repository, Git status, and `.venv` environment before proposing or executing any changes — treat documentation as context, not a substitute for verification.
4. Follow the development workflow in `AGENTS.md` (Section 9): inspect, propose, list exact files, identify dependencies, wait for explicit user approval, implement only the approved scope, run tests, report actual results, and explain execution.

## Recommended Reading Order

| Order | File | Purpose |
| --- | --- | --- |
| 0 | [`../../AGENTS.md`](../../AGENTS.md) | Mandatory project instructions, safety rules, and development workflow |
| 1 | [`NEXT_AGENT_START_HERE.md`](NEXT_AGENT_START_HERE.md) | Operational checklist for resuming safely from the exact current state |
| 2 | [`PROJECT_STATE.md`](PROJECT_STATE.md) | Current stage, completed/in-progress/pending tasks, files, Git state, last verified tests |
| 3 | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) | Missing tools, compatibility watch-items, risks, and limitations |
| 4 | [`ENVIRONMENT.md`](ENVIRONMENT.md) | OS, Python `.venv`, installed packages, CLI tool versions, activation commands |
| 5 | [`ARCHITECTURE.md`](ARCHITECTURE.md) | Full target architecture clearly separating implemented vs. planned components |
| 6 | [`TECHNICAL_DECISIONS.md`](TECHNICAL_DECISIONS.md) | Architectural and tooling decisions with reasoning and provenance |
| 7 | [`TASK_HISTORY.md`](TASK_HISTORY.md) | Chronological development log across completed and pending tasks |
| 8 | [`PROMPT_ARCHIVE.md`](PROMPT_ARCHIVE.md) | Verbatim prompts accessible from conversation history, organized by task |
| 9 | [`AGENT_RESPONSE_ARCHIVE.md`](AGENT_RESPONSE_ARCHIVE.md) | Key inspection reports, design proposals, implementation summaries, and test outputs |

## Ongoing Maintenance Rule

At the end of every future implementation task, update the relevant sections of these files while **preserving prior history** (append rather than overwrite historical logs):

- `PROJECT_STATE.md`
- `TASK_HISTORY.md`
- `PROMPT_ARCHIVE.md`
- `AGENT_RESPONSE_ARCHIVE.md`
- `KNOWN_ISSUES.md`
- `NEXT_AGENT_START_HERE.md`

Also update `ENVIRONMENT.md`, `ARCHITECTURE.md`, or `TECHNICAL_DECISIONS.md` whenever dependencies, tools, implemented components, or approved decisions change.

## Documentation Safety Rules

- Do **not** commit passwords, API keys, access tokens, or private credentials.
- Do **not** archive `.venv/`, large datasets, PCAP files, or trained model binaries.
- Do **not** duplicate full source files in these documents — reference file paths and summarize interfaces.
- Never fabricate missing prompts, installation outputs, labels, metrics, or test results.
