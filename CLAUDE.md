# Working on this repository

`AGENTS.md` is the prompt that ships with gsk, for people who use it to reverse
engineer. These are the rules for working on gsk itself.

## Tracker (beads)

The owner watches the tracker live, so it has to match the work.

- **Status:** mark an issue `in_progress` before work on it begins
  (`bd update <id> --status in_progress`). When the fix lands, close it with
  the commit hash in the close reason. Close only on evidence: the commit
  exists and does what the issue asks. For plugin work, the change must also
  be installed. If you are unsure, leave the issue open and add a note saying
  what is left.
- **Titles:** a title is a short name for the issue, about 60 characters and
  never more than 80. It says what the issue is, not how or why. Detail,
  evidence, addresses and reasoning go in the description.
- **Markdown:** write all tracker text in Markdown. That covers descriptions,
  design and acceptance fields, notes, close reasons and comments. Use lists
  for multiple points, `code` for names, paths, commands and commit hashes,
  and fenced blocks for output or disassembly.
- **Committing:** bd runs without a daemon (`no-daemon` in
  `.beads/config.yaml`); never start one, and never run `bd sync`'s git steps.
  Commit `.beads/` locally with the work. Run `bd sync --flush-only` after
  every batch of bd changes, and again before `git add .beads/issues.jsonl`.
  The owner watches the working-tree file live. bd's automatic flush after
  each command, and
  `bd export`, write the file without comments, and only the flush-only sync
  writes them back. Do not repair the file with `bd export -o`.
- **Actor:** every bd command that writes takes `--actor` with the agent's
  name: `ghidra-skill-lead` for the lead, `ghidra-skill-<worker name>` for a
  worker or subagent, keeping one name for its whole task. `bd comments add`
  ignores `--actor` for the comment's author, so give it `--author` too:
  `bd --actor ghidra-skill-lead comments add <id> --author ghidra-skill-lead "..."`.
  Use the flag, not an
  exported variable or an `actor:` default in `config.yaml`. The owner's own
  edits keep `toshok`.
- Project Phoebus epic ids (`phoebus-…`) go in the tracker, never in source
  text or commit messages.

Every worker brief includes these rules.
