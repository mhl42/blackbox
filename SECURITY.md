# Security policy

## Report a vulnerability

Report a vulnerability in private: open the **Security** tab of this repository and select **Report a vulnerability**. Do not open a public issue for it.

Include the commit you tested, your platform, the agent and its version, and a log line that shows the problem (with secrets removed).

## Supported versions

Only the latest commit on `main` gets security fixes.

## Scope

blackbox reads files written by agents that may have been steered by an attacker, so the logs themselves are untrusted input. blackbox promises six things. A break in any of them is a vulnerability:

- blackbox runs a program, makes a network request, or acts on text found in a log.
- blackbox changes, moves or deletes a log file.
- blackbox writes anywhere other than the `--output` path you gave it.
- A credential value in one of the token shapes blackbox knows appears in `scan`, `list` or `timeline` output, or a log line makes blackbox pass terminal control codes to your screen.
- Text from a log is read as Markdown or HTML in the `--verbose` report, outside a code span.
- A log file makes blackbox crash, hang or run out of memory, or keeps it from reading the other logs, or leads to a result that does not say something could not be read.

These are not vulnerabilities, but we want to hear about them as bugs:

- Something an agent did that blackbox missed or misread (a false negative).
- A finding that is wrong for your session (a false positive).
- A log format change in a supported agent.

## Known limits

- The logs are written by the agent, on the machine the agent controls. An agent that was steered could have edited or deleted its own log. blackbox reports what the log says. It cannot prove the log is complete.
- Redaction is based on known token shapes and key names. A secret in an unusual format can pass through into a report. So can a token written right after a letter, a digit or `_` (`KEY_AKIA...`), because ordinary identifiers look the same there. Read a report before you share it.
- A `collect` archive is not redacted. It holds raw logs, with every secret the agents saw.
- A Codex code mode script is read, not run. A script can reach its tools in ways its text does not show. blackbox marks such a script as "not followed", also when Codex recorded commands for it, because Codex does not record everything a script can do (input typed into a running command, for one).
- Commands are read, not run. Anything hidden by a variable, an alias or a script file is not seen. `sh deploy.sh` is one command to blackbox, whatever the script does. Of encodings, only base64 that is decoded on the same command line is opened.
- Injection signs are patterns in English text. A hidden instruction in another language, in an image, or in plain wording that matches no pattern is missed.
