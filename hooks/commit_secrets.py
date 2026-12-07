#!/usr/bin/env python3
"""PreToolUse (Bash): не даёт закоммитить секреты.

Срабатывает на команды с `git commit`. Проверяет добавляемые строки и имена
файлов: то, что уже в индексе, а если в той же команде есть `git add` или
коммит с -a, то и остальные изменения рабочего каталога.

Значение найденного секрета в сообщение не попадает: только файл и вид секрета.
"""
import os
import re
import subprocess

from _common import (deny, git_args, is_secret_path, read_input, run_guarded,
                     segments, tokens)

PATTERNS = [
    ("закрытый ключ", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY")),
    ("ключ AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("токен GitHub", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})")),
    ("ключ Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("ключ OpenAI", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_-]{32,}")),
    ("токен Slack", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("ключ Google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("токен Telegram-бота", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("ключ Stripe", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    ("адрес базы с паролем",
     re.compile(r"\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis)://[^\s:/@]+:[^\s@/]{4,}@")),
    ("значение секрета в коде", re.compile(
        r"(?i)\b(password|passwd|secret|token|api[_-]?key|private[_-]?key)\b"
        r"[\"']?\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']")),
]
PLACEHOLDER = re.compile(
    r"(?i)example|changeme|change_me|placeholder|your[_-]|xxxx|<[^>]+>|\$\{|\{\{|"
    r"process\.env|os\.environ|getenv|dummy|test[_-]?(key|token|secret|password)")
MAX_FILE_BYTES = 200_000


def git(workdir, *args):
    out = subprocess.run(["git", "-C", workdir, *args], capture_output=True, text=True,
                         timeout=15, errors="replace")
    return out.stdout


def commit_scope(command):
    """Возвращает (есть ли коммит, проверять ли весь рабочий каталог, каталог из -C)."""
    commits, whole_tree, workdir = False, False, None
    for segment in segments(command):
        args, directory = git_args(tokens(segment))
        if not args:
            continue
        workdir = directory or workdir
        if args[0] == "commit":
            commits = True
            if any(t in ("-a", "--all") or re.fullmatch(r"-[a-zA-Z]*a[a-zA-Z]*", t)
                   for t in args[1:]):
                whole_tree = True
        elif args[0] == "add":
            whole_tree = True
    return commits, whole_tree, workdir


def added_lines(diff):
    """Из вывода git diff возвращает пары (файл, добавленная строка)."""
    current = "?"
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current = line[4:].removeprefix("b/")
        elif line.startswith("+") and not line.startswith("+++"):
            yield current, line[1:]


def find_secrets(pairs):
    found = []
    for path, line in pairs:
        for label, pattern in PATTERNS:
            match = pattern.search(line)
            if match and not PLACEHOLDER.search(line):
                found.append((path, label))
                break
    return sorted(set(found))


def main():
    event = read_input()
    if event.get("tool_name") != "Bash":
        return
    command = (event.get("tool_input") or {}).get("command", "")
    commits, whole_tree, directory = commit_scope(command)
    if not commits:
        return
    workdir = directory or event.get("cwd") or os.getcwd()

    names = git(workdir, "diff", "--cached", "--name-only").split("\n")
    pairs = list(added_lines(git(workdir, "diff", "--cached", "-U0")))
    if whole_tree:
        names += git(workdir, "diff", "--name-only").split("\n")
        pairs += list(added_lines(git(workdir, "diff", "-U0")))
        for name in git(workdir, "ls-files", "--others", "--exclude-standard").split("\n"):
            if not name:
                continue
            names.append(name)
            full = os.path.join(workdir, name)
            try:
                if os.path.getsize(full) <= MAX_FILE_BYTES:
                    with open(full, errors="replace") as handle:
                        pairs += [(name, line) for line in handle.read().splitlines()]
            except OSError:
                pass

    secret_files = sorted({n for n in names if n and is_secret_path(n)})
    secrets = find_secrets(pairs)
    if not secret_files and not secrets:
        return
    report = ["Коммит заблокирован: в изменениях найдены секреты."]
    report += [f"  файл с секретами: {name}" for name in secret_files]
    report += [f"  {path}: {label}" for path, label in secrets]
    report.append("Убери значения из кода (они задаются переменными окружения), "
                  "добавь файл в .gitignore. Если ключ настоящий и уже был сохранён, "
                  "сообщи владельцу: его нужно перевыпустить.")
    deny("\n".join(report))


if __name__ == "__main__":
    run_guarded(main, "commit_secrets")
