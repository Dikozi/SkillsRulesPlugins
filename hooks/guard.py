#!/usr/bin/env python3
"""PreToolUse: защита от необратимых действий и от чтения секретов.

Блокирует (код 2): рекурсивное удаление корня, домашнего или текущего каталога,
принудительный пуш в основную ветку, запись на устройства, чтение и правку
файлов с секретами, вывод всего окружения.

Спрашивает владельца: пуш в основную ветку, любой принудительный пуш,
git reset --hard, git clean -f, удаление ветки, разрушающий SQL, публикацию пакета.

Это страховочная сетка, а не граница безопасности: разбор команд оболочки
приблизителен, и хитро записанную команду он не распознает.
"""
import os
import re
import subprocess

from _common import (ask, deny, git_args, is_secret_path, read_input,
                     run_guarded, segments, tokens)

MAIN_BRANCHES = {"main", "master"}
ROOT_TARGETS = {"/", "/*", "~", "~/", "~/*", "$HOME", "${HOME}", "$HOME/", "$HOME/*",
                ".", "./", "./*", "..", "../", "*"}
# Команды, которые упоминают имя файла, но не читают его содержимое.
HARMLESS = {"echo", "printf", "touch", "ls", "test", "[", "rm", "chmod", "stat", "mkdir"}
DESTRUCTIVE_SQL = re.compile(
    r"\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+(TABLE\s+)?\w)", re.IGNORECASE)
DELETE_ALL = re.compile(r"\bDELETE\s+FROM\s+[\w.\"`]+\s*(;|\"|'|$)", re.IGNORECASE)


def current_branch(workdir, cwd):
    try:
        out = subprocess.run(
            ["git", "-C", workdir or cwd or ".", "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, timeout=5)
        return out.stdout.strip()
    except Exception:
        return ""


def check_rm(toks):
    while toks and toks[0] == "sudo":
        toks = toks[1:]
    if not toks or toks[0] != "rm":
        return
    flags = [t for t in toks[1:] if t.startswith("-")]
    targets = [t for t in toks[1:] if not t.startswith("-")]
    if "--no-preserve-root" in flags:
        deny("Заблокировано: rm с --no-preserve-root.")
    recursive = any(f == "--recursive" or (not f.startswith("--") and re.search("[rR]", f))
                    for f in flags)
    if recursive and any(t in ROOT_TARGETS for t in targets):
        deny("Заблокировано: рекурсивное удаление корня, домашнего или текущего каталога. "
             "Укажи конкретный каталог.")


def check_git(toks, cwd):
    args, workdir = git_args(toks)
    if not args:
        return
    sub, rest = args[0], args[1:]
    if sub == "push":
        force = any(t in ("-f", "--force") or t.startswith("+") for t in rest)
        refs = [t.lstrip("+") for t in rest if not t.startswith("-")][1:]  # без имени remote
        targets = {r.split(":")[-1].replace("refs/heads/", "") for r in refs}
        if not targets:
            targets = {current_branch(workdir, cwd)}
        to_main = bool(targets & MAIN_BRANCHES)
        if force and to_main:
            deny("Заблокировано: принудительный пуш в основную ветку.")
        if force:
            ask("Принудительный пуш переписывает историю ветки на сервере.")
        if to_main:
            ask("Пуш в основную ветку. По правилам он делается только с разрешения владельца.")
    elif sub == "reset" and "--hard" in rest:
        ask("git reset --hard безвозвратно удаляет незакоммиченные изменения.")
    elif sub == "clean" and any(t.startswith("-") and "f" in t for t in rest):
        ask("git clean -f безвозвратно удаляет неотслеживаемые файлы.")
    elif sub == "branch" and any(t in ("-D", "--delete") or t == "-d" for t in rest):
        ask("Удаление ветки.")


def check_secret_access(toks):
    if not toks:
        return
    first = os.path.basename(toks[0])
    if first in ("env", "printenv") and len(toks) == 1:
        deny("Заблокировано: вывод всего окружения может показать секреты. "
             "Проверяй наличие конкретной переменной: test -n \"$NAME\".")
    if first in HARMLESS:
        return
    for t in toks[1:]:
        if is_secret_path(t.split("=", 1)[-1]):
            deny(f"Заблокировано: команда обращается к файлу с секретами ({t}). "
                 "Секреты задаёт владелец в переменных окружения; агент их не читает.")


def check_bash(command, cwd):
    if re.search(r"\bmkfs(\.\w+)?\b", command) or re.search(r"\bof=/dev/(sd|nvme|disk)", command) \
            or re.search(r">\s*/dev/(sd|nvme|disk)", command):
        deny("Заблокировано: запись на устройство или форматирование.")
    for segment in segments(command):
        toks = tokens(segment)
        check_rm(toks)
        check_secret_access(toks)
        check_git(toks, cwd)
        if toks and toks[0] in ("npm", "pnpm", "yarn") and "publish" in toks[1:3]:
            ask("Публикация пакета в реестр необратима.")
    if DESTRUCTIVE_SQL.search(command) or DELETE_ALL.search(command):
        ask("Команда содержит разрушающий SQL (DROP, TRUNCATE или DELETE без WHERE).")


def main():
    event = read_input()
    tool = event.get("tool_name", "")
    tool_input = event.get("tool_input") or {}
    if tool == "Bash":
        check_bash(tool_input.get("command", ""), event.get("cwd", ""))
    elif tool in ("Read", "Write", "Edit", "NotebookEdit"):
        path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        if is_secret_path(path):
            deny(f"Заблокировано: {path} похож на файл с секретами. Агент такие файлы не читает "
                 "и не правит; имена переменных без значений пишутся в .env.example.")


if __name__ == "__main__":
    run_guarded(main, "guard")
