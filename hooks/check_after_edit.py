#!/usr/bin/env python3
"""PostToolUse (Write|Edit): запускает быструю проверку проекта после правки кода.

Команда проверки берётся из файла .claude/hooks/check.cmd в проекте: одна строка,
например `npx tsc --noEmit` или `ruff check . && mypy src`. Пока файла нет, хук
ничего не делает, поэтому при установке хуков этот файл создаётся обязательно.

Проверка должна быть быстрой (секунды): проверка типов и линтер, а не весь набор
тестов. Если она падает, конец её вывода уходит агенту (код 2), и он исправляет
ошибку сразу, а не в конце работы.
"""
import os
import subprocess
import sys

from _common import read_input

CODE_EXTENSIONS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".py", ".go", ".rs", ".rb", ".php", ".java", ".kt", ".swift", ".cs",
}
TIMEOUT_SECONDS = 90
TAIL_LINES = 40


def main():
    event = read_input()
    tool_input = event.get("tool_input") or {}
    path = tool_input.get("file_path") or ""
    if os.path.splitext(path)[1].lower() not in CODE_EXTENSIONS:
        return 0

    project = os.environ.get("CLAUDE_PROJECT_DIR") or event.get("cwd") or os.getcwd()
    project = os.path.realpath(project)
    if not os.path.realpath(path).startswith(project + os.sep):
        return 0

    config = os.path.join(project, ".claude", "hooks", "check.cmd")
    try:
        with open(config) as handle:
            lines = [l.strip() for l in handle if l.strip() and not l.lstrip().startswith("#")]
    except OSError:
        return 0
    if not lines:
        return 0
    command = lines[0]

    try:
        result = subprocess.run(command, shell=True, cwd=project, capture_output=True,
                                text=True, timeout=TIMEOUT_SECONDS, errors="replace")
    except subprocess.TimeoutExpired:
        print(f"Проверка `{command}` не уложилась в {TIMEOUT_SECONDS} с. "
              "Сделай её быстрее или сузь: в check.cmd должна быть быстрая проверка.",
              file=sys.stderr)
        return 2
    if result.returncode == 0:
        return 0

    output = (result.stdout + "\n" + result.stderr).strip().splitlines()
    print(f"Проверка `{command}` упала после правки {os.path.relpath(path, project)}:",
          file=sys.stderr)
    print("\n".join(output[-TAIL_LINES:]), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
