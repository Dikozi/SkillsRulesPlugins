"""Общие функции хуков. Только стандартная библиотека."""
import json
import re
import shlex
import sys

# Файлы, которые считаются секретными. Шаблоны-примеры (.env.example и
# подобные) секретами не считаются: в них лежат только имена переменных.
_SECRET_NAME = re.compile(
    r"""(^|/)(
        \.env(\.(?!(example|sample|template|dist)$)[\w.-]+)?
      | [^/]*\.(pem|key|p12|pfx|keystore)
      | id_(rsa|ed25519|ecdsa|dsa)
      | credentials\.json
      | serviceAccountKey\.json
      | secrets\.ya?ml
      | \.netrc
      | \.pypirc
    )$""",
    re.VERBOSE,
)


def is_secret_path(path):
    return bool(path) and bool(_SECRET_NAME.search(path.replace("\\", "/")))


def read_input():
    """Читает JSON события со стандартного ввода."""
    return json.loads(sys.stdin.read() or "{}")


def segments(command):
    """Делит строку оболочки на отдельные команды по ; && || | и переводам строк."""
    return [s.strip() for s in re.split(r"\|\||&&|[;|\n]", command) if s.strip()]


def tokens(segment):
    try:
        return shlex.split(segment)
    except ValueError:
        return segment.split()


def git_args(toks):
    """Для команды git возвращает (подкоманда и её аргументы, каталог из -C).

    Пропускает sudo и глобальные опции git (-C путь, -c ключ=значение и т. п.).
    Если это не git, возвращает (None, None).
    """
    toks = list(toks)
    while toks and (toks[0] == "sudo" or re.fullmatch(r"\w+=\S*", toks[0])):
        toks.pop(0)
    if not toks or toks[0] != "git":
        return None, None
    rest, workdir, i = toks[1:], None, 0
    while i < len(rest):
        t = rest[i]
        if t == "-C" and i + 1 < len(rest):
            workdir = rest[i + 1]
            i += 2
        elif t in ("-c", "--git-dir", "--work-tree", "--namespace") and i + 1 < len(rest):
            i += 2
        elif t.startswith("-"):
            i += 1
        else:
            break
    return rest[i:], workdir


def deny(reason):
    """Блокирует действие: код 2, причина уходит агенту."""
    print(reason, file=sys.stderr)
    sys.exit(2)


def ask(reason):
    """Передаёт решение владельцу: Claude Code покажет запрос разрешения."""
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": reason,
        }
    }, ensure_ascii=False))
    sys.exit(0)


def run_guarded(main, name):
    """Запускает хук-защиту так, чтобы его собственный сбой блокировал действие."""
    try:
        main()
    except SystemExit:
        raise
    except Exception as error:  # сломанная защита не должна пропускать действие
        print(f"Хук {name} завершился с ошибкой и заблокировал действие: {error!r}",
              file=sys.stderr)
        sys.exit(2)
