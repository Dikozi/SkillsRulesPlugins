#!/usr/bin/env python3
"""Проверка хуков: подаёт каждому события, как это делает Claude Code, и сверяет исход.

Запуск: python3 hooks/test_hooks.py
Исходы: allow (код 0, без вывода), ask (код 0, решение "ask"), deny (код 2).
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
failures = []


def run(script, event, env=None):
    result = subprocess.run([sys.executable, os.path.join(HERE, script)],
                            input=json.dumps(event), capture_output=True, text=True,
                            env={**os.environ, **(env or {})})
    if result.returncode == 2:
        return "deny", result.stderr
    if result.returncode == 0 and '"ask"' in result.stdout:
        return "ask", result.stdout
    if result.returncode == 0:
        return "allow", result.stdout + result.stderr
    return f"error {result.returncode}", result.stderr


def expect(name, got, want):
    outcome, detail = got
    ok = outcome == want
    print(f"{'ok  ' if ok else 'FAIL'} {want:5} {name}")
    if not ok:
        failures.append(name)
        print(f"       получено: {outcome}; {detail.strip()[:300]}")


def bash(command, cwd="/tmp"):
    return {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd}


def file_tool(tool, path):
    return {"tool_name": tool, "tool_input": {"file_path": path}, "cwd": "/tmp"}


def sh(cwd, *args):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def make_repo(branch):
    repo = tempfile.mkdtemp()
    sh(repo, "git", "init", "-q", "-b", branch)
    sh(repo, "git", "config", "user.email", "test@example.com")
    sh(repo, "git", "config", "user.name", "Test")
    sh(repo, "git", "config", "commit.gpgsign", "false")
    with open(os.path.join(repo, "README.md"), "w") as handle:
        handle.write("hello\n")
    sh(repo, "git", "add", "-A")
    sh(repo, "git", "commit", "-q", "-m", "init")
    return repo


def write(repo, name, text):
    full = os.path.join(repo, name)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as handle:
        handle.write(text)
    return full


def test_guard():
    main_repo, feature_repo = make_repo("main"), make_repo("feature")
    cases = [
        ("ls", "ls -la", "allow"),
        ("удаление каталога сборки", "rm -rf dist node_modules", "allow"),
        ("удаление вложенного пути", "rm -rf /tmp/build", "allow"),
        ("rm -rf /", "rm -rf /", "deny"),
        ("rm -fr ~", "rm -fr ~", "deny"),
        ("rm -rf . после cd", "cd app && rm -rf .", "deny"),
        ("rm -r -f $HOME", "rm -r -f $HOME", "deny"),
        ("sudo rm -rf /*", "sudo rm -rf /*", "deny"),
        ("rm --no-preserve-root", "rm -rf --no-preserve-root /x", "deny"),
        ("mkfs", "mkfs.ext4 /dev/sdb1", "deny"),
        ("dd на диск", "dd if=image.iso of=/dev/sda", "deny"),
        ("cat .env", "cat .env", "deny"),
        ("cat .env.production", "cat app/.env.production | head", "deny"),
        ("cat .env.example", "cat .env.example", "allow"),
        ("запись .env в .gitignore", "echo '.env' >> .gitignore", "allow"),
        ("чтение ключа", "base64 deploy.pem", "deny"),
        ("source .env", "source .env && npm start", "deny"),
        ("git add .env", "git add .env", "deny"),
        ("голый env", "env", "deny"),
        ("printenv в конвейере", "printenv | grep KEY", "deny"),
        ("env с переменной", "env NODE_ENV=test npm test", "allow"),
        ("printenv одной переменной", "printenv HOME", "allow"),
        ("пуш в ветку", "git push -u origin feature", "allow"),
        ("пуш в main", "git push origin main", "ask"),
        ("пуш HEAD:main", "git push origin HEAD:main", "ask"),
        ("принудительный пуш в main", "git push --force origin main", "deny"),
        ("принудительный пуш +main", "git push origin +main", "deny"),
        ("принудительный пуш в ветку", "git push -f origin feature", "ask"),
        ("force-with-lease в ветку", "git push --force-with-lease origin feature", "allow"),
        ("git reset --hard", "git reset --hard HEAD~1", "ask"),
        ("git reset мягкий", "git reset HEAD~1", "allow"),
        ("git clean -fd", "git clean -fd", "ask"),
        ("git branch -D", "git branch -D old", "ask"),
        ("git -C пуш в main", "git -C /srv/app -c push.negotiate=true push origin main", "ask"),
        ("DROP TABLE", "psql -c 'DROP TABLE users'", "ask"),
        ("DELETE без WHERE", 'sqlite3 db "DELETE FROM users;"', "ask"),
        ("DELETE с WHERE", 'sqlite3 db "DELETE FROM users WHERE id = 1;"', "allow"),
        ("npm publish", "npm publish", "ask"),
        ("npm install", "npm install express", "allow"),
        ("незакрытая кавычка", "echo 'abc", "allow"),
    ]
    for name, command, want in cases:
        expect(f"guard: {name}", run("guard.py", bash(command)), want)
    expect("guard: голый пуш на ветке main",
           run("guard.py", bash("git push", main_repo)), "ask")
    expect("guard: голый пуш на рабочей ветке",
           run("guard.py", bash("git push", feature_repo)), "allow")
    for tool, path, want in [
        ("Read", "/app/.env", "deny"), ("Edit", "/app/.env.local", "deny"),
        ("Write", "/app/keys/server.key", "deny"), ("Read", "/home/u/.ssh/id_ed25519", "deny"),
        ("Read", "/app/.env.example", "allow"), ("Write", "/app/src/env.ts", "allow"),
        ("Read", "/app/src/dotenv.py", "allow"), ("Edit", "/app/README.md", "allow"),
    ]:
        expect(f"guard: {tool} {path}", run("guard.py", file_tool(tool, path)), want)
    result = subprocess.run([sys.executable, os.path.join(HERE, "guard.py")],
                            input="это не JSON", capture_output=True, text=True)
    expect("guard: сломанный ввод блокирует",
           ("deny" if result.returncode == 2 else "allow", result.stderr), "deny")


def test_commit_secrets():
    commit = 'git commit -m "x"'
    repo = make_repo("feature")
    write(repo, "src/app.py", "print('hello')\n")
    sh(repo, "git", "add", "-A")
    expect("commit: чистый коммит", run("commit_secrets.py", bash(commit, repo)), "allow")

    repo = make_repo("feature")
    write(repo, "config.py", 'TOKEN = "ghp_' + "a" * 36 + '"\n')
    sh(repo, "git", "add", "-A")
    outcome = run("commit_secrets.py", bash(commit, repo))
    expect("commit: токен GitHub в индексе", outcome, "deny")
    expect("commit: значение секрета не попало в сообщение",
           ("allow" if "ghp_" not in outcome[1] else "deny", outcome[1]), "allow")
    expect("commit: не коммит, а статус", run("commit_secrets.py", bash("git status", repo)),
           "allow")

    repo = make_repo("feature")
    write(repo, "bot.py", 'BOT = "1234567890:' + "A" * 35 + '"\n')
    expect("commit: секрет не в индексе, простой коммит",
           run("commit_secrets.py", bash(commit, repo)), "allow")
    expect("commit: git add -A && git commit",
           run("commit_secrets.py", bash("git add -A && " + commit, repo)), "deny")

    repo = make_repo("feature")
    write(repo, "README.md", "db: postgres://admin:hunter2secret@db.internal/app\n")
    expect("commit: git commit -am с паролем базы",
           run("commit_secrets.py", bash('git commit -am "x"', repo)), "deny")

    repo = make_repo("feature")
    write(repo, ".env", "KEY=value\n")
    sh(repo, "git", "add", "-A")
    expect("commit: файл .env в индексе", run("commit_secrets.py", bash(commit, repo)), "deny")

    repo = make_repo("feature")
    write(repo, ".env.example", "API_KEY=\nDATABASE_URL=\n")
    write(repo, "settings.py", 'API_KEY = os.environ["API_KEY"]\npassword = "your_password_here"\n')
    sh(repo, "git", "add", "-A")
    expect("commit: пример и чтение из окружения",
           run("commit_secrets.py", bash(commit, repo)), "allow")

    repo = make_repo("feature")
    write(repo, "key.txt", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
    sh(repo, "git", "add", "-A")
    other = tempfile.mkdtemp()
    expect("commit: git -C из другого каталога",
           run("commit_secrets.py", bash(f'git -C {repo} commit -m "x"', other)), "deny")


def test_check_after_edit():
    project = tempfile.mkdtemp()
    code = write(project, "src/app.ts", "let x = 1\n")
    doc = write(project, "notes.md", "text\n")
    env = {"CLAUDE_PROJECT_DIR": project}
    event = {"tool_name": "Edit", "tool_input": {"file_path": code}, "cwd": project}

    expect("check: нет check.cmd", run("check_after_edit.py", event, env), "allow")
    write(project, ".claude/hooks/check.cmd", "# быстрая проверка\ntrue\n")
    expect("check: проверка проходит", run("check_after_edit.py", event, env), "allow")
    write(project, ".claude/hooks/check.cmd", "echo 'src/app.ts(1,5): error TS2322'; exit 1\n")
    outcome = run("check_after_edit.py", event, env)
    expect("check: проверка падает", outcome, "deny")
    expect("check: вывод проверки дошёл до агента",
           ("allow" if "TS2322" in outcome[1] else "deny", outcome[1]), "allow")
    expect("check: правка не кода",
           run("check_after_edit.py", {**event, "tool_input": {"file_path": doc}}, env), "allow")
    expect("check: файл вне проекта",
           run("check_after_edit.py",
               {**event, "tool_input": {"file_path": "/elsewhere/app.ts"}}, env), "allow")


def test_settings():
    with open(os.path.join(HERE, "settings.json")) as handle:
        settings = json.load(handle)
    scripts = {os.path.basename(hook["command"].split("/")[-1].rstrip('"'))
               for groups in settings["hooks"].values() for group in groups
               for hook in group["hooks"]}
    missing = [s for s in scripts if not os.path.exists(os.path.join(HERE, s))]
    expect("settings: все скрипты из настроек существуют",
           ("allow" if not missing else "deny", str(missing)), "allow")


if __name__ == "__main__":
    test_guard()
    test_commit_secrets()
    test_check_after_edit()
    test_settings()
    print(f"\n{'ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ' if not failures else 'ПРОВАЛЕНО: ' + str(len(failures))}")
    sys.exit(1 if failures else 0)
