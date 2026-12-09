#!/usr/bin/env python3
"""
Скрипт комплексной проверки стенда Модуля Б
«Развёртывание высокодоступного серверного кластера с использованием средств автоматизации»
(Чемпионат «Профессионалы» 2027, компетенция «Облачные технологии»).

Проверяет:
  1. Все 30 критериев оценки (30.00 баллов из таблицы критериев).
  2. Все дополнительные требования из текста Конкурсного задания (КЗ),
     не вынесенные в отдельные строки критериев (ALT p11, снапшоты ВМ на PVE,
     структура ~/ansible, синтаксис плейбуков, отсутствие split-brain VIP,
     доступность API через VIP:7443, tigerastatus, ответ DNS 169.254.25.10,
     распределение CoreDNS по разным узлам, здоровье etcd и т.д.).

Зависимости: только стандартная библиотека Python 3.9+ (внешние модули не требуются).

Примеры запуска:
  # С рабочего места (где есть ~/ansible и настроен ~/.ssh/config):
  python3 check_module_b.py

  # С указанием пользователя SSH, ключа и путей:
  python3 check_module_b.py --user altlinux --key ~/.ssh/id_ed25519 --ansible-dir ~/ansible

  # С явным указанием IP-адресов узлов и VIP:
  python3 check_module_b.py --hosts k8s-srv1=10.10.10.11,k8s-srv2=10.10.10.12,k8s-srv3=10.10.10.13,k8s-srv4=10.10.10.14,k8s-srv5=10.10.10.15 --vip 10.10.10.10

  # С проверкой идемпотентности prepare-nodes.yml (реальный повторный прогон плейбука):
  python3 check_module_b.py --check-idempotency

  # С проверкой ВМ и снапшотов на Proxmox VE (локально или по SSH на PVE):
  python3 check_module_b.py --pve root@10.0.70.236

"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import dataclasses
import datetime
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable


CONTROL_PLANES = ["k8s-srv1", "k8s-srv2", "k8s-srv3"]
WORKERS = ["k8s-srv4", "k8s-srv5"]
ALL_NODES = CONTROL_PLANES + WORKERS

FAST_APT_HELPER_SHA256 = "18d1ed73e1145adc137fc2976e9df20879913546a3333243437c2a0ec48bc1b0"
PVE_AUTOMATION_PROBE = r"""
test -x /root || exit 3
if test -d /root/.ssh; then
    test -x /root/.ssh || exit 3
    if test -e /root/.ssh/config; then
        test -r /root/.ssh/config || exit 3
        grep -Fxq '# === MODULE B HOSTS ===' /root/.ssh/config && echo ssh-marker
    fi
    test ! -f /root/.ssh/id_ed25519_deploy.pub || echo deploy-key
fi
echo probe-complete
"""
GUEST_AUTOMATION_PROBE = r"""
test -x /usr/local/bin && test -x /etc/apt && test -x /etc/apt/sources.list.d || exit 3
if test -f /usr/local/bin/fast_apt.py; then
    echo fast-apt
    if test -r /usr/local/bin/fast_apt.py && command -v sha256sum >/dev/null; then
        sha256sum /usr/local/bin/fast_apt.py | cut -d ' ' -f 1
    else
        echo hash-unavailable
    fi
fi
test ! -f /etc/apt/fast_mirrors_cfg.json || echo mirror-config
test ! -f /etc/apt/sources.list.d/00-fast-mirror.list || echo mirror-list
if test -e /etc/apt/sources.list; then
    test -r /etc/apt/sources.list || exit 3
    grep -Fxq '# Managed by fast_apt.py' /etc/apt/sources.list && echo apt-marker
fi
test ! -f /tmp/fast_mirrors_ranked.json || echo mirror-cache
echo probe-complete
"""

GENERAL_RESIDUE_PROBE = r"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

scope = sys.argv[1]
checker_digest = sys.argv[2]
signature = sys.argv[3]
roots = ["/root", "/home", "/opt", "/srv", "/tmp", "/var/tmp", "/usr/local/bin",
         "/usr/local/sbin", "/etc/systemd/system", "/etc/cron.d", "/var/spool/cron",
         "/etc/ansible", "/var/log"]
if scope == "pve":
    roots += ["/var/lib/vz/snippets", "/etc/pve/sdn"]
ignore = {".git", ".ssh", ".gnupg", ".cache", ".local", ".config", ".ansible", "venv",
          ".venv", "node_modules", "__pycache__", ".terraform", "site-packages", "collections",
          "journal", "containers", "pods"}
script_suffixes = {".sh", ".bash", ".zsh", ".fish", ".py", ".pl", ".rb", ".ps1", ".bat", ".cmd", ".awk"}
priority_name = re.compile(r"deploy|provision|bootstrap|setup|install|prepare|module[-_ ]?[бbv]|modul|kube|cluster|auto|ansible|terraform|pve", re.I)
actions = {
    "ВМ PVE": re.compile(rb"\b(?:qm\s+(?:create|clone|importdisk|set|start)|pvesh\s+create)\b"),
    "Ansible": re.compile(rb"\bansible-playbook\b"),
    "kubeadm init/join": re.compile(rb"\bkubeadm\s+(?:init|join)\b"),
    "Terraform apply": re.compile(rb"\bterraform\s+apply\b"),
    "настройка ОС": re.compile(rb"\b(?:apt-get\s+install|sysctl\s+-p|swapoff\s+-a|systemctl\s+(?:enable|restart))\b"),
    "применение манифестов": re.compile(rb"\bkubectl\s+apply\b"),
}
log_signs = re.compile(rb"PLAY RECAP|changed=\d+.*failed=\d+|Terraform will perform|Apply complete!")
history_names = {".bash_history", ".zsh_history", ".sh_history", "fish_history"}
findings, issues = [], []
visited, truncated = 0, False
deadline = time.monotonic() + 12
limit = 24


def note(path, reason, rank, metadata):
    findings.append((rank, path, reason, int(metadata.st_mtime)))


def sample(path, metadata, tail=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            actual = os.fstat(stream.fileno())
            if not stat.S_ISREG(actual.st_mode) or (actual.st_dev, actual.st_ino) != (metadata.st_dev, metadata.st_ino):
                return b""
            if tail and actual.st_size > 65536:
                stream.seek(-65536, os.SEEK_END)
            return stream.read(65536)
    except OSError:
        if len(issues) < 12:
            issues.append(path)
        return b""


def classify(path, metadata):
    name = os.path.basename(path)
    lower = name.lower()
    suffix = Path(lower).suffix
    if name in history_names:
        data = sample(path, metadata, tail=True)
        count = sum(bool(priority_name.search(line.decode(errors="replace"))) and
                    any(pattern.search(line) for pattern in actions.values()) for line in data.splitlines())
        if count:
            note(path, f"команды развёртывания в истории: {count} (из последних 64 КиБ)", 2, metadata)
        return
    if lower.endswith((".tfstate", ".tfstate.backup", ".tfplan", ".retry")):
        note(path, "состояние/план Terraform или файл повторного запуска Ansible", 3, metadata)
        return
    if lower.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".7z", ".bak", ".save", ".orig", ".old", ".tmp", "~")):
        if priority_name.search(lower):
            note(path, "архив или резервная копия с именем, похожим на развёртывание", 2, metadata)
        return
    if suffix in (".log", ".out") or lower == "nohup.out":
        if path.startswith("/var/log/") and not priority_name.search(lower):
            return
        data = sample(path, metadata, tail=True)
        if log_signs.search(data):
            note(path, "в логе есть результаты Ansible или Terraform", 3, metadata)
        elif lower == "nohup.out" or priority_name.search(lower):
            note(path, "кандидат в журнал запуска (по имени)", 1, metadata)
        return
    if suffix in (".tf", ".tfvars"):
        note(path, "конфигурация Terraform", 2, metadata)
        return
    if suffix in (".yml", ".yaml") and priority_name.search(lower):
        note(path, "YAML с именем, связанным с развёртыванием. Может быть частью задания", 1, metadata)
        return
    if suffix in script_suffixes or (not suffix and bool(metadata.st_mode & 0o111)):
        data = sample(path, metadata)
        if not data or b"\x00" in data:
            return
        digest = hashlib.sha256(data).hexdigest() if metadata.st_size <= len(data) else ""
        if digest == checker_digest or (b"def print_report(" in data and b"EXPECTED_K8S_MINOR" in data):
            return
        if digest == signature:
            note(path, "SHA-256 совпал с известным помощником авторазвёртывания", 5, metadata)
            return
        signals = [key for key, pattern in actions.items() if pattern.search(data)]
        if signals:
            note(path, "скрипт содержит команды: " + ", ".join(signals), 4 if len(signals) > 1 else 3, metadata)
        else:
            note(path, "файл скрипта. Связь с развёртыванием и запуск не подтверждены", 1 if priority_name.search(lower) else 0, metadata)
        return
    if suffix in (".service", ".timer") or path.startswith(("/etc/cron.d/", "/var/spool/cron/")):
        data = sample(path, metadata)
        if any(pattern.search(data) for pattern in actions.values()) or priority_name.search(lower):
            note(path, "служба, таймер или cron с признаками запуска автоматизации", 3, metadata)


def mark_error(error):
    if len(issues) < 12:
        issues.append(error.filename or "неизвестный путь")


for root in roots:
    if not os.path.lexists(root):
        continue
    if os.path.islink(root):
        continue
    for folder, dirs, files in os.walk(root, followlinks=False, onerror=mark_error):
        if visited >= 18000 or time.monotonic() >= deadline:
            truncated = True
            break
        depth = folder[len(root):].count(os.sep)
        if dirs and depth >= 5:
            truncated = True
        dirs[:] = sorted(d for d in dirs if depth < 5 and d not in ignore)
        for file in sorted(files):
            visited += 1
            if visited >= 18000 or time.monotonic() >= deadline:
                truncated = True
                break
            path = os.path.join(folder, file)
            if re.search(
                r"(?i)(?:^|[._-])(token|secret|credentials?|password)(?:[._-]|$)|\.(?:pem|key|p12)$", file
            ):
                continue
            try:
                metadata = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISREG(metadata.st_mode):
                classify(path, metadata)
    if visited >= 18000 or time.monotonic() >= deadline:
        break

ordered = sorted(set(findings), key=lambda row: (-row[0], -row[3], row[1]))
print(json.dumps({"files": ordered[:limit], "total": len(ordered), "not_read": issues,
                  "truncated": truncated, "scanned": visited}, ensure_ascii=True))
"""

def automation_audit(runner, ssh_ok):
    indicators = {
        "ssh-marker": "блок MODULE B HOSTS в /root/.ssh/config",
        "deploy-key": "/root/.ssh/id_ed25519_deploy.pub",
        "fast-apt": "/usr/local/bin/fast_apt.py",
        "mirror-config": "/etc/apt/fast_mirrors_cfg.json",
        "mirror-list": "/etc/apt/sources.list.d/00-fast-mirror.list",
        "apt-marker": "маркер Managed by fast_apt.py",
        "mirror-cache": "/tmp/fast_mirrors_ranked.json",
        FAST_APT_HELPER_SHA256: "SHA-256 fast_apt.py совпал с известным авторазвёртыванием",
    }
    details = []
    matched = incomplete = False

    def inspect(label, probe):
        nonlocal matched, incomplete
        try:
            result = probe()
        except (OSError, subprocess.TimeoutExpired):
            result = None
        tokens = set(result.stdout.splitlines()) if result else set()
        found = [description for token, description in indicators.items() if token in tokens]
        matched |= bool(found)
        complete = bool(result and result.returncode == 0 and "probe-complete" in tokens
                        and "hash-unavailable" not in tokens)
        incomplete |= not complete
        messages = found or (["известных признаков не найдено"] if complete else [])
        if not complete:
            messages.append("проверка неполная: нет доступа, не совпало имя ВМ или не удалось прочитать файл")
        details.append(f"{label}: {'; '.join(messages)}")

    if runner.pve_target:
        inspect("PVE", lambda: runner.pve(PVE_AUTOMATION_PROBE, timeout=8))
    else:
        incomplete = True
        details.append("PVE: не проверен, адрес узла неизвестен")
    for node in ALL_NODES:
        if not ssh_ok.get(node):
            incomplete = True
            details.append(f"{node}: SSH недоступен")
            continue
        command = f'test "$(hostname -s)" = {shlex.quote(node)} || exit 3\n' + GUEST_AUTOMATION_PROBE
        inspect(node, lambda: runner.ssh(node, command, timeout=8))
    details.append("Признаки относятся к известному скрипту и не устанавливают автора запуска. "
                   "Отсутствие совпадений не исключает другие способы автоматизации.")
    return ("WARN" if matched or incomplete else "PASS"), "\n".join(details)


def residue_audit(runner, ssh_ok):
    try:
        checker_digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    except (NameError, OSError):
        checker_digest = "-"

    def command(scope):
        return shlex.join(["python3", "-I", "-B", "-c", GENERAL_RESIDUE_PROBE,
                           scope, checker_digest, FAST_APT_HELPER_SHA256])

    def scan(node):
        try:
            if node == "PVE":
                if not runner.pve_target:
                    return None, "узел PVE не указан"
                result = runner.pve(command("pve"), timeout=24)
            else:
                if not ssh_ok.get(node):
                    return None, "SSH недоступен"
                identity = f'test "$(hostname -s)" = {shlex.quote(node)} || exit 3'
                result = runner.ssh(node, identity + "\n" + command("guest"), sudo=True, timeout=24)
            if result.returncode:
                return None, f"не удалось проверить (код {result.returncode})"
            return json.loads(result.stdout), ""
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return None, "не удалось прочитать результат или истекло время ожидания"

    nodes = ["PVE", *ALL_NODES]
    details = []
    review = False
    with ThreadPoolExecutor(max_workers=len(nodes)) as executor:
        reports = list(executor.map(scan, nodes))
    for node, (report, error) in zip(nodes, reports):
        if report is None:
            details.append(f"{node}: {error}")
            review = True
            continue
        files = report["files"]
        noteworthy = any(rank >= 2 for rank, _, _, _ in files)
        restricted = report["truncated"] or bool(report["not_read"])
        review |= noteworthy or restricted
        details.append(f"{node}: просмотрено файлов {report['scanned']}, "
                       f"кандидатов {report['total']}, показано {len(files)}")
        for rank, path, reason, modified in files:
            timestamp = datetime.datetime.fromtimestamp(modified, datetime.timezone.utc).isoformat(timespec="seconds")
            path_display = json.dumps(path, ensure_ascii=False)
            details.append(f"  {path_display} — {reason} · mtime {timestamp}")
        if restricted:
            details.append("  Обход ограничен глубиной, временем, числом файлов или правами доступа.")
            for path in report["not_read"]:
                details.append("  Недоступно: " + json.dumps(path, ensure_ascii=False))
    details.append("Наличие файла или команды в истории — повод для сверки. "
                   "Обычные плейбуки задания и изменение времени файла сами по себе не подтверждают запуск.")
    return ("WARN" if review else "PASS"), "\n".join(details)

EXPECTED_CORES = 2
EXPECTED_RAM_MB_MIN = 1800  # 2 GiB с учётом ядра/резерва (в критерии 2 GB RAM)
EXPECTED_DISK_GB_MIN = 18   # 20 GB с учётом разметки/единиц (GB vs GiB)

REQUIRED_MODULES = [
    "overlay",
    "br_netfilter",
    "nf_conntrack",
    "ip_vs",
    "ip_vs_rr",
    "ip_vs_wrr",
    "ip_vs_sh",
    "ip_set",
]

REQUIRED_SYSCTL = {
    "net.bridge.bridge-nf-call-iptables": "1",
    "net.bridge.bridge-nf-call-ip6tables": "1",
    "net.ipv4.ip_forward": "1",
}

EXPECTED_K8S_MINOR = "1.35."
K8S_VERSION = re.compile(r"(?<![\w.])v?1\.35\.\d+(?![\w.+-])")
EXPECTED_NODELOCALDNS_IP = "169.254.25.10"
EXPECTED_HAPROXY_API_PORT = 7443
EXPECTED_HAPROXY_STATS_PORT = 9000

KEEPALIVED_ROLES = {
    "k8s-srv1": ("MASTER", "110"),
    "k8s-srv2": ("BACKUP", "105"),
    "k8s-srv3": ("BACKUP", "100"),
}

REQUIRED_PLAYBOOKS = [
    "prepare-nodes.yml",
    "install-containerd.yml",
    "install-k8s.yml",
    "ha-control-plane.yml",
    "init-cluster.yml",
    "install-calico.yml",
    "install-nodelocaldns.yml",
    "join-controlplane.yml",
    "join-workers.yml",
]


@dataclasses.dataclass
class CheckResult:
    category: str       # "CRITERIA" или "EXTRA"
    section: str        # Раздел (1..11 или доп. раздел)
    title: str
    status: str         # "PASS", "FAIL", "WARN", "SKIP"
    max_score: float
    score: float
    detail: str


class Runner:
    """Обёртка для локальных команд, SSH на узлы и PVE."""

    def __init__(
        self,
        nodes_target: dict[str, str],
        ssh_user: str | None,
        ssh_key: str | None,
        ssh_timeout: int,
        pve_target: str | None,
        use_sudo: bool,
    ) -> None:
        self.nodes_target = nodes_target
        self.ssh_user = ssh_user
        self.ssh_key = ssh_key
        self.ssh_timeout = ssh_timeout
        self.pve_target = pve_target
        self.use_sudo = use_sudo
        self._node_user_cache: dict[str, str] = {}

    def local(
        self,
        cmd: list[str] | str,
        timeout: int = 30,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        shell = isinstance(cmd, str)
        return subprocess.run(
            cmd,
            shell=shell,
            text=True,
            capture_output=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=env,
        )

    def _build_ssh_base(self, target: str, user_override: str | None = None) -> list[str]:
        cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", f"ConnectTimeout={self.ssh_timeout}",
            "-o", "LogLevel=ERROR",
        ]
        if self.ssh_key:
            cmd.extend(["-i", os.path.expanduser(self.ssh_key)])
        user = user_override if user_override is not None else self.ssh_user
        dest = f"{user}@{target}" if user else target
        cmd.append(dest)
        return cmd

    def ssh(
        self,
        node: str,
        remote_cmd: str,
        sudo: bool = False,
        timeout: int = 25,
    ) -> subprocess.CompletedProcess:
        target = self.nodes_target.get(node, node)
        wrapped = remote_cmd
        if sudo and self.use_sudo:
            # Если уже root — sudo не обязателен; иначе выполняем через sudo -n bash -c
            wrapped = (
                "if [ \"$(id -u)\" -eq 0 ]; then "
                f"bash -c {shlex.quote(remote_cmd)}; "
                "else "
                f"sudo -n bash -c {shlex.quote(remote_cmd)}; "
                "fi"
            )
        else:
            wrapped = f"bash -c {shlex.quote(remote_cmd)}"

        cmd = self._build_ssh_base(target)
        cmd.append(wrapped)
        try:
            return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 124, "", f"таймаут SSH ({timeout}с) к {target}")

    def pve(self, remote_cmd: str, timeout: int = 25) -> subprocess.CompletedProcess:
        if self.pve_target == "local":
            return self.local(["bash", "-c", remote_cmd], timeout=timeout)
        if not self.pve_target:
            return subprocess.CompletedProcess([], 1, "", "PVE не задан")
        cmd = self._build_ssh_base(self.pve_target, user_override="")
        cmd.append(f"bash -c {shlex.quote(remote_cmd)}")
        try:
            return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 124, "", f"таймаут SSH к PVE {self.pve_target}")


def detect_local_pve() -> bool:
    return Path("/usr/sbin/qm").exists() or subprocess.run(
        ["which", "qm"], capture_output=True, text=True
    ).returncode == 0


def parse_inventory_hosts(ansible_dir: Path) -> dict[str, str]:
    """Пытается вытащить IP-адреса k8s-srv1..5 из inventory / hosts в ~/ansible."""
    found: dict[str, str] = {}
    candidates = [
        ansible_dir / "inventory",
        ansible_dir / "hosts",
        ansible_dir / "hosts.ini",
        ansible_dir / "inventory.ini",
        ansible_dir / "hosts.yml",
        ansible_dir / "inventory.yml",
        ansible_dir / "inventory" / "hosts",
        ansible_dir / "inventory" / "hosts.ini",
        ansible_dir / "inventory" / "hosts.yml",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            txt = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in txt.splitlines():
            line_clean = line.split("#", 1)[0].strip()
            if not line_clean:
                continue
            for node in ALL_NODES:
                if re.match(rf"^{re.escape(node)}(\s|:|$)", line_clean):
                    m = re.search(r"ansible_host\s*[:=]\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line_clean)
                    if m:
                        found[node] = m.group(1)
                    elif node not in found:
                        # В YAML inventory строка может быть просто `k8s-srv1:` и ниже `ansible_host:`
                        found.setdefault(node, node)
        # Простой разбор YAML-блока (на случай многострочного inventory.yml)
        current_node = None
        for line in txt.splitlines():
            s = line.strip()
            for node in ALL_NODES:
                if re.match(rf"^{re.escape(node)}\s*:\s*$", s):
                    current_node = node
                    break
            else:
                if current_node and "ansible_host:" in s:
                    m = re.search(r"ansible_host:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", s)
                    if m:
                        found[current_node] = m.group(1)
                        current_node = None
    return found


def resolve_targets(
    hosts_arg: str | None,
    ansible_dir: Path,
) -> dict[str, str]:
    targets: dict[str, str] = {n: n for n in ALL_NODES}
    inv_hosts = parse_inventory_hosts(ansible_dir)
    for n, h in inv_hosts.items():
        if h:
            targets[n] = h
    if hosts_arg:
        for item in hosts_arg.split(","):
            item = item.strip()
            if "=" in item:
                k, v = item.split("=", 1)
                k, v = k.strip(), v.strip()
                if k in targets and v:
                    targets[k] = v
    return targets


def resolve_ip_for_node(runner: Runner, node: str) -> str | None:
    """Определяет реальный внутренний IP узла (через target, ssh -G или удалённый ip -4)."""
    t = runner.nodes_target.get(node, node)
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", t):
        return t
    # Пробуем ssh -G
    r_g = runner.local(["ssh", "-G", t], timeout=5)
    if r_g.returncode == 0:
        m = re.search(r"^hostname\s+(\S+)", r_g.stdout, re.M)
        if m and re.match(r"^\d+\.\d+\.\d+\.\d+$", m.group(1)):
            return m.group(1)
    # Пробуем на самом узле взять primary IP (без VIP и link-local)
    r_ip = runner.ssh(node, "hostname -I | awk '{print $1}'", timeout=8)
    if r_ip.returncode == 0:
        cand = r_ip.stdout.strip().split()
        if cand and re.match(r"^\d+\.\d+\.\d+\.\d+$", cand[0]):
            return cand[0]
    try:
        return socket.gethostbyname(t)
    except OSError:
        return None


def detect_vip(runner: Runner, explicit_vip: str | None) -> str | None:
    if explicit_vip:
        return explicit_vip.strip()
    # 1. Из /etc/keepalived/keepalived.conf на k8s-srv1
    r1 = runner.ssh("k8s-srv1", "cat /etc/keepalived/keepalived.conf 2>/dev/null", sudo=True)
    if r1.returncode == 0 and r1.stdout:
        m = re.search(
            r"virtual_ipaddress\s*\{([^}]+)\}",
            r1.stdout,
            re.S,
        )
        if m:
            ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+)", m.group(1))
            if ip_m:
                return ip_m.group(1)
    # 2. Из /etc/kubernetes/kubeadm-config.yaml
    r2 = runner.ssh("k8s-srv1", "cat /etc/kubernetes/kubeadm-config.yaml 2>/dev/null", sudo=True)
    if r2.returncode == 0 and r2.stdout:
        m = re.search(r"controlPlaneEndpoint:\s*[\"']?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):\d+", r2.stdout)
        if m:
            return m.group(1)
    return None


def http_get(url: str, timeout: int = 8) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return 0, str(exc)


def read_playbook(ansible_dir: Path, filename: str) -> str:
    for p in [ansible_dir / filename, ansible_dir / "playbooks" / filename]:
        if p.is_file():
            return p.read_text(encoding="utf-8", errors="ignore")
    return ""


def parse_kubectl_json(runner: Runner, kubectl_args: str, timeout: int = 20) -> tuple[bool, dict | list | str]:
    cmd = f"KUBECONFIG=/etc/kubernetes/admin.conf kubectl {kubectl_args} -o json"
    r = runner.ssh("k8s-srv1", cmd, sudo=True, timeout=timeout)
    if r.returncode != 0:
        return False, (r.stderr.strip() or r.stdout.strip() or f"rc={r.returncode}")
    try:
        return True, json.loads(r.stdout)
    except json.JSONDecodeError as exc:
        return False, f"ошибка разбора JSON: {exc}"


def extract_kubeadm_field(cfg_text: str, key: str) -> str | None:
    m = re.search(rf"^\s*{re.escape(key)}\s*:\s*[\"']?([^\"'#\n\r]+)[\"']?", cfg_text, re.M)
    return m.group(1).strip() if m else None


def run_checks(args: argparse.Namespace) -> tuple[list[CheckResult], dict]:
    ansible_dir = Path(args.ansible_dir).expanduser().resolve()

    ansible_env = dict(os.environ, LC_ALL="C.UTF-8", LANG="C.UTF-8", PYTHONUTF8="1")

    def ansible_command(name):
        bundled = ansible_dir / "venv" / "bin" / name
        if bundled.is_file() and os.access(bundled, os.X_OK):
            return str(bundled)
        executable = shutil.which(name)
        if executable:
            return executable
        raise ValueError(f"{name} не найден в {bundled.parent} и PATH")
    targets = resolve_targets(args.hosts, ansible_dir)

    pve_target = args.pve
    if not pve_target and detect_local_pve():
        pve_target = "local"

    runner = Runner(
        nodes_target=targets,
        ssh_user=args.user,
        ssh_key=args.key,
        ssh_timeout=args.ssh_timeout,
        pve_target=pve_target,
        use_sudo=not args.no_sudo,
    )

    node_ips: dict[str, str] = {}
    for n in ALL_NODES:
        ip = resolve_ip_for_node(runner, n)
        if ip:
            node_ips[n] = ip

    vip = detect_vip(runner, args.vip)
    results: list[CheckResult] = []

    def add_check(
        category: str,
        section: str,
        title: str,
        max_score: float,
        fn: Callable[[], tuple[str, str]],
    ) -> None:
        try:
            status, detail = fn()
        except Exception as exc:
            status, detail = "FAIL", f"исключение при проверке: {exc}"
        score = max_score if status == "PASS" else 0.0
        results.append(
            CheckResult(
                category=category,
                section=section,
                title=title,
                status=status,
                max_score=max_score,
                score=score,
                detail=detail,
            )
        )

    # Кэшируем базовый доступ к узлам
    ssh_ok: dict[str, bool] = {}
    for n in ALL_NODES:
        r = runner.ssh(n, "hostnamectl --static 2>/dev/null || hostname", timeout=10)
        ssh_ok[n] = (r.returncode == 0)

    # Кэшируем kubeadm-config.yaml на k8s-srv1
    r_kadm_cfg = runner.ssh("k8s-srv1", "cat /etc/kubernetes/kubeadm-config.yaml 2>/dev/null", sudo=True)
    kubeadm_cfg_txt = r_kadm_cfg.stdout if r_kadm_cfg.returncode == 0 else ""

    # ==========================================================================
    # РАЗДЕЛ 1. Подготовка виртуального стенда (Критерии: 3.00 б. + Доп. КЗ)
    # ==========================================================================
    sec1 = "1. Подготовка виртуального стенда"

    def c1_vms_and_hostnames() -> tuple[str, str]:
        bad_ssh = [n for n in ALL_NODES if not ssh_ok[n]]
        bad_names = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                continue
            r = runner.ssh(n, "hostname -s 2>/dev/null || hostname", timeout=8)
            actual = r.stdout.strip()
            if actual != n:
                bad_names.append(f"{n}(факт={actual})")
        pve_note = ""
        if runner.pve_target:
            rp = runner.pve("qm list")
            if rp.returncode == 0:
                missing_pve = [
                    n for n in ALL_NODES
                    if not re.search(rf"\b{re.escape(n)}\b\s+running\b", rp.stdout)
                ]
                if missing_pve:
                    bad_names.append(f"PVE не running: {missing_pve}")
                else:
                    pve_note = ", PVE: все 5 running"
        if bad_ssh or bad_names:
            parts = []
            if bad_ssh:
                parts.append(f"нет SSH до {bad_ssh}")
            if bad_names:
                parts.append(f"несовпадение имён/статуса: {bad_names}")
            return "FAIL", "; ".join(parts)
        return "PASS", f"все 5 узлов доступны и имена совпадают{pve_note}"

    def c1_hw_specs() -> tuple[str, str]:
        issues = []
        summary = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                issues.append(f"{n}: недоступен")
                continue
            r = runner.ssh(
                n,
                "nproc; free -m | awk '/^Mem:/{print $2}'; lsblk -bdno SIZE,TYPE | awk '$2==\"disk\"{sum+=$1} END{printf \"%.1f\\n\", sum/1000000000}'",
            )
            lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
            if len(lines) < 3:
                issues.append(f"{n}: не удалось прочитать параметры")
                continue
            cpus = int(lines[0])
            ram_mb = int(lines[1])
            disk_gb = float(lines[2].replace(",", "."))
            if (
                cpus != EXPECTED_CORES
                or not (1700 <= ram_mb <= 2300)
                or not (18.0 <= disk_gb <= 23.0)
            ):
                issues.append(f"{n}: {cpus} CPU, {ram_mb} MiB RAM, {disk_gb} GB диск")
            elif n == "k8s-srv1":
                summary.append(f"пример {n}: {cpus} vCPU, {ram_mb} MiB, {disk_gb} GB")
        if issues:
            return "FAIL", "; ".join(issues)
        return "PASS", f"все 5 ВМ соответствуют 2 vCPU / 2 GB RAM / 20 GB ({', '.join(summary)})"

    def c1_network_mesh() -> tuple[str, str]:
        failed_ip = []
        failed_name = []
        for src in ALL_NODES:
            if not ssh_ok[src]:
                failed_ip.append(f"{src}: нет SSH")
                continue
            peers = [p for p in ALL_NODES if p != src]
            cmds = []
            for p in peers:
                ip = node_ips.get(p)
                cmds.append(f"(ping -c1 -W2 {shlex.quote(p)} >/dev/null 2>&1 || echo FAIL_NAME:{p})")
                if ip and ip != p:
                    cmds.append(f"(ping -c1 -W2 {shlex.quote(ip)} >/dev/null 2>&1 || echo FAIL_IP:{p}={ip})")
            r = runner.ssh(src, " ; ".join(cmds), timeout=30)
            f_ip = [ln for ln in r.stdout.splitlines() if ln.startswith("FAIL_IP:")]
            f_nm = [ln for ln in r.stdout.splitlines() if ln.startswith("FAIL_NAME:")]
            if f_ip:
                failed_ip.append(f"{src}->[{', '.join(f_ip)}]")
            if f_nm:
                failed_name.append(f"{src}->[{', '.join(f_nm)}]")
        if failed_ip:
            return "FAIL", "; ".join(failed_ip)
        if failed_name and len(failed_name) == len(ALL_NODES):
            # Если IP-адреса вообще не резолвятся по именам — критерий допускает "по IP или именам",
            # но для HAProxy/k8s имена критичны, поэтому проверяем это отдельно в EXTRA.
            return "PASS", "IP-связность между всеми 5 ВМ есть (имена хостов не резолвятся, см. доп. проверку)"
        if failed_name:
            return "FAIL", f"частично не пингуются имена: {'; '.join(failed_name)}"
        return "PASS", "полная IP- и DNS/hosts-связность между всеми 5 ВМ"

    add_check("CRITERIA", sec1, "Созданы 5 ВМ k8s-srv1..k8s-srv5 и заданы имена хостов", 1.00, c1_vms_and_hostnames)
    add_check("CRITERIA", sec1, "Характеристики каждой ВМ: 2 vCPU, 2 GB RAM, 20 GB SSD/HDD", 1.00, c1_hw_specs)
    add_check("CRITERIA", sec1, "Сетевая связность (ping) между всеми ВМ", 1.00, c1_network_mesh)

    # Доп. проверки раздела 1 из КЗ
    def e1_os_release() -> tuple[str, str]:
        non_alt = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                non_alt.append(f"{n}: недоступен")
                continue
            r = runner.ssh(n, "cat /etc/os-release")
            m = re.search(r'PRETTY_NAME="?([^"\n]+)', r.stdout)
            pname = m.group(1) if m else "неизвестно"
            if "alt" not in pname.lower() and "p11" not in r.stdout.lower():
                non_alt.append(f"{n}: {pname}")
        if non_alt:
            return "WARN", f"не ALT p11 (или совместимый образ): {'; '.join(non_alt)}"
        return "PASS", "на всех 5 ВМ используется ALT p11"

    def e1_snapshots() -> tuple[str, str]:
        if not runner.pve_target:
            return "SKIP", "PVE не указан (используйте --pve root@<ip-pve> для проверки snapshot)"
        rp = runner.pve("qm list")
        if rp.returncode != 0:
            return "WARN", f"не удалось выполнить qm list на PVE: {rp.stderr.strip()}"
        no_snap = []
        snap_info = []
        for n in ALL_NODES:
            m = re.search(rf"^\s*(\d+)\s+{re.escape(n)}\b", rp.stdout, re.M)
            if not m:
                no_snap.append(f"{n}(VMID не найден)")
                continue
            vmid = m.group(1)
            rs = runner.pve(f"qm listsnapshot {vmid}")
            snaps = [
                ln.strip() for ln in rs.stdout.splitlines()
                if ln.strip() and "current" not in ln.lower()
            ]
            if not snaps:
                no_snap.append(f"{n}(vmid={vmid})")
            else:
                snap_info.append(f"{n}:{len(snaps)}")
        if no_snap:
            return "FAIL", f"отсутствуют снапшоты (Задание 1.f) на: {', '.join(no_snap)}"
        return "PASS", f"снапшоты созданы на всех 5 ВМ ({', '.join(snap_info)})"

    def e1_ansible_workspace() -> tuple[str, str]:
        if not ansible_dir.is_dir():
            return "FAIL", f"каталог {ansible_dir} не найден (Задание 1.g)"
        r_ver = runner.local([ansible_command("ansible"), "--version"], cwd=ansible_dir, env=ansible_env)
        if r_ver.returncode != 0:
            return "FAIL", "утилита ansible не установлена на рабочем месте"
        missing_pb = [
            pb for pb in REQUIRED_PLAYBOOKS
            if not (ansible_dir / pb).is_file() and not (ansible_dir / "playbooks" / pb).is_file()
        ]
        has_inv = any(
            (ansible_dir / f).is_file()
            for f in ["inventory", "hosts", "hosts.ini", "inventory.ini", "hosts.yml", "inventory.yml"]
        ) or (ansible_dir / "inventory").is_dir()
        has_cfg = (ansible_dir / "ansible.cfg").is_file()
        if missing_pb:
            return "FAIL", f"в {ansible_dir} отсутствуют плейбуки: {missing_pb}"
        ver_line = r_ver.stdout.splitlines()[0] if r_ver.stdout else "ansible"
        notes = [ver_line, f"inventory={'да' if has_inv else 'нет'}", f"ansible.cfg={'да' if has_cfg else 'нет'}"]
        if not has_inv:
            return "WARN", f"все 9 плейбуков есть, но не найден файл inventory ({', '.join(notes)})"
        return "PASS", f"все 9 плейбуков на месте ({', '.join(notes)})"

    def e1_hosts_resolution() -> tuple[str, str]:
        missing = []
        for src in ALL_NODES:
            if not ssh_ok[src]:
                continue
            r = runner.ssh(
                src,
                "for h in " + " ".join(ALL_NODES) + "; do getent hosts $h >/dev/null || echo $h; done",
            )
            bad = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
            if bad:
                missing.append(f"{src} не знает {bad}")
        if missing:
            return "FAIL", "; ".join(missing)
        return "PASS", "все узлы разрешают имена k8s-srv1..k8s-srv5 (через /etc/hosts или DNS)"

    add_check("EXTRA", sec1, "[КЗ 1.b] ОС ALT p11 cloud на всех ВМ", 0.0, e1_os_release)
    add_check("EXTRA", sec1, "[КЗ 1.e] Разрешение имён k8s-srv1..k8s-srv5 между всеми узлами", 0.0, e1_hosts_resolution)
    add_check("EXTRA", sec1, "[КЗ 1.f] Наличие Snapshot на всех 5 ВМ в PVE", 0.0, e1_snapshots)
    add_check("EXTRA", sec1, "[КЗ 1.g] Установлен Ansible и все 9 плейбуков лежат в ~/ansible", 0.0, e1_ansible_workspace)

    # ==========================================================================
    # РАЗДЕЛ 2. prepare-nodes.yml (Критерии: 4.00 б. + Доп. КЗ)
    # ==========================================================================
    sec2 = "2. Плейбук prepare-nodes.yml"

    def c2_swap_disabled() -> tuple[str, str]:
        pb = read_playbook(ansible_dir, "prepare-nodes.yml")
        pb_has_swap = bool(re.search(r"swapoff|fstab|swap", pb, re.I))
        bad = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r = runner.ssh(
                n,
                "cat /proc/swaps && echo '---FSTAB---' && cat /etc/fstab",
            )
            parts = r.stdout.split("---FSTAB---")
            if r.returncode != 0 or len(parts) != 2 or not parts[0].startswith("Filename"):
                return "WARN", f"{n}: не удалось подтвердить состояние swap или прочитать /etc/fstab"
            active_swap = parts[0].strip().splitlines()[1:]
            fstab_swap = [line for line in parts[1].splitlines()
                          if line.partition("#")[0].split()[2:3] == ["swap"]]
            if active_swap or fstab_swap:
                bad.append(f"{n}(active='{active_swap}', fstab='{fstab_swap}')")
        if bad:
            return "FAIL", "; ".join(bad)
        if not pb_has_swap:
            return "WARN", "swap отключён на всех узлах, но в prepare-nodes.yml не найдено упоминание swap/fstab"
        return "PASS", "Swap отключён на всех ВМ, активных записей swap в /etc/fstab нет, плейбук предусматривает отключение."

    def c2_kernel_modules() -> tuple[str, str]:
        bad = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r = runner.ssh(n, "lsmod | awk '{print $1}'")
            loaded = set(r.stdout.split())
            missing = [m for m in REQUIRED_MODULES if m not in loaded]
            if missing:
                bad.append(f"{n}: нет {missing}")
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", f"загружены все 8 модулей на всех узлах ({', '.join(REQUIRED_MODULES)})"

    def c2_sysctl_params() -> tuple[str, str]:
        bad = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r_file = runner.ssh(n, "cat /etc/sysctl.d/99-kubernetes.conf 2>/dev/null")
            if r_file.returncode != 0 or not r_file.stdout.strip():
                bad.append(f"{n}: нет /etc/sysctl.d/99-kubernetes.conf")
                continue
            for k, expected in REQUIRED_SYSCTL.items():
                if not re.search(rf"^\s*{re.escape(k)}\s*=\s*{re.escape(expected)}\b", r_file.stdout, re.M):
                    bad.append(f"{n}: в файле нет {k}={expected}")
                    continue
                kernel_path = "/proc/sys/" + k.replace(".", "/")
                r_val = runner.ssh(n, f"cat {shlex.quote(kernel_path)}")
                if r_val.returncode != 0 or not r_val.stdout.strip():
                    bad.append(f"{n}: не удалось прочитать {kernel_path} (код {r_val.returncode})")
                elif r_val.stdout.strip() != expected:
                    bad.append(f"{n}: sysctl {k}={r_val.stdout.strip()} != {expected}")
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", "файл /etc/sysctl.d/99-kubernetes.conf и текущие значения sysctl = 1 на всех узлах"

    def c2_idempotency() -> tuple[str, str]:
        pb_path = None
        for p in [ansible_dir / "prepare-nodes.yml", ansible_dir / "playbooks" / "prepare-nodes.yml"]:
            if p.is_file():
                pb_path = p
                break
        if not pb_path:
            return "FAIL", "файл prepare-nodes.yml не найден"
        playbook_args = [str(pb_path)]
        for inv_name in ["inventory", "hosts", "hosts.ini", "inventory.ini", "hosts.yml", "inventory.yml"]:
            if (ansible_dir / inv_name).exists():
                playbook_args.extend(["-i", str(ansible_dir / inv_name)])
                break
        if not args.check_idempotency:
            try:
                executable = ansible_command("ansible-playbook")
            except ValueError:
                executable = "ansible-playbook"
            manual = shlex.join([executable, *playbook_args, "--limit", ",".join(ALL_NODES)])
            return "SKIP", "\n".join([
                "Повторный прогон не запрошен. Для автоматической проверки используйте --check-idempotency.",
                "Для ручной проверки выполните по одной строке:",
                f"  cd {shlex.quote(str(ansible_dir))}",
                "  export LC_ALL=C.UTF-8 LANG=C.UTF-8 PYTHONUTF8=1",
                f"  {manual} --list-hosts",
                "Убедитесь, что в списке ровно k8s-srv1–k8s-srv5. Затем выполните:",
                f"  {manual}",
                "Ожидается: PLAY RECAP содержит пять ВМ, у каждой changed=0, failed=0, unreachable=0.",
                "Поле skipped в PLAY RECAP может быть больше нуля, если отдельная задача не понадобилась.",
            ])
        cmd = [ansible_command("ansible-playbook"), *playbook_args]
        r = runner.local(cmd, timeout=180, cwd=ansible_dir, env=ansible_env)
        recap_lines = [
            ln.strip() for ln in r.stdout.splitlines()
            if re.search(r"changed=\d+.*failed=\d+", ln)
        ]
        if r.returncode != 0 or not recap_lines:
            err_tail = (r.stderr or r.stdout)[-400:].strip()
            return "FAIL", f"ошибка запуска (rc={r.returncode}): {err_tail}"
        recap_hosts = [line.partition(":")[0].strip() for line in recap_lines]
        if sorted(recap_hosts) != sorted(ALL_NODES):
            return "WARN", f"PLAY RECAP должен содержать по одной строке для каждой из пяти ВМ. Получено: {recap_hosts}"
        non_idem = []
        for ln in recap_lines:
            mc = re.search(r"changed=(\d+)", ln)
            mf = re.search(r"failed=(\d+)", ln)
            mu = re.search(r"unreachable=(\d+)", ln)
            c = int(mc.group(1)) if mc else -1
            f = int(mf.group(1)) if mf else -1
            u = int(mu.group(1)) if mu else 0
            if c != 0 or f != 0 or u != 0:
                non_idem.append(ln)
        if non_idem:
            return "FAIL", f"нарушена идемпотентность: {'; '.join(non_idem)}"
        return "PASS", f"повторный запуск идемпотентен (changed=0, failed=0 на всех {len(recap_lines)} хостах)"

    add_check("CRITERIA", sec2, "prepare-nodes.yml отключает swap и комментирует запись в /etc/fstab", 1.00, c2_swap_disabled)
    add_check("CRITERIA", sec2, "Загружены все требуемые модули ядра (overlay, br_netfilter, ip_vs*, ip_set)", 1.00, c2_kernel_modules)
    add_check("CRITERIA", sec2, "Параметры ядра заданы в /etc/sysctl.d/99-kubernetes.conf и применены", 1.00, c2_sysctl_params)
    add_check("CRITERIA", sec2, "Плейбук prepare-nodes.yml идемпотентен (changed=0, failed=0)", 1.00, c2_idempotency)

    def e2_modules_persistent() -> tuple[str, str]:
        missing_persist = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                continue
            r = runner.ssh(n, "cat /etc/modules-load.d/*.conf 2>/dev/null")
            txt = r.stdout
            miss = [m for m in REQUIRED_MODULES if not re.search(rf"^\s*{re.escape(m)}\b", txt, re.M)]
            if miss:
                missing_persist.append(f"{n}:{miss}")
        if missing_persist:
            return "WARN", f"модули загружены сейчас, но не прописаны в /etc/modules-load.d/: {'; '.join(missing_persist)}"
        return "PASS", "все модули прописаны в /etc/modules-load.d/ для автозагрузки после перезагрузки"

    add_check("EXTRA", sec2, "[Доп.] Автозагрузка модулей ядра в /etc/modules-load.d/", 0.0, e2_modules_persistent)

    # ==========================================================================
    # РАЗДЕЛ 3. install-containerd.yml (Критерии: 3.00 б. + Доп. КЗ)
    # ==========================================================================
    sec3 = "3. Плейбук install-containerd.yml"

    def c3_containerd_installed() -> tuple[str, str]:
        bad = []
        ver_sample = ""
        for n in ALL_NODES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r = runner.ssh(
                n,
                'pid=$(systemctl show -p MainPID --value containerd) && '
                'test "$pid" -gt 0 && /proc/$pid/exe --version && systemctl is-active containerd',
                sudo=True,
            )
            if r.returncode != 0 or "active" not in r.stdout:
                bad.append(f"{n}: rc={r.returncode} out={r.stdout.strip()}")
            elif not ver_sample:
                ver_sample = r.stdout.splitlines()[0].strip()
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", f"containerd установлен и работает на всех пяти узлах ({ver_sample})"

    def c3_systemd_cgroup() -> tuple[str, str]:
        bad, unknown = [], []
        for n in ALL_NODES:
            r = runner.ssh(n, "crictl info", sudo=True)
            try:
                if r.returncode:
                    raise ValueError("CRI недоступен")
                config = json.loads(r.stdout)["config"]["containerd"]
                runtime = config["defaultRuntimeName"]
                enabled = config["runtimes"][runtime]["options"]["SystemdCgroup"]
                if not isinstance(enabled, bool):
                    raise ValueError("неизвестный формат SystemdCgroup")
            except (KeyError, TypeError, ValueError):
                unknown.append(n)
                continue
            if not enabled:
                bad.append(f"{n}: SystemdCgroup=false у runtime {runtime}")
        if unknown:
            bad.append(f"CRI не отдал активную настройку на {', '.join(unknown)}")
        if bad:
            return ("WARN" if len(bad) == 1 and unknown else "FAIL"), "; ".join(bad)
        return "PASS", "Действующий runtime на всех пяти узлах сообщает SystemdCgroup=true через CRI"

    def c3_crictl() -> tuple[str, str]:
        bad = []
        ver = ""
        for n in ALL_NODES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r = runner.ssh(n, "crictl --version && crictl ps >/dev/null", sudo=True)
            if r.returncode != 0:
                bad.append(f"{n}: {r.stderr.strip() or r.stdout.strip()}")
            elif not ver:
                ver = r.stdout.splitlines()[0].strip()
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", f"crictl --version и crictl ps работают без ошибок на всех 5 узлах ({ver})"

    add_check("CRITERIA", sec3, "containerd установлен и активен на всех узлах", 1.00, c3_containerd_installed)
    add_check("CRITERIA", sec3, "В /etc/containerd/config.toml включён SystemdCgroup = true", 1.00, c3_systemd_cgroup)
    add_check("CRITERIA", sec3, "Утилита crictl доступна и подключается к containerd на всех узлах", 1.00, c3_crictl)

    # ==========================================================================
    # РАЗДЕЛ 4. install-k8s.yml (Критерии: 2.00 б.)
    # ==========================================================================
    sec4 = "4. Плейбук install-k8s.yml"

    def c4_k8s_packages() -> tuple[str, str]:
        bad = []
        versions: set[str] = set()
        for n in ALL_NODES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r = runner.ssh(
                n,
                "kubeadm version -o short 2>/dev/null; kubelet --version 2>/dev/null; kubectl version --client 2>/dev/null | head -n1",
            )
            lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
            if len(lines) < 3:
                bad.append(f"{n}: не все утилиты найдены ({lines})")
                continue
            for label, val in zip(("kubeadm", "kubelet", "kubectl"), lines):
                if not K8S_VERSION.search(val):
                    bad.append(f"{n}: {label}={val} (ожидалась ветка {EXPECTED_K8S_MINOR}x)")
                elif label == "kubeadm":
                    versions.add(val)
        if bad:
            return "FAIL", "; ".join(bad)
        ver_str = ", ".join(sorted(versions))
        return "PASS", f"kubeadm, kubelet и kubectl установлены на всех пяти узлах ({ver_str}). Принимаются 1.35.0 и другие стабильные 1.35.x."

    def c4_kubelet_service() -> tuple[str, str]:
        bad = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r = runner.ssh(n, "systemctl is-enabled kubelet && systemctl is-active kubelet")
            lines = r.stdout.strip().splitlines()
            if r.returncode != 0 or len(lines) < 2 or lines[0] != "enabled" or lines[1] != "active":
                bad.append(f"{n}: status={lines}")
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", "служба kubelet enabled и active (running) на всех 5 узлах"

    add_check("CRITERIA", sec4, f"Установлены kubelet, kubeadm, kubectl версии {EXPECTED_K8S_MINOR}x на всех узлах", 1.00, c4_k8s_packages)
    add_check("CRITERIA", sec4, "Служба kubelet включена и запущена на всех узлах", 1.00, c4_kubelet_service)

    # ==========================================================================
    # РАЗДЕЛ 5. ha-control-plane.yml (Критерии: 4.00 б. + Доп. КЗ)
    # ==========================================================================
    sec5 = "5. Плейбук ha-control-plane.yml (Keepalived + HAProxy)"

    def c5_packages_installed() -> tuple[str, str]:
        bad = []
        for n in CONTROL_PLANES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r = runner.ssh(
                n,
                r"""export LC_ALL=C
if command -v rpm >/dev/null && rpm -q keepalived haproxy; then
    :
elif command -v dpkg-query >/dev/null; then
    statuses=$(dpkg-query -W -f='${Status}\n' keepalived haproxy) || exit 1
    printf '%s\n' "$statuses"
    [ "$(printf '%s\n' "$statuses" | grep -cx 'install ok installed')" -eq 2 ] || exit 1
else
    echo 'Пакеты keepalived и haproxy не подтверждены' >&2
    exit 1
fi
systemctl is-active keepalived haproxy""",
            )
            if r.returncode != 0 or r.stdout.strip().splitlines()[-2:] != ["active", "active"]:
                bad.append(f"{n}: {r.stdout.strip() or r.stderr.strip()}")
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", "keepalived и haproxy установлены и active на k8s-srv1..3"

    def c5_keepalived_config() -> tuple[str, str]:
        bad = []
        vip_holders = []
        for n in CONTROL_PLANES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            exp_state, exp_prio = KEEPALIVED_ROLES[n]
            r = runner.ssh(n, "cat /etc/keepalived/keepalived.conf 2>/dev/null", sudo=True)
            txt = r.stdout
            if not txt.strip():
                bad.append(f"{n}: пустой/отсутствует keepalived.conf")
                continue
            if not re.search(rf"\bstate\s+{exp_state}\b", txt):
                bad.append(f"{n}: ожидался state {exp_state}")
            if not re.search(rf"\bpriority\s+{exp_prio}\b", txt):
                bad.append(f"{n}: ожидался priority {exp_prio}")
            if vip:
                if vip not in txt:
                    bad.append(f"{n}: VIP {vip} не найден в keepalived.conf")
                r_ip = runner.ssh(
                    n,
                    f"ip -4 -o addr show | awk '{{print $4}}' | cut -d/ -f1 | grep -Fxq {shlex.quote(vip)} && echo HAS_VIP || true",
                )
                if "HAS_VIP" in r_ip.stdout:
                    vip_holders.append(n)
        if not vip:
            bad.append("VIP не удалось определить (укажите --vip)")
        elif not vip_holders:
            bad.append(f"VIP {vip} не назначен ни на одном из control-plane")
        elif len(vip_holders) > 1:
            bad.append(f"split-brain: VIP {vip} поднят сразу на {vip_holders}")
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", f"Keepalived настроен (110/105/100), VIP {vip} активен на {vip_holders[0]}"

    def c5_haproxy_config() -> tuple[str, str]:
        bad = []
        for n in CONTROL_PLANES:
            if not ssh_ok[n]:
                bad.append(f"{n}: недоступен")
                continue
            r = runner.ssh(n, "cat /etc/haproxy/haproxy.cfg 2>/dev/null && echo '---SS---' && ss -tlnp | grep -E ':7443\\b' || true", sudo=True)
            parts = r.stdout.split("---SS---")
            cfg = parts[0] if len(parts) > 0 else ""
            ss_out = parts[1] if len(parts) > 1 else ""
            if not cfg.strip():
                bad.append(f"{n}: нет /etc/haproxy/haproxy.cfg")
                continue
            if not re.search(r":7443\b", cfg) or "mode tcp" not in cfg:
                bad.append(f"{n}: нет frontend :7443 / mode tcp")
            if "roundrobin" not in cfg:
                bad.append(f"{n}: не указан balance roundrobin")
            for srv in CONTROL_PLANES:
                srv_ip = node_ips.get(srv)
                has_srv = f"{srv}:6443" in cfg or (srv_ip and f"{srv_ip}:6443" in cfg)
                if not has_srv:
                    bad.append(f"{n}: в backend нет {srv}:6443")
            if ":7443" not in ss_out:
                bad.append(f"{n}: порт 7443 не слушается")
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", "HAProxy :7443 (mode tcp, roundrobin, 3 backend :6443) слушает на k8s-srv1..3"

    def c5_haproxy_stats() -> tuple[str, str]:
        if not vip:
            return "FAIL", "VIP не определён — невозможно проверить http://<VIP>:9000/haproxy_stats"
        url = f"http://{vip}:{EXPECTED_HAPROXY_STATS_PORT}/haproxy_stats"
        st, body = http_get(url, timeout=8)
        if st == 200 and ("HAProxy" in body or "Statistics Report" in body):
            return "PASS", f"{url} -> HTTP 200 без аутентификации"
        # Если с текущей машины нет прямой маршрутизации к VIP (например, запуск с внешней машины без VPN)
        r_curl = runner.ssh("k8s-srv1", f"curl -s -o /dev/null -w '%{{http_code}}' {shlex.quote(url)}")
        if r_curl.stdout.strip() == "200":
            return "WARN", f"с локального рабочего места {url} недоступен (st={st}), но с k8s-srv1 отвечает HTTP 200"
        return "FAIL", f"{url} -> HTTP {st} ({body[:120]})"

    add_check("CRITERIA", sec5, "На k8s-srv1..3 установлены и активны keepalived и haproxy", 1.00, c5_packages_installed)
    add_check("CRITERIA", sec5, "Keepalived: MASTER 110 / BACKUP 105 / BACKUP 100 и VIP на интерфейсе", 1.00, c5_keepalived_config)
    add_check("CRITERIA", sec5, "HAProxy: frontend :7443, backend k8s-srv1..3:6443, roundrobin", 1.00, c5_haproxy_config)
    add_check("CRITERIA", sec5, "Статистика HAProxy доступна на http://<VIP>:9000/haproxy_stats без пароля", 1.00, c5_haproxy_stats)

    def e5_api_via_vip() -> tuple[str, str]:
        if not vip:
            return "FAIL", "VIP не определён"
        r = runner.ssh("k8s-srv1", f"curl -sk -o /dev/null -w '%{{http_code}}' https://{vip}:7443/readyz")
        code = r.stdout.strip()
        url = f"https://{vip}:7443/readyz"
        if r.returncode != 0 or code == "000":
            return "FAIL", f"{url}: не удалось получить HTTP-ответ ({r.stderr.strip() or r.returncode})"
        if code == "200":
            return "PASS", f"{url}: API готов (HTTP 200)"
        reason = {"401": "требуется аутентификация", "403": "доступ запрещён", "500": "ошибка API"}.get(
            code, "ожидался HTTP 200"
        )
        return "FAIL", f"{url}: HTTP {code} — {reason}"

    add_check("EXTRA", sec5, "[Доп.] Балансировка kube-apiserver через VIP:7443 отвечает", 0.0, e5_api_via_vip)

    # ==========================================================================
    # РАЗДЕЛ 6. init-cluster.yml (Критерии: 4.00 б. + Доп. КЗ)
    # ==========================================================================
    sec6 = "6. Плейбук init-cluster.yml"

    def c6_kubeadm_config() -> tuple[str, str]:
        if not kubeadm_cfg_txt.strip():
            return "FAIL", "не найден /etc/kubernetes/kubeadm-config.yaml на k8s-srv1"
        missing = []
        cri = extract_kubeadm_field(kubeadm_cfg_txt, "criSocket")
        kver = extract_kubeadm_field(kubeadm_cfg_txt, "kubernetesVersion")
        cpe = extract_kubeadm_field(kubeadm_cfg_txt, "controlPlaneEndpoint")
        psub = extract_kubeadm_field(kubeadm_cfg_txt, "podSubnet")
        ssub = extract_kubeadm_field(kubeadm_cfg_txt, "serviceSubnet")

        if not cri or "containerd" not in cri:
            missing.append(f"criSocket={cri}")
        if not kver or not K8S_VERSION.fullmatch(kver):
            missing.append(f"kubernetesVersion={kver}")
        if not cpe or ":7443" not in cpe or (vip and vip not in cpe):
            missing.append(f"controlPlaneEndpoint={cpe} (ожидался {vip}:7443)")
        if not psub:
            missing.append("podSubnet не задан")
        if not ssub:
            missing.append("serviceSubnet не задан")
        if missing:
            return "FAIL", "; ".join(missing)
        return "PASS", f"criSocket={cri}, version={kver}, endpoint={cpe}, podSubnet={psub}, serviceSubnet={ssub}"

    def c6_ipvs_mode() -> tuple[str, str]:
        cfg_ok = bool(re.search(r"mode\s*:\s*[\"']?ipvs[\"']?", kubeadm_cfg_txt))
        r_cm = runner.ssh("k8s-srv1", "KUBECONFIG=/etc/kubernetes/admin.conf kubectl -n kube-system get cm kube-proxy -o yaml 2>/dev/null", sudo=True)
        cm_ok = bool(re.search(r"mode\s*:\s*[\"']?ipvs[\"']?", r_cm.stdout))
        if not cfg_ok or not cm_ok:
            return "FAIL", f"в kubeadm-config={cfg_ok}, в ConfigMap kube-proxy={cm_ok}"
        return "PASS", "kube-proxy настроен в режиме mode: \"ipvs\" (в kubeadm-config.yaml и ConfigMap)"

    def c6_cluster_dns() -> tuple[str, str]:
        cfg_ok = EXPECTED_NODELOCALDNS_IP in kubeadm_cfg_txt
        bad_nodes = []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                bad_nodes.append(f"{n}: недоступен")
                continue
            r = runner.ssh(n, "cat /var/lib/kubelet/config.yaml 2>/dev/null", sudo=True)
            if EXPECTED_NODELOCALDNS_IP not in r.stdout:
                bad_nodes.append(n)
        if not cfg_ok or bad_nodes:
            return "FAIL", f"в kubeadm-config={cfg_ok}, отсутствует {EXPECTED_NODELOCALDNS_IP} в /var/lib/kubelet/config.yaml на {bad_nodes}"
        return "PASS", f"clusterDNS={EXPECTED_NODELOCALDNS_IP} задан в kubeadm-config.yaml и на всех 5 узлах"

    def c6_init_done() -> tuple[str, str]:
        r = runner.ssh(
            "k8s-srv1",
            "test -s /etc/kubernetes/admin.conf && KUBECONFIG=/etc/kubernetes/admin.conf kubectl cluster-info",
            sudo=True,
        )
        if r.returncode != 0:
            return "FAIL", r.stderr.strip() or r.stdout.strip() or "admin.conf или cluster-info не работает"
        first_line = r.stdout.splitlines()[0] if r.stdout else "OK"
        return "PASS", f"admin.conf присутствует, {first_line}"

    add_check("CRITERIA", sec6, "kubeadm-config.yaml содержит criSocket, 1.35.x, endpoint :7443, podSubnet, serviceSubnet", 1.00, c6_kubeadm_config)
    add_check("CRITERIA", sec6, "kube-proxy настроен в режиме mode: \"ipvs\"", 1.00, c6_ipvs_mode)
    add_check("CRITERIA", sec6, f"В kubelet clusterDNS установлен на {EXPECTED_NODELOCALDNS_IP}", 1.00, c6_cluster_dns)
    add_check("CRITERIA", sec6, "Кластер инициализирован без ошибок (/etc/kubernetes/admin.conf и cluster-info)", 1.00, c6_init_done)

    # ==========================================================================
    # РАЗДЕЛ 7. install-calico.yml (Критерии: 2.00 б. + Доп. КЗ)
    # ==========================================================================
    sec7 = "7. Плейбук install-calico.yml"

    def c7_calico_manifest() -> tuple[str, str]:
        r = runner.ssh("k8s-srv1", "cat /etc/kubernetes/manifests/calico-install.yaml 2>/dev/null", sudo=True)
        txt = r.stdout
        if r.returncode != 0 or not txt.strip():
            return "FAIL", "не найден /etc/kubernetes/manifests/calico-install.yaml на k8s-srv1"
        pod_subnet = extract_kubeadm_field(kubeadm_cfg_txt, "podSubnet")
        cidr_m = re.search(r"cidr\s*:\s*[\"']?([0-9./]+)[\"']?", txt)
        calico_cidr = cidr_m.group(1) if cidr_m else None
        encap_m = re.search(r"encapsulation\s*:\s*[\"']?([A-Za-z]+)[\"']?", txt)
        encap = encap_m.group(1) if encap_m else None
        nat_m = re.search(r"natOutgoing\s*:\s*[\"']?([A-Za-z]+)[\"']?", txt)
        nat = nat_m.group(1) if nat_m else None

        issues = []
        if not calico_cidr or (pod_subnet and calico_cidr != pod_subnet):
            issues.append(f"cidr={calico_cidr} != podSubnet={pod_subnet}")
        if encap not in ("VXLANCrossSubnet", "IPIPCrossSubnet"):
            issues.append(f"encapsulation={encap} (ожидался VXLANCrossSubnet или IPIPCrossSubnet)")
        if not nat or nat.lower() not in ("enabled", "true"):
            issues.append(f"natOutgoing={nat} (ожидался Enabled)")
        if issues:
            return "FAIL", "; ".join(issues)
        return "PASS", f"cidr={calico_cidr}, encapsulation={encap}, natOutgoing={nat}"

    def c7_calico_pods() -> tuple[str, str]:
        ok, data = parse_kubectl_json(runner, "get pods -A")
        if not ok or not isinstance(data, dict):
            return "FAIL", str(data)
        calico_pods = [
            p for p in data.get("items", [])
            if any(k in p["metadata"]["namespace"] or k in p["metadata"]["name"] for k in ("calico", "tigera"))
        ]
        if not calico_pods:
            return "FAIL", "поды Calico / Tigera не найдены в кластере"
        bad = []
        for p in calico_pods:
            name = f"{p['metadata']['namespace']}/{p['metadata']['name']}"
            phase = p.get("status", {}).get("phase")
            cs = p.get("status", {}).get("containerStatuses", [])
            restarts = sum(c.get("restartCount", 0) for c in cs)
            ready = all(c.get("ready", False) for c in cs) if cs else False
            if phase != "Running" or not ready or restarts > 5:
                bad.append(f"{name}({phase}, ready={ready}, restarts={restarts})")
        if bad:
            return "FAIL", f"проблемные поды: {'; '.join(bad)}"
        return "PASS", f"все {len(calico_pods)} подов Tigera/Calico в статусе Running и Ready"

    add_check("CRITERIA", sec7, "Манифест /etc/kubernetes/manifests/calico-install.yaml корректен (CIDR, CrossSubnet, natOutgoing)", 1.00, c7_calico_manifest)
    add_check("CRITERIA", sec7, "Оператор Tigera и поды Calico запущены без ошибок", 1.00, c7_calico_pods)

    def e7_tigera_status() -> tuple[str, str]:
        ok, data = parse_kubectl_json(runner, "get tigerastatus")
        if not ok or not isinstance(data, dict):
            return "WARN", f"не удалось получить tigerastatus: {data}"
        not_avail = []
        items = data.get("items", [])
        for item in items:
            name = item["metadata"]["name"]
            conds = {c["type"]: c["status"] for c in item.get("status", {}).get("conditions", [])}
            if conds.get("Available") != "True" or conds.get("Degraded") == "True":
                not_avail.append(f"{name}:{conds}")
        if not items or not_avail:
            return "FAIL", f"проблемы в tigerastatus: {not_avail or 'пусто'}"
        return "PASS", f"все {len(items)} компонентов tigerastatus Available=True"

    add_check("EXTRA", sec7, "[Доп.] Статус TigeraStatus (Available=True, Degraded=False)", 0.0, e7_tigera_status)

    # ==========================================================================
    # РАЗДЕЛ 8. install-nodelocaldns.yml (Критерии: 2.00 б. + Доп. КЗ)
    # ==========================================================================
    sec8 = "8. Плейбук install-nodelocaldns.yml"

    def c8_nodelocaldns_manifest() -> tuple[str, str]:
        r = runner.ssh("k8s-srv1", "cat /etc/kubernetes/manifests/nodelocaldns-daemonset.yaml 2>/dev/null", sudo=True)
        if r.returncode != 0 or not r.stdout.strip():
            return "FAIL", "не найден /etc/kubernetes/manifests/nodelocaldns-daemonset.yaml на k8s-srv1"
        if EXPECTED_NODELOCALDNS_IP not in r.stdout:
            return "FAIL", f"в манифесте отсутствует адрес {EXPECTED_NODELOCALDNS_IP}"
        return "PASS", f"манифест /etc/kubernetes/manifests/nodelocaldns-daemonset.yaml использует {EXPECTED_NODELOCALDNS_IP}"

    def c8_nodelocaldns_ds() -> tuple[str, str]:
        ok, data = parse_kubectl_json(runner, "-n kube-system get ds")
        if not ok or not isinstance(data, dict):
            return "FAIL", str(data)
        ds_list = [d for d in data.get("items", []) if "local-dns" in d["metadata"]["name"] or "nodelocal" in d["metadata"]["name"]]
        if not ds_list:
            return "FAIL", "DaemonSet NodeLocalDNS не найден в kube-system"
        ds = ds_list[0]
        st = ds.get("status", {})
        desired = st.get("desiredNumberScheduled", 0)
        ready = st.get("numberReady", 0)
        if desired != len(ALL_NODES) or ready != len(ALL_NODES):
            return "FAIL", f"{ds['metadata']['name']}: desired={desired}, ready={ready} (ожидалось {len(ALL_NODES)})"
        return "PASS", f"DaemonSet {ds['metadata']['name']}: {ready}/{desired} подов Ready на всех узлах"

    add_check("CRITERIA", sec8, f"Манифест /etc/kubernetes/manifests/nodelocaldns-daemonset.yaml с адресом {EXPECTED_NODELOCALDNS_IP}", 1.00, c8_nodelocaldns_manifest)
    add_check("CRITERIA", sec8, "DaemonSet NodeLocalDNS запущен на всех 5 узлах", 1.00, c8_nodelocaldns_ds)

    def e8_dns_resolving() -> tuple[str, str]:
        probe = r"""
import os
import socket
import struct
import sys

name = "kubernetes.default.svc.cluster.local"
question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
question += b"\x00" + struct.pack("!HH", 1, 1)
identifier = os.urandom(2)
request = identifier + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + question
try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
        conn.settimeout(3)
        conn.connect((sys.argv[1], 53))
        conn.send(request)
        reply = conn.recv(4096)
except OSError as exc:
    sys.exit(str(exc))
if len(reply) < 12 or reply[:2] != identifier:
    sys.exit("некорректный DNS-ответ")
flags, questions, answers = struct.unpack_from("!3H", reply, 2)
if flags & 0x820f != 0x8000 or questions != 1 or reply[12:12 + len(question)] != question or not answers:
    sys.exit(f"DNS не вернул ответ на {name}: flags={flags:#x}, answers={answers}")
print(name)
"""
        bad, unavailable = [], []
        for n in ALL_NODES:
            if not ssh_ok[n]:
                unavailable.append(f"{n}: SSH недоступен")
                continue
            command = f"python3 -c {shlex.quote(probe)} {shlex.quote(EXPECTED_NODELOCALDNS_IP)}"
            result = runner.ssh(n, command, timeout=8)
            if result.returncode in (124, 126, 127, 255):
                unavailable.append(f"{n}: {(result.stderr or result.stdout).strip() or result.returncode}")
            elif result.returncode != 0 or not result.stdout.strip():
                bad.append(f"{n}: {(result.stderr or result.stdout).strip() or 'нет ответа'}")
        if bad or unavailable:
            return ("FAIL" if bad else "WARN"), "; ".join(bad + unavailable)
        return "PASS", f"DNS {EXPECTED_NODELOCALDNS_IP}:53 ответил на всех пяти ВМ"

    add_check("EXTRA", sec8, f"[Доп.] Локальный кэширующий DNS {EXPECTED_NODELOCALDNS_IP}:53 реально отвечает на узлах", 0.0, e8_dns_resolving)

    # ==========================================================================
    # РАЗДЕЛ 9. join-controlplane.yml (Критерии: 2.00 б.)
    # ==========================================================================
    sec9 = "9. Плейбук join-controlplane.yml"

    ok_nodes, nodes_json = parse_kubectl_json(runner, "get nodes")

    def c9_cp_joined() -> tuple[str, str]:
        if not ok_nodes or not isinstance(nodes_json, dict):
            return "FAIL", str(nodes_json)
        items = {n["metadata"]["name"]: n for n in nodes_json.get("items", [])}
        bad = []
        for cp in CONTROL_PLANES:
            if cp not in items:
                bad.append(f"{cp}: не в кластере")
                continue
            labels = items[cp]["metadata"].get("labels", {})
            if "node-role.kubernetes.io/control-plane" not in labels:
                bad.append(f"{cp}: нет роли control-plane")
        if bad:
            return "FAIL", "; ".join(bad)
        ok, data = parse_kubectl_json(runner, "-n kube-system get pods -l component=kube-apiserver")
        if not ok or not isinstance(data, dict):
            return "WARN", "Роли видны, но не удалось подтвердить экземпляры kube-apiserver"
        active = {pod.get("spec", {}).get("nodeName") for pod in data.get("items", [])
                  if pod.get("status", {}).get("phase") == "Running"}
        if not set(CONTROL_PLANES).issubset(active):
            return "FAIL", "На одном или нескольких control plane нет работающего kube-apiserver"
        return "PASS", "k8s-srv1, k8s-srv2, k8s-srv3 в кластере с ролью control-plane"

    def c9_coredns_restarted() -> tuple[str, str]:
        ok_p, p_json = parse_kubectl_json(runner, "-n kube-system get pods -l k8s-app=kube-dns")
        if not ok_p or not isinstance(p_json, dict):
            return "FAIL", str(p_json)
        pods = p_json.get("items", [])
        if not pods:
            return "FAIL", "поды CoreDNS (k8s-app=kube-dns) не найдены"
        not_running = [p["metadata"]["name"] for p in pods if p.get("status", {}).get("phase") != "Running"]
        if not_running:
            return "FAIL", f"поды CoreDNS не Running: {not_running}"
        ready_nodes = {pod.get("spec", {}).get("nodeName") for pod in pods
                       if any(condition.get("type") == "Ready" and condition.get("status") == "True"
                              for condition in pod.get("status", {}).get("conditions", []))}
        ready_nodes.discard(None)
        if len(ready_nodes) < 2:
            return "FAIL", "Готовые реплики CoreDNS не распределены по разным узлам"
        ok_d, deployment = parse_kubectl_json(runner, "-n kube-system get deployment coredns")
        try:
            if not (ok_d and ok_nodes):
                raise ValueError("API недоступен")
            stamp = deployment["spec"]["template"]["metadata"]["annotations"]["kubectl.kubernetes.io/restartedAt"]
            restart = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            joined = {node["metadata"]["name"]: datetime.datetime.fromisoformat(
                node["metadata"]["creationTimestamp"].replace("Z", "+00:00")) for node in nodes_json["items"]}
            after_join = restart > max(joined[name] for name in CONTROL_PLANES[1:])
        except (AttributeError, KeyError, TypeError, ValueError):
            return "WARN", "CoreDNS распределён. Для подтверждения ручного рестарта подов нужен журнал или другое свидетельство"
        if not after_join:
            return "WARN", "Отметка rollout restart раньше присоединения узлов. Сверьте журнал возможного рестарта подов"
        return "PASS", f"CoreDNS перезапущен после присоединения control plane; готовые реплики на {', '.join(sorted(ready_nodes))}"

    add_check("CRITERIA", sec9, "k8s-srv2 и k8s-srv3 присоединены как control-plane", 1.00, c9_cp_joined)
    add_check("CRITERIA", sec9, "После присоединения выполнен перезапуск CoreDNS и поды распределены", 1.00, c9_coredns_restarted)

    # ==========================================================================
    # РАЗДЕЛ 10. join-workers.yml (Критерии: 1.00 б.)
    # ==========================================================================
    sec10 = "10. Плейбук join-workers.yml"

    def c10_workers_joined() -> tuple[str, str]:
        if not ok_nodes or not isinstance(nodes_json, dict):
            return "FAIL", str(nodes_json)
        items = {n["metadata"]["name"]: n for n in nodes_json.get("items", [])}
        bad = []
        for w in WORKERS:
            if w not in items:
                bad.append(f"{w}: не в кластере")
                continue
            labels = items[w]["metadata"].get("labels", {})
            if "node-role.kubernetes.io/control-plane" in labels:
                bad.append(f"{w}: ошибочно имеет роль control-plane")
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", "k8s-srv4 и k8s-srv5 присоединены как worker-ноды"

    add_check("CRITERIA", sec10, "k8s-srv4 и k8s-srv5 присоединены как worker-ноды", 1.00, c10_workers_joined)

    # ==========================================================================
    # РАЗДЕЛ 11. Финальная проверка кластера (Критерии: 3.00 б. + Доп. КЗ)
    # ==========================================================================
    sec11 = "11. Финальная проверка кластера"

    def c11_all_nodes_ready() -> tuple[str, str]:
        if not ok_nodes or not isinstance(nodes_json, dict):
            return "FAIL", str(nodes_json)
        items = {n["metadata"]["name"]: n for n in nodes_json.get("items", [])}
        not_ready = []
        versions = set()
        for n in ALL_NODES:
            if n not in items:
                not_ready.append(f"{n}(отсутствует)")
                continue
            conds = {c["type"]: c["status"] for c in items[n].get("status", {}).get("conditions", [])}
            if conds.get("Ready") != "True":
                not_ready.append(f"{n}(Ready={conds.get('Ready')})")
            ver = items[n].get("status", {}).get("nodeInfo", {}).get("kubeletVersion", "")
            versions.add(ver)
        if not_ready:
            return "FAIL", "; ".join(not_ready)
        return "PASS", f"все 5 нод в статусе Ready (kubeletVersion={sorted(versions)})"

    def c11_all_pods_healthy() -> tuple[str, str]:
        ok_p, p_json = parse_kubectl_json(runner, "get pods -A")
        if not ok_p or not isinstance(p_json, dict):
            return "FAIL", str(p_json)
        pods = p_json.get("items", [])
        bad = []
        for p in pods:
            ns = p["metadata"]["namespace"]
            name = p["metadata"]["name"]
            phase = p.get("status", {}).get("phase")
            if phase == "Succeeded":
                continue
            cs = p.get("status", {}).get("containerStatuses", [])
            not_ready = [c["name"] for c in cs if not c.get("ready", False)]
            if phase != "Running" or not_ready:
                bad.append(f"{ns}/{name}({phase}, not_ready={not_ready})")
        if bad:
            return "FAIL", f"проблемные поды: {'; '.join(bad[:8])}"
        return "PASS", f"все {len(pods)} подов во всех namespace работают без ошибок"

    add_check("CRITERIA", sec11, "Все пять нод в статусе Ready (kubectl get nodes)", 1.00, c11_all_nodes_ready)
    add_check("CRITERIA", sec11, "Поды CoreDNS, Calico, NodeLocalDNS и др. работают без ошибок", 1.00, c11_all_pods_healthy)
    add_check("CRITERIA", sec11, "Статистика HAProxy доступна по http://<VIP>:9000/haproxy_stats", 1.00, c5_haproxy_stats)

    # ==========================================================================
    # ДОПОЛНИТЕЛЬНЫЕ АУДИТЫ ПО ЗАДАНИЮ И РАБОТОСПОСОБНОСТИ КЛАСТЕРА
    # ==========================================================================
    sec_extra = "12. Расширенный аудит задания и отказоустойчивости"

    def e12_etcd_and_cp_pods() -> tuple[str, str]:
        ok_p, p_json = parse_kubectl_json(runner, "-n kube-system get pods")
        if not ok_p or not isinstance(p_json, dict):
            return "FAIL", str(p_json)
        names = {p["metadata"]["name"] for p in p_json.get("items", []) if p.get("status", {}).get("phase") == "Running"}
        missing = []
        for cp in CONTROL_PLANES:
            for comp in ("etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler"):
                if f"{comp}-{cp}" not in names:
                    missing.append(f"{comp}-{cp}")
        if missing:
            return "FAIL", f"не запущены компоненты control-plane: {missing}"
        return "PASS", "все 12 статических подов control-plane (etcd, apiserver, controller, scheduler) Running на k8s-srv1..3"

    def e12_ipvs_rules() -> tuple[str, str]:
        r = runner.ssh("k8s-srv1", "ipvsadm -ln 2>/dev/null | head -n 20 || ss -tanp | grep -c kube-proxy || true", sudo=True)
        # Проверим хотя бы наличие виртуальных сервисов IPVS через /proc/net/ip_vs
        r_proc = runner.ssh("k8s-srv1", "grep -c '^TCP\\|^UDP' /proc/net/ip_vs 2>/dev/null || echo 0")
        cnt = int(r_proc.stdout.strip() or 0)
        if cnt == 0:
            return "FAIL", "/proc/net/ip_vs пуст — правила IPVS не созданы"
        return "PASS", f"в ядре активно {cnt} IPVS-правил маршрутизации сервисов"

    def e12_ansible_syntax() -> tuple[str, str]:
        if not ansible_dir.is_dir():
            return "SKIP", "каталог ansible отсутствует"
        inv_flag = []
        for inv_name in ["inventory", "hosts", "hosts.ini", "inventory.ini", "hosts.yml", "inventory.yml"]:
            if (ansible_dir / inv_name).exists():
                inv_flag = ["-i", str(ansible_dir / inv_name)]
                break
        bad = []
        checked = 0
        for pb in REQUIRED_PLAYBOOKS:
            p = ansible_dir / pb
            if not p.is_file():
                p = ansible_dir / "playbooks" / pb
            if not p.is_file():
                continue
            checked += 1
            r = runner.local([ansible_command("ansible-playbook"), "--syntax-check", *inv_flag, str(p)], timeout=20, cwd=ansible_dir, env=ansible_env)
            if r.returncode != 0:
                bad.append(f"{pb}: {(r.stderr or r.stdout).strip().splitlines()[-1]}")
        if bad:
            return "FAIL", "; ".join(bad)
        return "PASS", f"синтаксис проверен без ошибок на {checked} плейбуках"

    add_check("EXTRA", sec_extra, "[Доп.] Статические поды etcd/apiserver/controller/scheduler на 3 control-plane", 0.0, e12_etcd_and_cp_pods)
    add_check("EXTRA", sec_extra, "[Доп.] Таблица правил IPVS активна в ядре (/proc/net/ip_vs)", 0.0, e12_ipvs_rules)
    add_check("EXTRA", sec_extra, "[Доп.] Синтаксическая проверка всех плейбуков (ansible-playbook --syntax-check)", 0.0, e12_ansible_syntax)
    add_check("AUDIT", "Признаки известного авторазвёртывания",
              "Маркеры и отпечаток файлов на PVE и пяти ВМ", 0.0,
              lambda: automation_audit(runner, ssh_ok))
    add_check("AUDIT", "Общий поиск остатков автоматизации",
              "Скрипты, архивы, логи, история команд, Terraform и Ansible", 0.0,
              lambda: residue_audit(runner, ssh_ok))

    meta = {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "ansible_dir": str(ansible_dir),
        "nodes": {n: node_ips.get(n, targets.get(n, n)) for n in ALL_NODES},
        "vip": vip,
    }
    return results, meta


def print_report(results: list[CheckResult], meta: dict) -> tuple[float, float]:
    print("\n" + "=" * 84)
    print("ПРОВЕРКА СТЕНДА МОДУЛЯ Б (Kubernetes HA Cluster + Ansible)")
    print("=" * 84)
    print(f"Время:   {meta['timestamp']}")
    print(f"Ansible: {meta['ansible_dir']}")
    print(f"VIP:     {meta['vip'] or 'НЕ ОПРЕДЕЛЁН'}")
    print("Узлы:    " + ", ".join(f"{k}={v}" for k, v in meta["nodes"].items()))

    for cat, header in [
        ("CRITERIA", "ЧАСТЬ 1. ПРОВЕРКА ПО КРИТЕРИЯМ ОЦЕНКИ (МАКС. 30.00 БАЛЛОВ)"),
        ("EXTRA", "ЧАСТЬ 2. ДОПОЛНИТЕЛЬНЫЕ ПРОВЕРКИ ПО ЗАДАНИЮ И АУДИТ КЛАСТЕРА"),
        ("AUDIT", "ЧАСТЬ 3. СЛЕДЫ АВТОРАЗВЁРТЫВАНИЯ (БЕЗ БАЛЛОВ)"),
    ]:
        print("\n" + "-" * 84)
        print(header)
        print("-" * 84)
        current_sec = None
        for r in results:
            if r.category != cat:
                continue
            if r.section != current_sec:
                current_sec = r.section
                print(f"\n[{current_sec}]")
            status = f"[{r.status:<4}]"
            color = {"PASS": "32", "FAIL": "31", "WARN": "33"}.get(r.status)
            if color and sys.stdout.isatty() and "NO_COLOR" not in os.environ:
                status = f"\033[{color}m{status}\033[0m"
            points = f" ({r.score:.2f}/{r.max_score:.2f} б.)" if r.max_score else ""
            detail = r.detail.replace("\n", "\n            ")
            print(f"  {status}{points} {r.title}\n         -> {detail}")

    crit = [r for r in results if r.category == "CRITERIA"]
    earned = sum(r.score for r in crit)
    max_pts = sum(r.max_score for r in crit)
    passed_c = sum(1 for r in crit if r.status == "PASS")
    skipped_c = sum(1 for r in crit if r.status == "SKIP")

    summary = (
        "ИТОГО ПО КРИТЕРИЯМ",
        f"{earned:.2f} / {max_pts:.2f} БАЛЛОВ",
        f"Пройдено {passed_c}/{len(crit)} · Пропущено {skipped_c}",
    )
    width = max(map(len, summary)) + 4
    colored = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    print("\n┌" + "─" * width + "┐")
    for line in summary:
        centered = line.center(width)
        if colored:
            centered = f"\033[1;32m{centered}\033[0m"
        print(f"│{centered}│")
    print("└" + "─" * width + "┘")
    return earned, max_pts


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Проверка стенда Модуля Б по критериям оценки и Конкурсному заданию"
    )
    parser.add_argument(
        "--ansible-dir",
        default="~/ansible",
        help="Путь к каталогу с плейбуками и inventory (по умолчанию ~/ansible)",
    )
    parser.add_argument(
        "--hosts",
        default=None,
        help="Явные адреса узлов: k8s-srv1=IP1,k8s-srv2=IP2,...",
    )
    parser.add_argument(
        "--vip",
        default=None,
        help="Виртуальный IP (если не задан — определяется из keepalived.conf / kubeadm-config.yaml)",
    )
    parser.add_argument(
        "--user",
        default=None,
        help="Пользователь SSH (если не указан — берётся из ~/.ssh/config)",
    )
    parser.add_argument(
        "--key",
        default=None,
        help="Путь к приватному SSH-ключу",
    )
    parser.add_argument(
        "--no-sudo",
        action="store_true",
        help="Не использовать sudo на удалённых узлах",
    )
    parser.add_argument(
        "--ssh-timeout",
        type=int,
        default=8,
        help="Таймаут подключения SSH в секундах (по умолчанию 8)",
    )
    parser.add_argument(
        "--pve",
        default=None,
        help="Хост Proxmox VE (например root@10.0.70.236) для проверки ВМ и снапшотов",
    )
    parser.add_argument(
        "--check-idempotency",
        action="store_true",
        help="Повторно запустить prepare-nodes.yml и проверить changed=0, failed=0",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Сохранить полный отчёт в JSON-файл",
    )
    args = parser.parse_args()

    results, meta = run_checks(args)
    earned, max_pts = print_report(results, meta)

    if args.json_out:
        out_path = Path(os.path.expanduser(args.json_out))
        payload = {
            "meta": meta,
            "summary": {
                "earned_score": earned,
                "max_score": max_pts,
                "skipped_criteria": sum(r.category == "CRITERIA" and r.status == "SKIP" for r in results),
            },
            "results": [dataclasses.asdict(r) for r in results],
        }
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"JSON-отчёт сохранён в: {out_path}")

    any_fail = any(r.category != "AUDIT" and r.status == "FAIL" for r in results)
    return 1 if any_fail else 0


if __name__ == "__main__":
    sys.exit(main())
