#!/usr/bin/env python3
"""Проверка 30 критериев модуля Б в Proxmox. Базовый запуск читает инвентарь Proxmox."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import http.client
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_network
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import ssl
import stat
import subprocess
import sys
import textwrap
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

try:
    import tomllib as toml
except ImportError:
    try:
        import tomli as toml
    except ImportError:
        toml = None
try:
    import yaml
except ImportError:
    yaml = None


NAMES = tuple(f"k8s-srv{index}" for index in range(1, 6))
CONTROL = NAMES[:3]
MODULES = ("overlay", "br_netfilter", "nf_conntrack", "ip_vs", "ip_vs_rr",
           "ip_vs_wrr", "ip_vs_sh", "ip_set")
SYSCTLS = ("net.bridge.bridge-nf-call-iptables",
           "net.bridge.bridge-nf-call-ip6tables", "net.ipv4.ip_forward")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.I | re.ASCII)
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*", re.ASCII)
LIMIT = 8 * 1024 * 1024
ANSIBLE_FILES = (
    "prepare-nodes.yml", "join-controlplane.yml", "join-workers.yml",
    "init-cluster.log", "prepare-nodes-repeat.log",
)
USAGE_NOTES = """Полная проверка
  В Shell узла Proxmox запустите скрипт без параметров для автоматического
  выбора ВМ и сегмента. Для ручного выбора используйте --pve-local.
  Внутри проверяемой ВМ используйте --local-guest. Текущая ВМ определяется
  по совпадению IP и MAC с инвентарём Proxmox и проверяется без SSH.
  Для остальных ВМ используйте --ssh-user, --ssh-key и --known-hosts.
  Передайте подтверждённый --vip, добавьте --stats и доверенный --kubeconfig.
  В Kubernetes нужны чтение узлов, подов, DaemonSet, Deployment coredns,
  ConfigMap kube-proxy и объекта Installation Tigera. На машине эксперта
  установите PyYAML. Для TOML используйте Python 3.11+ или пакет tomli.

Доказательства Ansible
  В каталоге --ansible-evidence нужен scope.json, например {"scope":"team07"}.
  scope равен имени пула или строке из отчёта, например "VMID 7101, 7102".
  Из каталога читаются prepare-nodes.yml, join-controlplane.yml,
  join-workers.yml, init-cluster.log и prepare-nodes-repeat.log.
  Для Б-7 приложите журнал реального повтора, который проверил эксперт.
  Автоматическая проверка читает плейбуки и журналы в рамках текущего пула.

Решения эксперта
  --review спрашивает балл и доказательство по оставшимся пунктам.
  Нажмите Enter без балла, чтобы отложить пункт.
  Пример --decisions:
    {"scope":"team07","decisions":{"Б-7":{"points":1,"evidence":"Повтор при эксперте, changed=0 на пяти ВМ"}}}
  При --json вопросы выводятся в stderr, готовый JSON — в stdout.
  Итог появляется, когда есть решение 0 или 1 по каждому пункту.
  Пункты Б-1–Б-30 идут в порядке критериев Excel.
  Проблемные пункты с командами повторяются после блока с баллами.
  Цвет и жирный шрифт используются при выводе в терминал.
"""

# Номера строк листа «Критерии оценки», столбцы D и I.
ASPECTS = {
    82: (
        'Созданы пять ВМ с именами k8s-srv1, k8s-srv2, k8s-srv3, k8s-srv4, k8s-srv5',
        'Сверить список ВМ и hostnamectl.',
    ),
    83: (
        'Каждая ВМ имеет аппаратные характеристики: 2 vCPU, 2 GB RAM, 20 GB SSD/HDD',
        'Проверить аппаратную конфигурацию пяти ВМ.',
    ),
    84: (
        'Обеспечена сетевая связность между всеми ВМ (проверка ping)',
        'Выполнить 20 направленных ping внутри стенда.',
    ),
    86: (
        'Плейбук выполняет отключение swap на всех узлах (команда swapoff -a и закомментирована запись в '
        '/etc/fstab)',
        'Сверить prepare-nodes.yml, swapon и /etc/fstab.',
    ),
    87: (
        'Загружены модули ядра: overlay, br_netfilter, nf_conntrack, ip_vs, ip_vs_rr, ip_vs_wrr, ip_vs_sh, '
        'ip_set (проверка lsmod)',
        'Проверить lsmod на всех узлах.',
    ),
    88: (
        'Установлены параметры ядра в /etc/sysctl.d/99-kubernetes.conf: net.bridge.bridge-nf-call-iptables=1, '
        'net.bridge.bridge-nf-call-ip6tables=1, net.ipv4.ip_forward=1',
        'Сверить файл и действующие настройки на всех узлах.',
    ),
    89: (
        'Плейбук идемпотентен (повторный запуск не изменяет конфигурацию)',
        'Нужен повторный запуск экспертом.',
    ),
    91: (
        'Пакет containerd установлен на всех узлах (из репозитория или бинарного архива)',
        'Проверить бинарный файл или пакет на всех узлах.',
    ),
    92: (
        'В конфигурации containerd (config.toml) включён SystemdCgroup = true',
        'Сверить активную секцию runtime в config.toml.',
    ),
    93: (
        'Утилита crictl доступна на всех узлах (проверка версии)',
        'Проверить версию и crictl ps на всех узлах.',
    ),
    95: (
        'Установлены пакеты kubelet, kubeadm, kubectl версии 1.35.0 на всех узлах',
        'Проверить версии трёх утилит на всех узлах.',
    ),
    96: (
        'Служба kubelet запущена и включена (systemctl status kubelet)',
        'Проверить enabled и active (running) на всех узлах.',
    ),
    98: (
        'На k8s-srv1, k8s-srv2, k8s-srv3 установлены пакеты keepalived и haproxy',
        'Проверить пакеты и службы на трёх control plane.',
    ),
    99: (
        'Keepalived настроен: k8s-srv1 – MASTER с priority 110, k8s-srv2 – BACKUP priority 105, k8s-srv3 – '
        'BACKUP priority 100, VIP назначен на интерфейсе внутренней сети',
        'Сверить конфигурацию VRRP и владельца VIP.',
    ),
    100: (
        'HAProxy настроен: frontend на порту 7443, backend на три сервера k8s-srv1:6443, k8s-srv2:6443, '
        'k8s-srv3:6443 с алгоритмом roundrobin',
        'Сверить TCP, порты, три backend и roundrobin.',
    ),
    101: (
        'Статистика HAProxy доступна на порту 9000 без аутентификации (http://<VIP>:9000/haproxy_stats)',
        'Открыть страницу без аутентификации.',
    ),
    103: (
        'Создан конфигурационный файл /etc/kubernetes/kubeadm-config.yaml с указанием criSocket: containerd, '
        'kubernetesVersion: 1.35.0, controlPlaneEndpoint (с VIP и портом 7443), podSubnet, serviceSubnet',
        'Проверить CRI, версию, VIP:7443 и две подсети.',
    ),
    104: (
        'В конфигурации kube-proxy mode: "ipvs"',
        'Сверить файл kubeadm и ConfigMap kube-proxy.',
    ),
    105: (
        'В конфигурации kubelet clusterDNS установлен на 169.254.25.10 (адрес NodeLocalDNS)',
        'Сверить clusterDNS в конфигурациях kubeadm и kubelet.',
    ),
    106: (
        'Выполнена инициализация кластера (kubeadm init) без ошибок',
        'Сверить наличие admin.conf, cluster-info и журнал Ansible.',
    ),
    108: (
        'На k8s-srv1 создан манифест calico-install.yaml (в /etc/kubernetes/manifests/) с параметрами: CIDR '
        'совпадает с podSubnet, encapsulation = «VXLANCrossSubnet» или аналогичный (инкапсуляция только между '
        'подсетями), natOutgoing = true',
        'Сверить файл оператора, CIDR, CrossSubnet и NAT.',
    ),
    109: (
        'Манифест применён (kubectl apply -f), поды Calico запущены без ошибок',
        'Сверить применение манифеста и состояние подов Calico.',
    ),
    111: (
        'На k8s-srv1 создан манифест nodelocaldns-daemonset.yaml (в /etc/kubernetes/manifests/) с '
        'использованием адреса 169.254.25.10',
        'Сверить файл манифеста и адрес 169.254.25.10.',
    ),
    112: (
        'Манифест применён, DaemonSet NodeLocalDNS запущен на всех узлах (проверка подов)',
        'Сверить DaemonSet и состояние подов.',
    ),
    114: (
        'Выполнено присоединение k8s-srv2 и k8s-srv3 как control plane (kubeadm join с флагом '
        '--control-plane)',
        'Сверить роли srv2 и srv3 и join-controlplane.yml.',
    ),
    115: (
        'После присоединения выполнен перезапуск CoreDNS (или рестарт подов) для распределения по кластеру',
        'Сверить журнал Ansible и размещение реплик.',
    ),
    117: (
        'Выполнено присоединение k8s-srv4 и k8s-srv5 как worker ноды (kubeadm join)',
        'Сверить роли srv4 и srv5 и join-workers.yml.',
    ),
    119: (
        'Все пять нод отображаются в статусе Ready (kubectl get nodes)',
        'Выполнить kubectl get nodes на кластере участника.',
    ),
    120: (
        'Поды CoreDNS, Calico и NodeLocalDNS работают без ошибок (kubectl get pods --all-namespaces)',
        'Сверить готовность и динамику рестартов.',
    ),
    121: (
        'Статистика HAProxy доступна по адресу http://<VIP>:9000/haproxy_stats (проверка через curl или '
        'браузер)',
        'Повторно открыть страницу через VIP.',
    ),
}


CRITERION_IDS = {row: f"Б-{number}" for number, row in enumerate(ASPECTS, 1)}


# Место запуска, команды для эксперта и условие начисления балла.
MANUAL_CHECKS = {
    82: (
        "На Proxmox задайте $POOL именем пула. Для qm config задайте $VMID и перейдите на узел этой ВМ. hostnamectl выполните в каждой гостевой ВМ.",
        (
            'pvesh get /pools --poolid "$POOL" --output-format json',
            r"""qm config "$VMID" --current 1 | grep '^name:'""",
            "hostnamectl --static",
        ),
        "В Proxmox и гостевых системах совпадают имена k8s-srv1–k8s-srv5.",
    ),
    83: (
        "На узле Proxmox для каждого $VMID или в консоли каждой из пяти гостевых ВМ.",
        (
            r"""qm config "$VMID" --current 1 | grep -E '^(cores|sockets|vcpus|memory|scsi[0-9]+|virtio[0-9]+|sata[0-9]+|ide[0-9]+):'""",
            "nproc --all",
            "free -h",
            "lsblk -o NAME,TYPE,SIZE",
        ),
        "У каждой ВМ 2 vCPU, 2048 MiB RAM по конфигурации и рабочий диск 20 GiB. Доступная гостю память может быть чуть меньше.",
    ),
    84: (
        "На каждой ВМ задайте $SRC её внутренним IPv4, а $PEER_IPS — четырьмя адресами остальных ВМ через пробел.",
        (
            r"""for dst in $PEER_IPS; do printf '\n%s -> %s\n' "$SRC" "$dst"; ping -n -I "$SRC" -c 2 -W 2 "$dst"; done""",
        ),
        "Все 20 направлений между ВМ дают ответ ICMP по внутренней сети.",
    ),
    86: (
        "Первые две команды выполните на пяти ВМ, последнюю — в каталоге плейбуков участника, заданном в $ANSIBLE_DIR.",
        (
            "swapon --show",
            r"""grep -nE '[[:space:]]swap([[:space:]]|$)' /etc/fstab""",
            r'''grep -nE 'swapoff|/etc/fstab|ansible\.builtin\.(replace|lineinfile)' "$ANSIBLE_DIR/prepare-nodes.yml"''',
        ),
        "Swap отключён на пяти ВМ, запись swap в fstab закомментирована. В плейбуке предусмотрены обе операции. Отдельно отметьте, если записи исходно не было.",
    ),
    87: (
        "На каждой из пяти ВМ.",
        (
            r"""lsmod | awk '{print $1}' | grep -Ex 'overlay|br_netfilter|nf_conntrack|ip_vs|ip_vs_rr|ip_vs_wrr|ip_vs_sh|ip_set'""",
        ),
        "На каждом узле найдены все восемь модулей. Для встроенного в ядро модуля уточните способ подтверждения у главного эксперта.",
    ),
    88: (
        "На каждой из пяти ВМ.",
        (
            "cat /etc/sysctl.d/99-kubernetes.conf",
            "sysctl net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables net.ipv4.ip_forward",
        ),
        "В файле и в действующих настройках все три значения равны 1 на каждой ВМ.",
    ),
    89: (
        "На рабочем месте эксперта. В $ANSIBLE_DIR укажите каталог с журналом фактического повтора этого участника.",
        (
            r'''grep -E '^(PLAY RECAP|k8s-srv[1-5][[:space:]]*:)' "$ANSIBLE_DIR/prepare-nodes-repeat.log"''',
        ),
        "В последнем PLAY RECAP у пяти ВМ ok больше 0, changed=0, failed=0 и unreachable=0. Повторный запуск согласуйте отдельно.",
    ),
    91: (
        "На каждой из пяти ВМ.",
        (
            "containerd --version",
            "rpm -q containerd",
            "dpkg-query -W containerd containerd.io",
            "systemctl status containerd --no-pager",
        ),
        "Containerd установлен на пяти ВМ. Используйте подходящую команду пакетного менеджера или подтвердите установку из разрешённого архива.",
    ),
    92: (
        "На каждой из пяти ВМ. По ExecStart определите путь конфигурации, если он задан явно.",
        (
            "systemctl show -p ExecStart --value containerd",
            r"""sudo grep -nE '^\[|SystemdCgroup|default_runtime_name|^[[:space:]]*imports' /etc/containerd/config.toml""",
        ),
        "В конфигурации выбранного runtime действующей службы установлено SystemdCgroup=true. При imports учтите подключённые файлы.",
    ),
    93: (
        "На каждой из пяти ВМ. Нужен доступ к сокету CRI.",
        (
            "crictl --version",
            "sudo crictl ps",
            "sudo crictl version",
        ),
        "Команды завершаются успешно, RuntimeName имеет значение containerd.",
    ),
    95: (
        "На каждой из пяти ВМ.",
        (
            "kubeadm version -o short",
            "kubelet --version",
            "kubectl version --client -o json",
        ),
        "Версия всех трёх утилит на каждой ВМ равна 1.35.0 по Excel. Для kubectl смотрите clientVersion.gitVersion.",
    ),
    96: (
        "На каждой из пяти ВМ.",
        (
            "systemctl is-enabled kubelet",
            "systemctl is-active kubelet",
            "systemctl show -p SubState --value kubelet",
        ),
        "Соответственно enabled, active и running на пяти узлах.",
    ),
    98: (
        "На k8s-srv1–k8s-srv3. Проверьте пакеты командой установленного пакетного менеджера.",
        (
            "rpm -q keepalived haproxy",
            "dpkg-query -W keepalived haproxy",
            "systemctl status keepalived haproxy --no-pager",
        ),
        "На всех трёх узлах установлены оба пакета и обе службы работают.",
    ),
    99: (
        "На k8s-srv1–k8s-srv3. Если используются include, проверьте параметры соответствующего VRRP-блока в подключённых файлах.",
        (
            r"""sudo grep -nE '^[[:space:]]*(vrrp_instance|state|priority|interface|include|virtual_ipaddress)[[:space:]]' /etc/keepalived/keepalived.conf""",
            r"""sudo awk '/^[[:space:]]*virtual_ipaddress[[:space:]]*\{/ {vip=1; next} vip && /^[[:space:]]*\}/ {vip=0} vip && /^[[:space:]]*[0-9]/ {print NR ":" $0}' /etc/keepalived/keepalived.conf""",
            "ip -br -4 addr",
        ),
        "Роли и приоритеты — MASTER 110, BACKUP 105, BACKUP 100. VIP настроен на внутреннем NIC и присутствует у одного действующего владельца.",
    ),
    100: (
        "На k8s-srv1–k8s-srv3. Сверьте указанный в ExecStart файл, если путь отличается от приведённого.",
        (
            "systemctl show -p ExecStart --value haproxy",
            r"""sudo grep -nE '^[[:space:]]*(defaults|frontend|backend|listen|bind|mode|balance|server|default_backend)([[:space:]]|$)' /etc/haproxy/haproxy.cfg""",
            r"""sudo ss -lntp '( sport = :7443 )'""",
            "getent ahostsv4 k8s-srv1 k8s-srv2 k8s-srv3",
        ),
        "HAProxy слушает 7443 в режиме TCP. Backend roundrobin ведёт на три подтверждённых адреса control plane с портом 6443.",
    ),
    101: (
        "С рабочего места эксперта в сегменте участника. В $VIP задайте подтверждённый адрес Keepalived.",
        (
            r"""curl -q --noproxy '*' -sS --max-time 5 -w '\nHTTP %{http_code}\n' "http://$VIP:9000/haproxy_stats" | grep -Ei 'HAProxy|statistics|^HTTP [0-9]{3}$'""",
        ),
        "Код HTTP 200 и страница статистики HAProxy открывается без учётных данных.",
    ),
    103: (
        "На k8s-srv1. Сверьте endpoint с подтверждённым VIP участника.",
        (
            r"""sudo grep -nE '^[[:space:]]*(kind|criSocket|kubernetesVersion|controlPlaneEndpoint|podSubnet|serviceSubnet):' /etc/kubernetes/kubeadm-config.yaml""",
        ),
        "Сокет указывает на containerd, версия равна 1.35.0, endpoint содержит VIP:7443, сети подов и сервисов заданы и не пересекаются.",
    ),
    104: (
        "Первый вызов на k8s-srv1. Для запроса API задайте $KCFG путём к доверенному kubeconfig проверяемого кластера.",
        (
            r"""sudo grep -nE '^[[:space:]]*(kind|mode):' /etc/kubernetes/kubeadm-config.yaml""",
            r"""kubectl --kubeconfig "$KCFG" --request-timeout=8s -n kube-system get cm kube-proxy -o 'jsonpath={.data.config\.conf}' | grep -E '^[[:space:]]*mode:'""",
        ),
        "В секции KubeProxyConfiguration и в действующем ConfigMap установлен mode: ipvs.",
    ),
    105: (
        "На k8s-srv1. При другом пути проверьте активную конфигурацию по ExecStart службы kubelet.",
        (
            "systemctl show -p ExecStart --value kubelet",
            r"""sudo grep -nE -A 4 '^[[:space:]]*clusterDNS:' /etc/kubernetes/kubeadm-config.yaml /var/lib/kubelet/config.yaml""",
        ),
        "В KubeletConfiguration и в действующей конфигурации kubelet установлен DNS 169.254.25.10.",
    ),
    106: (
        "Проверка admin.conf — на k8s-srv1. В $KCFG укажите доверенный kubeconfig, в $ANSIBLE_DIR — каталог журналов участника.",
        (
            r"""sudo test -s /etc/kubernetes/admin.conf && printf '%s\n' 'admin.conf найден'""",
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s cluster-info',
            r'''grep -Eo 'Your Kubernetes control-plane has initialized successfully|^PLAY RECAP.*|^k8s-srv1[[:space:]]*:.*' "$ANSIBLE_DIR/init-cluster.log"''',
        ),
        "Файл admin.conf существует, API отвечает, журнал подтверждает успешный kubeadm init. Скопируйте в протокол только результат.",
    ),
    108: (
        "На k8s-srv1. Сопоставьте CIDR Calico с podSubnet из kubeadm.",
        (
            r"""sudo grep -nE '^[[:space:]]*(-[[:space:]]*)?(kind|cidr|encapsulation|natOutgoing):' /etc/kubernetes/manifests/calico-install.yaml""",
            r"""sudo grep -nE '^[[:space:]]*podSubnet:' /etc/kubernetes/kubeadm-config.yaml""",
        ),
        "CIDR пула совпадает с podSubnet. Настроены VXLANCrossSubnet или IPIPCrossSubnet и исходящий NAT.",
    ),
    109: (
        "На рабочем месте эксперта. Задайте $KCFG путём к доверенному kubeconfig проверяемого кластера.",
        (
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get installations.operator.tigera.io default',
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get ds -A',
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get pods -A -o wide',
        ),
        "Объект Installation применён. Calico Ready на пяти узлах, его поды Running без CrashLoopBackOff и повторных рестартов.",
    ),
    111: (
        "На k8s-srv1. Если применяется ConfigMap, проверьте связанный Corefile в том же манифесте.",
        (
            r"""sudo grep -nE 'kind:|169\.254\.25\.10|localip|bind' /etc/kubernetes/manifests/nodelocaldns-daemonset.yaml""",
        ),
        "Манифест NodeLocalDNS по указанному пути действительно использует адрес 169.254.25.10.",
    ),
    112: (
        "На рабочем месте эксперта. Задайте $KCFG путём к доверенному kubeconfig проверяемого кластера.",
        (
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get ds -A',
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get pods -A -o wide',
        ),
        "DaemonSet NodeLocalDNS имеет пять желаемых и пять готовых экземпляров. Его поды Running и Ready на всех пяти ВМ.",
    ),
    114: (
        "На рабочем месте эксперта. В $KCFG и $ANSIBLE_DIR укажите kubeconfig и плейбуки этого участника.",
        (
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get nodes k8s-srv2 k8s-srv3 -o wide',
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s -n kube-system get pods -l component=kube-apiserver -o wide',
            r'''grep -nEo -- 'hosts:|kubeadm[[:space:]]+join|--control-plane' "$ANSIBLE_DIR/join-controlplane.yml"''',
        ),
        "Обе ВМ имеют роль control-plane и запущенные экземпляры API. В плейбуке или подключённой задаче подтверждён join с --control-plane для этих ВМ.",
    ),
    115: (
        "На рабочем месте эксперта с доверенным $KCFG и плейбуком из $ANSIBLE_DIR. Сопоставьте развёртывание с журналом Ansible участника.",
        (
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s -n kube-system rollout history deployment/coredns',
            r"""kubectl --kubeconfig "$KCFG" --request-timeout=8s -n kube-system get deployment/coredns -o 'jsonpath={.spec.template.metadata.annotations.kubectl\.kubernetes\.io/restartedAt}{"\n"}'""",
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get nodes k8s-srv2 k8s-srv3 -o custom-columns=NODE:.metadata.name,CREATED:.metadata.creationTimestamp',
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s -n kube-system get pods -l k8s-app=kube-dns -o wide',
            r'''grep -nEo -- 'rollout[[:space:]]+restart|coredns' "$ANSIBLE_DIR/join-controlplane.yml"''',
        ),
        "Журнал подтверждает перезапуск CoreDNS после join, готовые реплики CoreDNS размещены на разных узлах.",
    ),
    117: (
        "На рабочем месте эксперта. В $KCFG и $ANSIBLE_DIR укажите kubeconfig и плейбуки этого участника.",
        (
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get nodes k8s-srv4 k8s-srv5 -o wide',
            r'''grep -nEo -- 'hosts:|kubeadm[[:space:]]+join|--control-plane' "$ANSIBLE_DIR/join-workers.yml"''',
        ),
        "Обе ВМ присоединены в worker-режиме. В колонке ROLES допустимо <none>.",
    ),
    119: (
        "На рабочем месте эксперта. Задайте $KCFG путём к доверенному kubeconfig проверяемого кластера.",
        (
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get nodes -o wide',
        ),
        "Ровно пять нужных узлов от k8s-srv1 до k8s-srv5 имеют статус Ready.",
    ),
    120: (
        "На рабочем месте эксперта с доверенным $KCFG. Снимите показания по подам дважды, чтобы отследить рост числа рестартов.",
        (
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get pods -A -o wide',
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s get ds -A',
            'kubectl --kubeconfig "$KCFG" --request-timeout=8s -n kube-system get deployment coredns',
        ),
        "Реплики CoreDNS готовы, Calico и NodeLocalDNS готовы на пяти ВМ. У соответствующих подов нет CrashLoopBackOff и растущего счётчика рестартов.",
    ),
    121: (
        "В финале с рабочего места эксперта в сегменте участника. В $VIP задайте подтверждённый адрес Keepalived.",
        (
            "date -Is",
            r"""curl -q --noproxy '*' -sS --max-time 5 -w '\nHTTP %{http_code}\n' "http://$VIP:9000/haproxy_stats" | grep -Ei 'HAProxy|statistics|^HTTP [0-9]{3}$'""",
        ),
        "Повторный запрос возвращает HTTP 200 и страницу статистики HAProxy. Зафиксируйте время проверки.",
    ),
}


class APIError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class PVE:
    def __init__(self, url, token_file, ca_file):
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment):
            raise ValueError("--pve-url требует HTTPS-адрес сервера без пути и учётных данных.")
        with token_file.open(encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise ValueError("Файл токена должен быть обычным файлом с правами 0600 или 0400.")
            token = handle.read(4096).strip().removeprefix("PVEAPIToken=")
        if not re.fullmatch(r"[A-Za-z0-9_.@!+-]+=[A-Za-z0-9_-]+", token) or "!" not in token:
            raise ValueError("Формат файла токена: пользователь@realm!id=секрет.")
        self.base = url.rstrip("/") + "/api2/json"
        self.authorization = "PVEAPIToken=" + token
        context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))

    def get(self, path, **params):
        url = self.base + path
        if params:
            url += "?" + urlencode(params)
        request = Request(url, method="GET", headers={"Authorization": self.authorization})
        try:
            with self.opener.open(request, timeout=7) as reply:
                payload = reply.read(LIMIT + 1)
            if len(payload) > LIMIT:
                raise APIError(f"{path}: ответ API превышает допустимый размер")
            return json.loads(payload)["data"]
        except HTTPError as exc:
            exc.close()
            raise APIError(f"{path}: HTTP {exc.code}", exc.code) from None
        except (URLError, OSError, http.client.HTTPException) as exc:
            raise APIError(f"{path}: ошибка соединения или TLS ({type(exc).__name__})") from None
        except (ValueError, KeyError, TypeError):
            raise APIError(f"{path}: неожиданный формат ответа API") from None


class LocalPVE:
    def __init__(self):
        if os.geteuid() != 0:
            raise ValueError("--pve-local требует запуска от root в Shell узла Proxmox.")
        self.command = Path("/usr/bin/pvesh")
        if not self.command.is_file():
            raise ValueError("Команда /usr/bin/pvesh отсутствует. Откройте Shell узла Proxmox.")

    def get(self, path, **params):
        command = [str(self.command), "get", unquote(path), "--output-format", "json"]
        for key, value in params.items():
            command.extend((f"--{key}", str(value)))
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                    encoding="utf-8", timeout=20)
        except (OSError, subprocess.SubprocessError) as exc:
            raise APIError(f"{path}: не удалось выполнить pvesh get ({type(exc).__name__})") from None
        if result.returncode:
            detail = (result.stderr.strip().splitlines() or ["ошибка чтения"])[0][:300]
            raise APIError(f"{path}: pvesh get: {detail}")
        try:
            return json.loads(result.stdout)
        except ValueError:
            raise APIError(f"{path}: pvesh вернул некорректный JSON") from None


def objects(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def mapping(value):
    return value if isinstance(value, dict) else {}


def pool_members(pve, pool):
    try:
        rows = pve.get("/pools", poolid=pool)
    except APIError as exc:
        if exc.status not in (None, 400, 404, 501):
            raise
        rows = []
    for row in objects(rows):
        if row.get("poolid") == pool and isinstance(row.get("members"), list):
            return objects(row["members"])
    # Старые версии PVE возвращают конфигурацию объекта через /pools/{poolid}.
    row = pve.get("/pools/" + quote(pool, safe=""))
    if not isinstance(row, dict) or row.get("poolid", pool) != pool or not isinstance(row.get("members"), list):
        raise APIError("API не вернул состав указанного пула.")
    return objects(row["members"])


def prop_string(value):
    fields = {}
    for item in str(value).split(","):
        key, equal, field = item.partition("=")
        if equal:
            fields[key] = field
    return fields


def segment_name(value):
    bridge, colon, vlan = value.partition(":")
    if not IDENTIFIER.fullmatch(bridge) or (colon and not re.fullmatch(r"[0-9]{1,4}", vlan)):
        raise ValueError("Сегмент задаётся как VNet или bridge:VLAN.")
    if colon and not 1 <= int(vlan) <= 4094:
        raise ValueError("VLAN должен быть в диапазоне 1–4094.")
    return f"{bridge}:{int(vlan)}" if colon else bridge


def ipv4(value):
    if not isinstance(value, str) or "/" not in value:
        return None
    try:
        address = IPv4Interface(value)
    except ValueError:
        return None
    ip = address.ip
    if (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
            or ip.is_unspecified or ip in IPv4Network("0.0.0.0/8")):
        return None
    if address.network.prefixlen < 31 and ip in (address.network.network_address, address.network.broadcast_address):
        return None
    return address


@dataclass(frozen=True)
class Address:
    nic: str
    segment: str
    mac: str
    cidr: str
    source: str

    @property
    def ip(self):
        return self.cidr.split("/")[0]


def read_bindings(path):
    if path is None:
        return []
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        raise ValueError("--bindings требует JSON-массив.")
    accepted = []
    for item in rows:
        if (not isinstance(item, dict) or type(item.get("vmid")) is not int
                or not MAC.fullmatch(str(item.get("mac", ""))) or not ipv4(item.get("address"))
                or not isinstance(item.get("segment"), str) or item.get("source") not in ("console", "dhcp")):
            raise ValueError("В записи bindings нужны vmid, mac, segment, address (IP/маска) и source.")
        if item["source"] == "dhcp":
            expires = item.get("expires_unix")
            if type(expires) is not int:
                raise ValueError("Для источника dhcp нужен expires_unix — срок аренды в секундах Unix.")
            if expires <= time.time():
                continue
        accepted.append({**item, "mac": item["mac"].lower(), "segment": segment_name(item["segment"])})
    return accepted


def read_leases(specs, cidrs):
    leases = []
    now = time.time()
    for segment, path in specs:
        for line in path.read_text(encoding="utf-8").splitlines():
            fields = line.split()
            if len(fields) != 5:
                continue  # IPv6 DUID и остальные строки вне формата IPv4.
            expiry, mac, host_ip, _, _ = fields
            if not expiry.isdecimal() or not MAC.fullmatch(mac):
                continue
            if int(expiry) != 0 and int(expiry) <= now:
                continue
            host = ipv4(host_ip + "/32")
            possible = {network for network in cidrs if host and host.ip in network}
            if len(possible) != 1:
                continue
            network = possible.pop()
            address = ipv4(f"{host.ip}/{network.prefixlen}")
            if address:
                leases.append({"vmid": None, "mac": mac.lower(), "address": str(address),
                               "segment": segment, "source": "dhcp"})
    return leases


def hardware(config):
    disks = {}
    for key, value in config.items():
        if not re.fullmatch(r"(?:scsi|virtio|sata|ide)\d+", key):
            continue
        fields = prop_string(value)
        volume = str(value).split(",", 1)[0].split("=", 1)[-1]
        if fields.get("media") == "cdrom" or volume in ("none", "") or volume.endswith("cloudinit"):
            continue
        disks[key] = fields.get("size")
    # С одним диском выбор однозначен. Для многодисковой ВМ нужен эксперт.
    disk = next(iter(disks.values())) if len(disks) == 1 else None
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]?)", str(disk))
    size = None
    if match:
        power = ("", "K", "M", "G", "T").index(match[2])
        size = float(match[1]) * 1024 ** power
    sockets = int(config.get("sockets", 1))
    cores = int(config.get("cores", 1))
    return {"vcpu": int(config.get("vcpus") or sockets * cores),
            "memory_mib": config.get("memory"), "balloon_mib": config.get("balloon"),
            "disks": disks, "disk_bytes": size}


def vm_nics(config):
    for key, spec in sorted(config.items()):
        if not re.fullmatch(r"net\d+", key):
            continue
        fields = prop_string(spec)
        if not fields.get("bridge") or fields.get("trunks") or fields.get("link_down") == "1":
            continue
        try:
            segment = segment_name(fields["bridge"] + (":" + fields["tag"] if fields.get("tag") else ""))
        except ValueError:
            continue
        mac = next((value.lower() for value in fields.values() if MAC.fullmatch(value)), None)
        if mac is not None:
            yield key, segment, mac


def vm_network(config, vmid, interfaces, args, bindings):
    allowed_nics, live, fallback, hints = [], set(), set(), set()
    observed_macs = set()
    for key, segment, mac in vm_nics(config):
        if segment not in args.segment:
            continue
        allowed_nics.append({"nic": key, "segment": segment, "mac": mac})
        for iface in interfaces:
            if str(iface.get("hardware-address", "")).lower() != mac:
                continue
            observed_macs.add(mac)
            for entry in objects(iface.get("ip-addresses")):
                addr = ipv4(f"{entry.get('ip-address')}/{entry.get('prefix')}")
                if addr:
                    live.add(Address(key, segment, mac, str(addr), "qga"))
        for item in bindings:
            if item["vmid"] in (None, vmid) and (item["segment"], item["mac"]) == (segment, mac):
                addr = ipv4(item["address"])
                fallback.add(Address(key, segment, mac, str(addr), item["source"]))
        cloud_ip = ipv4(prop_string(config.get("ipconfig" + key[3:], "")).get("ip"))
        if cloud_ip:
            hints.add(Address(key, segment, mac, str(cloud_ip), "cloud-init"))

    def allowed(item):
        ip = IPv4Address(item.ip)
        return (ip != args.vip and (not args.cidr or any(ip in prefix for prefix in args.cidr)))

    live_candidates = {item for item in live if allowed(item)}
    backup_candidates = {item for item in fallback if allowed(item)}
    if live_candidates and backup_candidates:
        # Резервный источник сужает выбор, когда совпадают NIC и IP.
        agreeing = {(item.nic, item.ip) for item in backup_candidates}
        candidates = {item for item in live_candidates if (item.nic, item.ip) in agreeing}
        if not candidates or agreeing - {(item.nic, item.ip) for item in live_candidates}:
            note = "QGA расходится с привязками DHCP или консоли"
            candidates = set()
        else:
            note = ""
    else:
        candidates = live_candidates or {item for item in backup_candidates if item.mac not in observed_macs}
        note = ""
    # Совпадающие записи консоли и аренды считаются одной привязкой.
    unique = {}
    for item in sorted(candidates, key=lambda a: (a.nic, a.cidr, a.source)):
        unique.setdefault((item.nic, item.cidr), item)
    if len(unique) != 1 and not note:
        note = "несколько адресов" if unique else "нет подтверждённого адреса"
    if not allowed_nics:
        note = "нет активного NIC в разрешённых сегментах"
    return {
        "nics": allowed_nics,
        "ipv4": [asdict(item) for item in sorted(live | fallback | hints, key=lambda a: (a.nic, a.cidr, a.source))],
        "selected": asdict(next(iter(unique.values()))) if len(unique) == 1 else None,
        "network_note": note,
    }


def snapshot_names(value):
    return [row["name"] for row in objects(value) if isinstance(row.get("name"), str) and row["name"] != "current"]


def read_vm(pve, row, args, bindings):
    vmid, node = int(row["vmid"]), row["node"]
    path = f"/nodes/{node}/qemu/{vmid}"
    vm = {"name": row.get("name"), "vmid": vmid, "pve_node": node, "status": "unknown", "notes": []}

    def read(suffix, **params):
        try:
            return pve.get(path + suffix, **params)
        except APIError as exc:
            vm["notes"].append(str(exc))
            return None

    config = read("/config", current=1)
    if not isinstance(config, dict):
        return vm
    if config.get("name") not in NAMES or str(config.get("template", 0)) == "1":
        return None
    vm["name"] = config["name"]
    vm["hardware"] = hardware(config)
    vm["snapshots"] = snapshot_names(read("/snapshot"))
    current = read("/status/current")
    if isinstance(current, dict):
        vm["status"] = current.get("qmpstatus") or current.get("status", "unknown")
    interfaces = []
    if vm["status"] == "running":
        agent = read("/agent/network-get-interfaces")
        interfaces = objects(agent.get("result")) if isinstance(agent, dict) else []
        hostname = read("/agent/get-host-name")
        if isinstance(hostname, dict) and isinstance(hostname.get("result"), dict):
            vm["guest_hostname"] = hostname["result"].get("host-name")
    vm.update(vm_network(config, vmid, interfaces, args, bindings))
    return vm


def discover_scope(pve, args):
    candidates = {}
    for row in objects(pve.get("/cluster/resources", type="vm")):
        name, node, vmid = row.get("name"), row.get("node"), row.get("vmid")
        if (row.get("type") != "qemu" or name not in NAMES or not isinstance(node, str)
                or not IDENTIFIER.fullmatch(node) or not str(vmid).isdigit() or int(vmid) < 100
                or str(row.get("template", 0)) == "1"):
            continue
        config = pve.get(f"/nodes/{node}/qemu/{int(vmid)}/config", current=1)
        if not isinstance(config, dict) or config.get("name") != name:
            raise ValueError(f"Имя ВМ {vmid} изменилось во время обнаружения. Повторите запуск.")
        if str(config.get("template", 0)) == "1":
            continue
        if name in candidates:
            raise ValueError(f"Найдено несколько ВМ с именем {name}. Укажите одного участника вручную.")
        candidates[name] = (int(vmid), row.get("pool") or "", {segment for _, segment, _ in vm_nics(config)})
    if not candidates:
        raise ValueError("Не найдены ВМ модуля Б с именами k8s-srv1–k8s-srv5.")
    if len({pool for _, pool, _ in candidates.values()}) != 1:
        raise ValueError("Найденные ВМ входят в разные пулы. Укажите одного участника вручную.")
    segments = set.intersection(*(networks for _, _, networks in candidates.values()))
    if len(segments) != 1:
        raise ValueError("Не удалось однозначно определить общий сетевой сегмент ВМ. Укажите сегмент вручную.")
    args.vmids = sorted(vmid for vmid, _, _ in candidates.values())
    args.segment = sorted(segments)


def inventory(pve, args, bindings):
    if args.pool:
        rows = pool_members(pve, args.pool)
    else:
        wanted = set(args.vmids)
        rows = [row for row in objects(pve.get("/cluster/resources", type="vm"))
                if str(row.get("vmid", "")).isdigit() and int(row["vmid"]) in wanted]
    eligible = []
    for row in rows:
        name, node, vmid = row.get("name"), row.get("node"), row.get("vmid")
        if ((args.vmids or not name or name in NAMES) and row.get("type") == "qemu"
                and isinstance(node, str) and IDENTIFIER.fullmatch(node)
                and str(vmid).isdigit() and int(vmid) >= 100):
            eligible.append(row)
    with ThreadPoolExecutor(max_workers=5) as executor:
        samples = list(executor.map(lambda row: read_vm(pve, row, args, bindings), eligible))
    matches = {name: [] for name in NAMES}
    for vm in samples:
        if vm and vm["name"] in matches:
            matches[vm["name"]].append(vm)
    found = {}
    issues = {}
    for name, entries in matches.items():
        if len(entries) == 1:
            found[name] = entries[0]
        else:
            issues[name] = "нет совпадения" if not entries else "несколько ВМ с этим именем"
    mac_counts = Counter(nic["mac"] for vm in found.values() for nic in vm.get("nics", []))
    # Учитываем также неподтверждённые кандидаты других ВМ внутри этого запуска.
    ip_counts = Counter(ip for vm in found.values()
                        for ip in {a["cidr"].split("/")[0] for a in vm.get("ipv4", [])
                                   if a["source"] != "cloud-init"})
    id_counts = Counter(vm["vmid"] for vm in found.values())
    for vm in found.values():
        selected = vm.get("selected")
        if selected and (ip_counts[selected["cidr"].split("/")[0]] > 1
                         or mac_counts[selected["mac"]] > 1 or id_counts[vm["vmid"]] > 1):
            vm["selected"] = None
            vm["network_note"] = "дублируется VMID, IP или MAC в пределах запуска"
    return found, issues


GUEST_PROGRAM = r'''
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

def run(*args, discard=False, limit=4096):
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
                                stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace", timeout=5)
        return result.returncode, (result.stdout or "").strip()[:limit]
    except (OSError, subprocess.TimeoutExpired):
        return None, ""

def read(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

def fields(path):
    content = read(path)
    if content is None:
        return None
    return [line.partition("#")[0].split() for line in content.splitlines() if line.partition("#")[0].strip()]

def sysctl_values(keys):
    lines = read("/etc/sysctl.d/99-kubernetes.conf")
    file_values = {}
    if lines is not None:
        for line in lines.splitlines():
            key, eq, value = line.partition("#")[0].partition("=")
            key = key.strip()
            if eq and key in keys:
                file_values[key] = value.strip()
    active = {}
    for key in keys:
        value = read("/proc/sys/" + key.replace(".", "/"))
        active[key] = value.strip() if value is not None else None
    return {"file": file_values if lines is not None else None, "active": active}

def package(name):
    installed = run("rpm", "-q", name, discard=True)[0] == 0
    if not installed and shutil.which("dpkg-query"):
        rc, output = run("dpkg-query", "-W", "-f=${Status}", name)
        installed = rc == 0 and output == "install ok installed"
    return installed

def service(name):
    return [run("systemctl", "is-enabled", name)[1],
            run("systemctl", "is-active", name)[1],
            run("systemctl", "show", "-p", "SubState", "--value", name)[1]]

def read_configuration(path):
    limit = 65536
    try:
        item = Path(path)
        if not item.is_file() or item.stat().st_size > limit:
            return None
        with item.open(encoding="utf-8", errors="replace") as handle:
            content = handle.read(limit + 1)
    except PermissionError:
        # Используется существующее право на чтение конкретного файла через sudo.
        rc, content = run("sudo", "-n", "head", "-c", str(limit + 1), "--", path, limit=limit + 1)
        if rc != 0:
            return None
    except OSError:
        return None
    return content if len(content) <= limit else None

def extra_data(options, ifname):
    files = {"containerd": "/etc/containerd/config.toml"}
    if options["control"]:
        files.update({"keepalived": "/etc/keepalived/keepalived.conf",
                      "haproxy": "/etc/haproxy/haproxy.cfg"})
    primary = options.get("primary", False)
    if primary:
        files.update({"kubeadm": "/etc/kubernetes/kubeadm-config.yaml",
                      "kubelet": "/var/lib/kubelet/config.yaml",
                      "calico": "/etc/kubernetes/manifests/calico-install.yaml",
                      "nodelocal": "/etc/kubernetes/manifests/nodelocaldns-daemonset.yaml"})
    fstab = read("/etc/fstab")
    values = {"files": {name: read_configuration(path) for name, path in files.items()},
              "ifname": ifname, "containerd_package": package("containerd") or package("containerd.io"),
              "fstab_swap_commented": bool(re.search(r"^\s*#+\s*\S+\s+\S+\s+swap(?:\s|$)",
                                                    fstab, re.MULTILINE)) if fstab is not None else None}
    if options["control"]:
        rc, output = run("ss", "-H", "-ltn", "sport", "=", ":7443")
        values["listen_7443"] = bool(output) if rc == 0 else None
        haproxy = values["files"].get("haproxy") or ""
        names = [name for name in ("k8s-srv1", "k8s-srv2", "k8s-srv3") if name in haproxy]
        values["resolved_backends"] = {}
        for name in names:
            rc, output = run("getent", "ahostsv4", name)
            if rc == 0:
                values["resolved_backends"][name] = sorted({line.split()[0] for line in output.splitlines() if line.split()})
    if primary:
        try:
            values["admin_conf"] = Path("/etc/kubernetes/admin.conf").stat().st_size > 0
        except FileNotFoundError:
            values["admin_conf"] = False
        except OSError:
            values["admin_conf"] = None
    return values

options = json.loads(sys.argv[1])
rc, interfaces = run("ip", "-j", "-4", "address", "show", "to", options["ip"] + "/32",
                     limit=65536)
identity = False
ifname = None
try:
    if rc == 0:
        # Получаем и MAC, и адрес на одном интерфейсе.
        for iface in json.loads(interfaces):
            if not any(addr.get("local") == options["ip"] for addr in iface.get("addr_info", [])):
                continue
            rc, link = run("ip", "-j", "link", "show", "dev", iface["ifname"])
            if rc == 0 and any(item.get("address", "").lower() == options["mac"] for item in json.loads(link)):
                identity = True
                ifname = iface["ifname"]
                break
except (ValueError, TypeError, KeyError):
    identity = False
if not identity:
    print(json.dumps({"identity": False}))
    sys.exit(0)

swaps, fstab = fields("/proc/swaps"), fields("/etc/fstab")
modules = fields("/proc/modules")
hostname = run("hostnamectl", "--static")
kubectl = run("kubectl", "version", "--client", "-o", "json")
try:
    kubectl_version = json.loads(kubectl[1])["clientVersion"]["gitVersion"] if kubectl[0] == 0 else None
except (ValueError, KeyError, TypeError):
    kubectl_version = None
kubelet = run("kubelet", "--version")
kubeadm = run("kubeadm", "version", "-o", "short")
cri = run("crictl", "version")
runtime_name = next((line.split(":", 1)[1].strip() for line in cri[1].splitlines()
                     if line.startswith("RuntimeName:")), None) if cri[0] == 0 else None
data = {
    "identity": True,
    "hostname": hostname[1] if hostname[0] == 0 else None,
    "ping": {name: run("ping", "-n", "-I", options["ip"], "-c", "2", "-W", "1", address, discard=True)[0]
             for name, address in options["peers"].items()},
    "swap_active": len(swaps) > 1 if swaps is not None else None,
    "fstab_swap": any(len(line) > 2 and line[2] == "swap" for line in fstab) if fstab is not None else None,
    "modules": [line[0] for line in modules if line[0] in options["modules"]] if modules is not None else None,
    "sysctl": sysctl_values(options["sysctls"]),
    "containerd": run("containerd", "--version")[0],
    "crictl": {"cli_rc": run("crictl", "--version")[0],
               "ps_rc": run("crictl", "ps", discard=True)[0],
               "runtime": runtime_name},
    "versions": [kubeadm[1] if kubeadm[0] == 0 else None,
                 kubelet[1].removeprefix("Kubernetes ") if kubelet[0] == 0 else None,
                 kubectl_version],
    "kubelet": service("kubelet"),
}
if options["control"]:
    data["ha"] = {name: {"package": package(name), "service": service(name)}
                  for name in ("keepalived", "haproxy")}
if options.get("extended"):
    data["extended"] = extra_data(options, ifname)
print(json.dumps(data))
'''


def local_guest_name(vms):
    try:
        result = subprocess.run(
            ["ip", "-j", "-4", "address", "show"],
            capture_output=True, encoding="utf-8", timeout=5, check=True,
        )
        interfaces = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ValueError("Не удалось прочитать локальные IP и MAC через ip -j из пакета iproute2.") from exc
    local_addresses = {
        (iface.get("address", "").lower(), address.get("local"))
        for iface in objects(interfaces)
        for address in objects(iface.get("addr_info"))
    }
    matches = [
        name for name, vm in vms.items()
        if vm.get("selected") and vm["status"] == "running"
        and (vm["selected"]["mac"], vm["selected"]["cidr"].split("/")[0]) in local_addresses
    ]
    if len(matches) != 1:
        raise ValueError("Локальная ВМ должна однозначно совпадать по IP и MAC с работающей ВМ выбранного участника. "
                         "Уточните пул, сегмент и адреса в Proxmox.")
    return matches[0]


def guest_samples(args, vms, local_name=None):
    ssh = shutil.which("ssh") if args.ssh_user else None
    if args.ssh_user and ssh is None:
        raise ValueError("Для проверок в ВМ нужен клиент OpenSSH.")

    def gather(name, vm):
        target = vm["selected"]
        ip = target["cidr"].split("/")[0]
        options = {
            "mac": target["mac"], "ip": ip, "control": name in CONTROL,
            "primary": name == NAMES[0], "extended": True,
            "modules": MODULES, "sysctls": SYSCTLS,
            "peers": {peer: item["selected"]["cidr"].split("/")[0]
                      for peer, item in vms.items() if peer != name},
        }
        command = [sys.executable, "-I", "-B", "-", json.dumps(options)]
        if name != local_name:
            command = [
                ssh, "-F", "/dev/null", "-T",
                "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-o", "IdentityAgent=none", "-o", "PreferredAuthentications=publickey",
                "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", f'UserKnownHostsFile="{args.known_hosts}"',
                "-o", f"HostKeyAlias=vmid-{vm['vmid']}",
                "-o", "ClearAllForwardings=yes", "-o", "UpdateHostKeys=no",
                "-i", str(args.ssh_key), "-l", args.ssh_user, "--", ip,
                "python3 -I -B - " + shlex.quote(json.dumps(options)),
            ]
        transport = "Локальная проверка" if name == local_name else "SSH"
        try:
            result = subprocess.run(command, input=GUEST_PROGRAM, capture_output=True,
                                    encoding="utf-8", errors="replace", timeout=90)
        except (OSError, subprocess.TimeoutExpired):
            return {"error": f"{transport}: запуск недоступен или превышено время ожидания"}
        if result.returncode != 0 or len(result.stdout) > LIMIT:
            return {"error": f"{transport}: сбой python3 или подключения, код {result.returncode}"}
        try:
            data = json.loads(result.stdout)
        except ValueError:
            return {"error": "гость не вернул допустимый JSON"}
        if not isinstance(data, dict) or data.get("identity") is not True:
            return {"error": "гость не подтвердил IP и MAC на одном интерфейсе"}
        return data

    with ThreadPoolExecutor(max_workers=5) as executor:
        jobs = {name: executor.submit(gather, name, vm)
                for name, vm in vms.items() if name == local_name or ssh}
        return {name: job.result() for name, job in jobs.items()}


def vip_owner(vip, vms):
    owners = [(name, addr["nic"]) for name, vm in vms.items() for addr in vm.get("ipv4", [])
              if addr["source"] == "qga" and addr["cidr"].split("/")[0] == str(vip)]
    if len(owners) != 1 or owners[0][0] not in CONTROL:
        return None
    name, nic = owners[0]
    primary = vms[name].get("selected")
    if primary and primary["nic"] == nic and vip in IPv4Interface(primary["cidr"]).network:
        return name
    return None


def check_stats(vip):
    url = f"http://{vip}:9000/haproxy_stats"
    opener = build_opener(ProxyHandler({}), NoRedirect())
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        with opener.open(Request(url, method="GET"), timeout=6) as result:
            start = result.read(131072).lower()
            return {"http": result.status, "checked_at": checked_at,
                    "haproxy_page": b"haproxy" in start and b"statistics" in start}
    except HTTPError as exc:
        exc.close()
        return {"http": exc.code, "checked_at": checked_at, "haproxy_page": False}
    except (URLError, OSError, http.client.HTTPException):
        return {"checked_at": checked_at, "error": "страница статистики недоступна с этой точки"}


def parse_yaml(text):
    if yaml is None or not isinstance(text, str) or len(text) > 262144:
        return None
    try:
        # Разбираем данные без выполнения тегов и разворачивания ссылок из чужих файлов.
        if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)):
            return None
        return list(yaml.safe_load_all(text))
    except (yaml.YAMLError, ValueError, RecursionError, TypeError):
        return None


def yaml_kind(documents, kind):
    matches = [item for item in objects(documents) if item.get("kind") == kind]
    return matches[0] if len(matches) == 1 else None


def containerd_cgroup(text):
    if toml is None or not isinstance(text, str):
        return None
    try:
        config = toml.loads(text)
    except (ValueError, RecursionError):
        return None
    if config.get("imports"):
        return None
    plugins = mapping(config.get("plugins"))
    candidates = [mapping(mapping(plugins[key]).get("containerd")) for key in
                  ("io.containerd.grpc.v1.cri", "io.containerd.cri.v1.runtime") if key in plugins]
    if len(candidates) != 1:
        return None
    settings = candidates[0]
    runtime = settings.get("default_runtime_name") or "runc"
    if not isinstance(runtime, str):
        return None
    active = mapping(mapping(settings.get("runtimes")).get(runtime))
    value = mapping(active.get("options")).get("SystemdCgroup")
    return value if isinstance(value, bool) else None


def keepalived_instances(text):
    """Читает параметры VRRP из одного файла, не выводя соседние секреты."""
    if not isinstance(text, str):
        return None
    depth, vip_depth = 0, None
    current, instances = None, []
    for line in text.splitlines():
        line = line.partition("#")[0].strip()
        if re.match(r"include", line):
            return None
        if depth == 0 and re.fullmatch(r"vrrp_instance\s+\S+\s*\{", line):
            current = {"vip": []}
        elif current is not None and depth == 1:
            parts = line.split()
            if len(parts) == 2 and parts[0] in ("state", "priority", "interface"):
                current[parts[0]] = parts[1]
            if line == "virtual_ipaddress {":
                vip_depth = 2
        elif current is not None and vip_depth == depth and line and line != "}":
            address = line.split()[0].split("/")[0]
            try:
                current["vip"].append(str(IPv4Address(address)))
            except ValueError:
                pass
        depth += line.count("{") - line.count("}")
        if vip_depth is not None and depth < vip_depth:
            vip_depth = None
        if current is not None and depth == 0:
            instances.append(current)
            current = None
        if depth < 0:
            return None
    return instances if depth == 0 else None


def haproxy_backends(text):
    """Возвращает три адреса из пути frontend:7443 -> backend либо из listen."""
    if not isinstance(text, str):
        return None
    blocks, current = [], None
    defaults = {"mode": [], "balance": []}
    for original in text.splitlines():
        line = original.partition("#")[0].strip()
        if not line:
            continue
        words = line.split()
        section = words[0]
        if section in ("defaults", "frontend", "backend", "listen"):
            if "from" in words[1:]:
                return None
            if section == "defaults":
                defaults = {"mode": [], "balance": []}
            current = {"kind": section, "name": words[1] if len(words) > 1 else "",
                       "options": {} if section == "defaults" else dict(defaults)}
            blocks.append(current)
        elif section in ("global", "peers", "resolvers", "cache", "userlist", "ring",
                         "log-forward", "program", "fcgi-app", "http-errors", "crt-store"):
            current = None
        elif current is not None and len(words) > 1:
            options = current["options"]
            options[section] = options.get(section, []) + [words[1:]]
            if current["kind"] == "defaults" and section in defaults:
                defaults[section] = options[section]

    def last(section, name):
        return section["options"].get(name, [[]])[-1]

    frontends = [item for item in blocks if item["kind"] in ("frontend", "listen") and
                 any(addr.endswith(":7443") for bind in item["options"].get("bind", [])
                     for addr in bind[0].split(","))]
    if len(frontends) != 1:
        return None
    front = frontends[0]
    if any(key in front["options"] for key in ("use_backend", "use-server")):
        return None
    if front["kind"] == "listen":
        back = front
    else:
        backend = last(front, "default_backend")
        backs = [item for item in blocks if item["kind"] == "backend" and [item["name"]] == backend]
        if len(backs) != 1:
            return None
        back = backs[0]
    if back["options"].get("server-template"):
        return None
    servers = back["options"].get("server", [])
    addresses = [server[1].removesuffix(":6443") for server in servers
                 if len(server) >= 2 and server[1].endswith(":6443")
                 and not {"backup", "disabled"} & set(server[2:])]
    if (last(front, "mode") != ["tcp"] or last(back, "mode") != ["tcp"]
            or last(back, "balance") != ["roundrobin"] or len(addresses) != len(servers)):
        return []
    return addresses


def yaml_networks(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return {ip_network(item.strip()) for item in value.split(",")}
    except ValueError:
        return None


def kubeadm_parameters(documents):
    init = yaml_kind(documents, "InitConfiguration")
    cluster = yaml_kind(documents, "ClusterConfiguration")
    if not init or not cluster:
        return None
    networking = mapping(cluster.get("networking"))
    return {
        "cri": mapping(init.get("nodeRegistration")).get("criSocket"),
        "version": cluster.get("kubernetesVersion"),
        "endpoint": cluster.get("controlPlaneEndpoint"),
        "pods": yaml_networks(networking.get("podSubnet")),
        "services": yaml_networks(networking.get("serviceSubnet")),
    }


def calico_pools(installation):
    if not isinstance(installation, dict):
        return None
    network = mapping(mapping(installation.get("spec")).get("calicoNetwork"))
    pools = objects(network.get("ipPools"))
    if not pools:
        return None
    try:
        return {ip_network(item["cidr"]): (item.get("encapsulation"), item.get("natOutgoing"))
                for item in pools}
    except (KeyError, ValueError, TypeError):
        return None


def local_dns_manifest(documents):
    daemon = yaml_kind(documents, "DaemonSet")
    if daemon is None:
        return None
    template = mapping(mapping(daemon.get("spec")).get("template"))
    podspec = mapping(template.get("spec"))
    containers = objects(podspec.get("containers"))
    config_names = {mapping(volume.get("configMap")).get("name") for volume in objects(podspec.get("volumes"))}
    configs = [item for item in objects(documents) if item.get("kind") == "ConfigMap"
               and mapping(item.get("metadata")).get("name") in config_names]
    values = [value for container in containers for key in ("command", "args")
              if isinstance(container.get(key), list) for value in container[key]]
    values += [value for config in configs for value in mapping(config.get("data")).values()]
    recognizable = any("node-cache" in str(item.get("name", "")) or "node-cache" in str(item.get("image", ""))
                       for item in containers)
    return recognizable and any(re.search(r"(?<![\d.])169\.254\.25\.10(?![\d.])", str(value))
                                 and not str(value).lstrip().startswith("#") for value in values)


def resource_items(raw):
    if isinstance(raw, dict) and isinstance(raw.get("items"), list):
        return objects(raw["items"])
    return None


def daemon_component(obj):
    metadata = obj.get("metadata", {})
    name = metadata.get("name")
    labels = metadata.get("labels") or {}
    if name == "calico-node" or labels.get("k8s-app") == "calico-node":
        return "calico"
    if name in ("node-local-dns", "nodelocaldns") or labels.get("k8s-app") in ("node-local-dns", "nodelocaldns"):
        return "nodelocal"
    return None


def pod_samples(raw, daemons, coredns):
    pods = resource_items(raw)
    if pods is None:
        return None
    daemon_components = {(daemon["namespace"], daemon["name"]): daemon["component"] for daemon in daemons}
    selector = coredns.get("labels", {}) if coredns else {}
    samples = []
    for pod in pods:
        meta, status = pod.get("metadata", {}), pod.get("status", {})
        namespace, name = meta.get("namespace"), meta.get("name")
        if meta.get("deletionTimestamp"):
            continue
        owners = objects(meta.get("ownerReferences"))
        match = next((daemon_components.get((namespace, owner.get("name"))) for owner in owners
                      if owner.get("kind") == "DaemonSet" and (namespace, owner.get("name")) in daemon_components), None)
        if not match and namespace == "kube-system" and selector:
            labels = meta.get("labels") or {}
            if all(labels.get(key) == value for key, value in selector.items()) and any(
                owner.get("kind") == "ReplicaSet" and str(owner.get("name", "")).startswith("coredns-")
                for owner in owners
            ):
                match = "coredns"
        if not match:
            continue
        containers = objects(status.get("containerStatuses")) + objects(status.get("initContainerStatuses"))
        samples.append({"name": name, "namespace": namespace, "uid": meta.get("uid"), "component": match,
                        "node": pod.get("spec", {}).get("nodeName"), "phase": status.get("phase"),
                        "ready": any(c.get("type") == "Ready" and c.get("status") == "True"
                                     for c in objects(status.get("conditions"))),
                        "waiting": [c.get("state", {}).get("waiting", {}).get("reason") for c in containers
                                    if "waiting" in c.get("state", {})],
                        "restarts": sum(c.get("restartCount", 0) for c in containers)})
    return samples


def k8s_samples(kubeconfig, vip):
    kubectl = shutil.which("kubectl")
    if not kubectl:
        return {"error": "kubectl отсутствует на рабочем месте эксперта"}
    server = f"https://{vip}:7443"
    env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
    command = [kubectl, "--kubeconfig", str(kubeconfig), "--request-timeout=6s"]

    def read(*arguments):
        try:
            result = subprocess.run(command + list(arguments), env=env, capture_output=True,
                                    text=True, timeout=10)
            if result.returncode == 0 and len(result.stdout) <= LIMIT:
                return json.loads(result.stdout)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
        return None

    config = read("config", "view", "--minify", "-o", "json")
    clusters = objects(config.get("clusters")) if isinstance(config, dict) else []
    users = objects(config.get("users")) if isinstance(config, dict) else []
    cluster = clusters[0].get("cluster", {}) if len(clusters) == 1 else {}
    if (cluster.get("server") != server or cluster.get("proxy-url")
            or cluster.get("insecure-skip-tls-verify") or len(users) != 1
            or any(key in users[0].get("user", {}) for key in ("exec", "auth-provider"))):
        return {"error": "нужен доверенный kubeconfig на этот VIP без proxy, exec и отключения TLS"}
    endpoints = {
        "nodes": "/api/v1/nodes",
        "pods": "/api/v1/pods",
        "daemonsets": "/apis/apps/v1/daemonsets",
        "coredns": "/apis/apps/v1/namespaces/kube-system/deployments/coredns",
        "kube_proxy": "/api/v1/namespaces/kube-system/configmaps/kube-proxy",
        "calico_install": "/apis/operator.tigera.io/v1/installations/default",
    }
    with ThreadPoolExecutor(max_workers=4) as executor:
        jobs = {label: executor.submit(read, "get", "--raw=" + path) for label, path in endpoints.items()}
        data = {label: job.result() for label, job in jobs.items()}
    output = {"server": server, "nodes": None, "daemonsets": None}
    nodes = resource_items(data["nodes"])
    if nodes is not None:
        output["nodes"] = []
        for node in nodes:
            meta, status = node.get("metadata", {}), node.get("status", {})
            labels = meta.get("labels") or {}
            output["nodes"].append({"name": meta.get("name"), "created_at": meta.get("creationTimestamp"),
                                    "ready": any(c.get("type") == "Ready" and c.get("status") == "True"
                                                 for c in objects(status.get("conditions"))),
                                    "control_plane": "node-role.kubernetes.io/control-plane" in labels,
                                    "master": "node-role.kubernetes.io/master" in labels})
    daemons = resource_items(data["daemonsets"])
    if daemons is not None:
        output["daemonsets"] = []
        for daemon in daemons:
            component = daemon_component(daemon)
            if component:
                status = daemon.get("status", {})
                meta = daemon.get("metadata", {})
                output["daemonsets"].append({"name": meta.get("name"), "namespace": meta.get("namespace"),
                                             "component": component, "generation": meta.get("generation"),
                                             **{key: status.get(key) for key in
                                                ("desiredNumberScheduled", "numberReady", "numberAvailable",
                                                 "numberMisscheduled", "observedGeneration")}})
    deployment = data["coredns"]
    output["coredns"] = None
    if isinstance(deployment, dict) and deployment.get("kind") == "Deployment":
        meta, spec = deployment.get("metadata", {}), deployment.get("spec", {})
        status = deployment.get("status", {})
        template = spec.get("template", {}).get("metadata", {})
        restart = (template.get("annotations") or {}).get("kubectl.kubernetes.io/restartedAt")
        labels = spec.get("selector", {}).get("matchLabels", {})
        output["coredns"] = {"replicas": spec.get("replicas", 1), "ready": status.get("readyReplicas"),
                             "generation": meta.get("generation"), "observed": status.get("observedGeneration"),
                             "labels": labels, "restart_at": restart}
    proxy = data["kube_proxy"]
    proxy_docs = parse_yaml(proxy.get("data", {}).get("config.conf")) if isinstance(proxy, dict) else None
    proxy_config = yaml_kind(proxy_docs, "KubeProxyConfiguration")
    output["kube_proxy_mode"] = proxy_config.get("mode") if proxy_config else None
    pools = calico_pools(data["calico_install"])
    output["calico_pools"] = {str(cidr): list(config) for cidr, config in pools.items()} if pools else None
    output["pods"] = pod_samples(data["pods"], output["daemonsets"] or [], output["coredns"])
    if output["pods"] and any(pod["restarts"] for pod in output["pods"]):
        time.sleep(6)
        output["pods_recheck"] = pod_samples(read("get", "--raw=" + endpoints["pods"]),
                                            output["daemonsets"] or [], output["coredns"])
    return output


def load_ansible_evidence(directory, scope):
    if directory is None:
        return {}
    with (directory / "scope.json").open(encoding="utf-8") as handle:
        identity = json.loads(handle.read(8193))
    if mapping(identity).get("scope") != scope:
        raise ValueError(f"В каталоге --ansible-evidence ожидается scope.json со scope {scope!r}.")
    found = {}
    for filename in ANSIBLE_FILES:
        path = directory / filename
        if not path.is_file() or path.resolve().parent != directory:
            continue
        try:
            with path.open(encoding="utf-8", errors="replace") as handle:
                body = handle.read(262145)
        except OSError:
            continue
        if len(body) <= 262144:
            found[filename] = body if filename.endswith(".log") else parse_yaml(body)
    return found


def plays(documents):
    if documents is not None:
        for document in documents:
            for play in objects(document):
                hosts = play.get("hosts", [])
                if isinstance(hosts, str):
                    hosts = re.split(r"[,:\s]+", hosts.strip())
                names = {name for name in hosts if isinstance(name, str)} if isinstance(hosts, list) else set()
                tasks = [task for key in ("pre_tasks", "tasks", "post_tasks") for task in objects(play.get(key))]
                yield names, tasks


def literal_command(task):
    if task.get("when") is False or task.get("check_mode") is True:
        return []
    for key, value in task.items():
        if not isinstance(key, str) or key.removeprefix("ansible.builtin.") not in ("shell", "command"):
            continue
        if isinstance(value, dict):
            argv = value.get("argv")
            if isinstance(argv, list) and all(isinstance(item, str) for item in argv):
                return argv
            value = value.get("cmd")
        if isinstance(value, str):
            try:
                return shlex.split(value)
            except ValueError:
                pass
    return []


def swap_playbook(documents):
    for names, tasks in plays(documents):
        if names not in ({"all"}, set(NAMES)):
            continue
        swapoff, comment = False, False
        for task in tasks:
            argv = literal_command(task)
            if argv and argv[0].rsplit("/", 1)[-1] == "swapoff" and argv[1:] == ["-a"]:
                swapoff = True
            for key, config in task.items():
                if key not in ("lineinfile", "replace", "ansible.builtin.lineinfile", "ansible.builtin.replace"):
                    continue
                data = mapping(config)
                replacement = data.get("replace", data.get("line", ""))
                if (data.get("path", data.get("dest")) == "/etc/fstab"
                        and "swap" in str(data.get("regexp", "")) and str(replacement).lstrip().startswith("#")):
                    comment = True
        if swapoff and comment:
            return True
    return None


def join_playbook(documents, wanted, control_plane):
    joined, restarted = set(), False
    for names, tasks in plays(documents):
        for task in tasks:
            args = literal_command(task)
            if not args:
                continue
            command = args[0].rsplit("/", 1)[-1]
            flags = [token for token in args if token == "--control-plane" or token.startswith("--control-plane=")]
            uses_control = (flags in (["--control-plane"], ["--control-plane=true"]) if flags else False)
            if (names and names <= wanted and command == "kubeadm" and args[1:2] == ["join"]
                    and uses_control == control_plane
                    and (not flags or flags in (["--control-plane"], ["--control-plane=true"], ["--control-plane=false"]))
                    and "--experimental-control-plane" not in args[2:]):
                joined.update(names)
            if (control_plane and joined == wanted and command == "kubectl"
                    and "rollout" in args[1:] and args[args.index("rollout") + 1:][:1] == ["restart"]
                    and any(token == "coredns" or token.endswith("/coredns") for token in args)):
                restarted = True
    return (True if joined == wanted else None), restarted


def parse_recap(log, names):
    if not isinstance(log, str):
        return None
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", log)
    header = list(re.finditer(r"^\s*PLAY RECAP\b.*$", text, flags=re.MULTILINE))
    if not header:
        return None
    rows = {}
    for line in text[header[-1].end():].splitlines():
        match = re.fullmatch(r"\s*([^\s:]+)\s*:\s+(.*)", line)
        if not match:
            continue
        fields = {key: int(count) for key, count in re.findall(r"\b(ok|changed|failed|unreachable)=(\d{1,9})\b", match[2])}
        if len(fields) == 4:
            if match[1] in rows:
                return None
            rows[match[1]] = fields
    return rows if set(rows) == set(names) else None


def ready_pods(k8s, component):
    samples = k8s.get("pods")
    if samples is None:
        return None, []
    pods = [pod for pod in samples if pod.get("component") == component]
    if not pods or any(pod["phase"] != "Running" or not pod["ready"] or pod["waiting"] for pod in pods):
        return False, pods
    if any(pod["restarts"] for pod in pods):
        followup = k8s.get("pods_recheck")
        if followup is None:
            return None, pods
        latest = [pod for pod in followup if pod.get("component") == component]
        # Сравниваем те же экземпляры, чтобы замена пода не выглядела стабильностью.
        original_restarts = {pod["uid"]: pod["restarts"] for pod in pods}
        current_restarts = {pod["uid"]: pod["restarts"] for pod in latest}
        if None in original_restarts or set(original_restarts) != set(current_restarts):
            return None, pods
        if original_restarts != current_restarts or any(
            pod["phase"] != "Running" or not pod["ready"] or pod["waiting"] for pod in latest
        ):
            return False, latest
    return True, pods


def daemon_health(k8s, component):
    if k8s.get("daemonsets") is None:
        return None
    matched = [item for item in k8s["daemonsets"] if item.get("component") == component]
    if len(matched) != 1:
        return None
    daemon = matched[0]
    passed, pods = ready_pods(k8s, component)
    if passed is None:
        return None
    return (passed and daemon.get("generation") == daemon.get("observedGeneration")
            and daemon.get("desiredNumberScheduled") == daemon.get("numberReady") == len(NAMES)
            and not daemon.get("numberMisscheduled")
            and Counter(pod.get("node") for pod in pods) == Counter(NAMES))


def check_extended(vms, guests, k8s, vip, owner, ansible, record, compare):
    evidence = {name: sample["extended"] for name, sample in guests.items() if isinstance(sample.get("extended"), dict)}
    files = mapping(evidence.get(NAMES[0], {}).get("files"))
    kubeadm = parse_yaml(files.get("kubeadm"))
    params = kubeadm_parameters(kubeadm)

    def outcome(row, result, yes, no):
        if result is not None:
            record(row, "подтверждено" if result else "проверить", yes if result else no)

    if evidence:
        compare(92, {name: containerd_cgroup(mapping(evidence.get(name, {}).get("files")).get("containerd"))
                     for name in NAMES}, "SystemdCgroup=true у выбранного runtime на пяти ВМ.")
        if swap_playbook(ansible.get("prepare-nodes.yml")):
            compare(86, {
                name: (guests[name].get("swap_active") is False and guests[name].get("fstab_swap") is False
                       and evidence[name]["fstab_swap_commented"] is True)
                if name in evidence and evidence[name].get("fstab_swap_commented") is not None
                and guests[name].get("swap_active") is not None and guests[name].get("fstab_swap") is not None
                else None for name in NAMES
            }, "Плейбук отключает swap. На пяти ВМ swap выключен и запись в fstab закомментирована.")
        if all(name in evidence and evidence[name].get("containerd_package") and guests[name].get("containerd") == 0
               for name in NAMES):
            record(91, "подтверждено", "На пяти ВМ подтверждены пакет containerd или containerd.io и команда --version.")

        node_ip = {name: item["selected"]["cidr"].split("/")[0] for name, item in vms.items()
                   if item.get("selected")}
        haproxy, vrrp = {}, {}
        for index, name in enumerate(CONTROL):
            sample = evidence.get(name, {})
            config = mapping(sample.get("files"))
            instances = keepalived_instances(config.get("keepalived"))
            targets = haproxy_backends(config.get("haproxy"))
            haproxy[name] = None
            if targets is not None and sample.get("listen_7443") is not None:
                resolved = sample.get("resolved_backends", {})
                addresses = set()
                incomplete = False
                wrong = False
                for target in targets:
                    host = target.lower().rstrip(".")
                    if host in CONTROL:
                        matched = resolved.get(host)
                        if matched:
                            if matched == [node_ip.get(host)]:
                                addresses.update(matched)
                            else:
                                wrong = True
                        else:
                            incomplete = True
                    else:
                        addresses.add(host)
                expected = {node_ip.get(role) for role in CONTROL}
                if len(targets) != 3 or not sample["listen_7443"] or wrong:
                    haproxy[name] = False
                elif not incomplete and None not in expected:
                    haproxy[name] = addresses == expected
            matching = [instance for instance in (instances or []) if str(vip) in instance["vip"]]
            vrrp[name] = None
            if vip and owner and len(matching) == 1 and sample.get("ifname"):
                item = matching[0]
                vrrp[name] = (item.get("interface") == sample["ifname"]
                              and item.get("state") == ("MASTER" if index == 0 else "BACKUP")
                              and item.get("priority") == str(110 - index * 5))
        compare(99, vrrp, f"VRRP 110/105/100 на внутренних NIC, VIP {vip} наблюдается на {owner}.")
        compare(100, haproxy, "HAProxy слушает 7443. TCP, roundrobin и три адреса control plane на 6443.")

    if isinstance(params, dict) and vip:
        cri = str(params["cri"])
        pod_nets, service_nets = params["pods"], params["services"]
        usable_subnets = bool(pod_nets and service_nets) and not any(
            pod.version == service.version and pod.overlaps(service)
            for pod in pod_nets for service in service_nets
        )
        outcome(103, cri in ("unix:///run/containerd/containerd.sock", "unix:///var/run/containerd/containerd.sock")
                and params["version"] in ("1.35.0", "v1.35.0") and params["endpoint"] == f"{vip}:7443"
                and usable_subnets,
                "Файл kubeadm содержит сокет containerd, 1.35.0, VIP:7443 и непересекающиеся pod/service CIDR.",
                "В kubeadm-config.yaml проверьте сокет containerd, версию, VIP:7443 и pod/service CIDR.")
    proxy = yaml_kind(kubeadm, "KubeProxyConfiguration")
    if proxy and k8s.get("kube_proxy_mode") is not None:
        outcome(104, proxy.get("mode") == k8s["kube_proxy_mode"] == "ipvs",
                "В файле kubeadm и действующем ConfigMap kube-proxy указан режим ipvs.",
                "Режим в kubeadm-config.yaml или в ConfigMap kube-proxy отличается от ipvs.")
    kubelet = yaml_kind(kubeadm, "KubeletConfiguration")
    live_kubelet = yaml_kind(parse_yaml(files.get("kubelet")), "KubeletConfiguration")
    if kubelet and live_kubelet:
        outcome(105, all(cfg.get("clusterDNS") == ["169.254.25.10"] for cfg in (kubelet, live_kubelet)),
                "В конфигурациях kubeadm и kubelet clusterDNS установлен на 169.254.25.10.",
                "Проверьте clusterDNS в обеих конфигурациях.")
    manifest = calico_pools(yaml_kind(parse_yaml(files.get("calico")), "Installation"))
    if manifest and params and params["pods"] is not None:
        outcome(108, set(manifest) == params["pods"] and all(
            mode in ("VXLANCrossSubnet", "IPIPCrossSubnet") and (nat is True or nat == "Enabled")
            for mode, nat in manifest.values()
        ), "В манифесте Calico совпадает pod CIDR, настроены CrossSubnet и исходящий NAT.",
            "В манифесте Calico проверьте pod CIDR, режим CrossSubnet и natOutgoing.")
    local_dns = local_dns_manifest(parse_yaml(files.get("nodelocal")))
    outcome(111, local_dns, "Манифест NodeLocalDNS содержит требуемый адрес 169.254.25.10.",
            "В манифесте не подтверждён адрес 169.254.25.10 в конфигурации NodeLocalDNS.")

    calico, local = daemon_health(k8s, "calico"), daemon_health(k8s, "nodelocal")
    live_calico = k8s.get("calico_pools")
    if calico is not None and (not calico or live_calico):
        outcome(109, calico, "В API есть Installation Tigera. Calico Running/Ready на всех пяти ВМ.",
                "DaemonSet Calico или его поды не готовы на пяти узлах либо перезапускаются.")
    outcome(112, local, "DaemonSet NodeLocalDNS Running/Ready на всех пяти ВМ.",
            "DaemonSet NodeLocalDNS или его поды не готовы на пяти узлах либо перезапускаются.")
    core, core_pods = ready_pods(k8s, "coredns") if k8s.get("coredns") else (None, [])
    deployment = k8s.get("coredns")
    if core is not None and deployment:
        core = (core and deployment["generation"] == deployment["observed"] and
                deployment["ready"] == deployment["replicas"] == len(core_pods))
    if all(value is not None for value in (calico, local, core)):
        outcome(120, calico and local and core, "CoreDNS, Calico и NodeLocalDNS работают без текущих ошибок.",
                "Проверьте состояние CoreDNS, Calico и NodeLocalDNS в разделе Kubernetes отчёта.")

    replay_log = ansible.get("prepare-nodes-repeat.log")
    recap = parse_recap(replay_log, NAMES)
    if recap and not re.search(r"ansible-playbook[^\n]*--(?:check|list-hosts|syntax-check)\b", replay_log):
        outcome(89, all(row["ok"] > 0 and row["changed"] == row["failed"] == row["unreachable"] == 0
                        for row in recap.values()),
                "Журнал фактического повтора prepare-nodes.yml: у пяти ВМ changed=0, failed=0 и unreachable=0.",
                "В журнале повторного запуска есть изменения, ошибки, недоступные узлы или пустой прогон.")
    init_log = ansible.get("init-cluster.log")
    init_recap = parse_recap(init_log, NAMES[:1])
    admin = evidence.get(NAMES[0], {}).get("admin_conf")
    if admin and k8s.get("nodes") and init_recap and "Your Kubernetes control-plane has initialized successfully" in init_log:
        recap_primary = init_recap[NAMES[0]]
        outcome(106, recap_primary["ok"] > 0 and recap_primary["failed"] == recap_primary["unreachable"] == 0,
                "admin.conf существует, API отвечает, журнал подтверждает успешный kubeadm init на srv1.",
                "В журнале инициализации есть ошибки или отсутствует успешный запуск задач.")

    nodes = {item["name"]: item for item in k8s.get("nodes") or []}
    control, restarted = join_playbook(ansible.get("join-controlplane.yml"), set(CONTROL[1:]), True)
    worker, _ = join_playbook(ansible.get("join-workers.yml"), set(NAMES[3:]), False)
    for row, wanted, matched, state in ((114, CONTROL[1:], control, True), (117, NAMES[3:], worker, False)):
        if matched and nodes:
            passed = all(name in nodes and nodes[name].get("control_plane") is state
                         and (state or not nodes[name].get("master")) for name in wanted)
            outcome(row, passed,
                    "Литеральный kubeadm join в плейбуке и роли соответствующих узлов в API совпадают.",
                    "Узлы отсутствуют в API или их роли расходятся с назначением в плейбуке.")
    if restarted and core is not None and deployment and deployment.get("restart_at"):
        try:
            restart_at = datetime.fromisoformat(deployment["restart_at"].replace("Z", "+00:00"))
            joined_at = [datetime.fromisoformat(nodes[name]["created_at"].replace("Z", "+00:00"))
                         for name in CONTROL[1:]]
            if restart_at >= max(joined_at):
                outcome(115, core and len({pod["node"] for pod in core_pods if pod.get("node")}) >= 2,
                        "CoreDNS перезапущен после join, готовые реплики работают на разных узлах.",
                        "После перезапуска CoreDNS реплики не готовы или не распределены по разным узлам.")
        except (ValueError, KeyError, TypeError, AttributeError):
            pass


def assessment(vms, guests, k8s, stats, vip=None, owner=None, ansible=None):
    report = {row: {"criterion_id": CRITERION_IDS[row], "excel_row": row, "aspect": title, "max_points": 1,
                    "status": "нужен эксперт", "evidence": note}
              for row, (title, note) in ASPECTS.items()}

    def record(row, status, evidence):
        report[row].update(status=status, evidence=evidence)

    def compare(row, checks, positive):
        if checks and all(value is True for value in checks.values()):
            record(row, "подтверждено", positive)
        else:
            unknown = [name for name, value in checks.items() if value is None]
            deviations = [name for name, value in checks.items() if value is False]
            summary = []
            if deviations:
                summary.append("Расхождение на " + ", ".join(deviations))
            if unknown:
                summary.append("Нет достаточных данных по " + ", ".join(unknown))
            record(row, "проверить" if deviations else "нет данных", ". ".join(summary))

    def by_node(row, samples, test, positive, names=NAMES):
        if samples:
            compare(row, {name: test(samples[name]) if name in samples else None for name in names}, positive)

    def host_matches(name):
        ssh_host = guests.get(name, {}).get("hostname")
        qga_host = vms.get(name, {}).get("guest_hostname")
        if not vms.get(name, {}).get("hardware") or not (ssh_host or qga_host):
            return None
        return all(host == name for host in (qga_host, ssh_host) if host)

    def hardware_matches(vm):
        hw = vm.get("hardware", {})
        if hw.get("disk_bytes") is None or hw.get("memory_mib") is None:
            return None
        return hw["vcpu"] == 2 and int(hw["memory_mib"]) == 2048 and hw["disk_bytes"] == 20 * 1024 ** 3

    if vms:
        compare(82, {name: host_matches(name) for name in NAMES}, "Имена PVE и гостевых систем совпадают.")
    by_node(83, vms, hardware_matches, "На пяти ВМ 2 vCPU, 2048 MiB RAM и один диск 20 GiB.")

    ok_guests = {name: data for name, data in guests.items() if data.get("identity") is True}
    if guests:
        if len(ok_guests) == 5:
            links = {f"{name}→{peer}": True if rc == 0 else False if rc == 1 else None
                     for name, sample in ok_guests.items() for peer, rc in sample.get("ping", {}).items()
                     if peer in NAMES and peer != name}
            if len(links) == 20:
                compare(84, links, "Есть ответы по всем 20 направлениям.")
        if len(ok_guests) != 5:
            record(84, "нет данных", "SSH не подтвердил IP/MAC всех пяти ВМ.")

    if ok_guests:
        nodes = ", ".join(name for name, sample in ok_guests.items()
                          if sample.get("swap_active") is False and sample.get("fstab_swap") is False)
        if nodes:
            record(86, "нужен эксперт", f"Swap выключен и запись неактивна на {nodes}. Сверить плейбук и fstab.")
    by_node(87, ok_guests, lambda s: set(MODULES) <= set(s["modules"]) if s.get("modules") is not None else None,
            "Все восемь модулей загружены на пяти узлах.")

    def sysctl_matches(sample):
        info = sample["sysctl"]
        if info["file"] is None or any(value is None for value in info["active"].values()):
            return None
        return all(info["file"].get(key) == info["active"].get(key) == "1" for key in SYSCTLS)

    by_node(88, ok_guests, sysctl_matches, "Все три параметра в файле и в ядре равны 1 на пяти узлах.")
    if ok_guests:
        installed_on = [name for name, sample in ok_guests.items() if sample.get("containerd") == 0]
        if installed_on:
            record(91, "нужен эксперт", "containerd --version выполнилась на " + ", ".join(installed_on)
                   + ". Сверить способ установки.")

    def crictl_matches(sample):
        cri = sample.get("crictl", {})
        if cri.get("cli_rc") == cri.get("ps_rc") == 0 and cri.get("runtime"):
            return cri["runtime"] == "containerd"
        return None

    by_node(93, ok_guests, crictl_matches,
            "crictl --version и crictl ps выполнились с runtime containerd на пяти узлах.")

    def version_matches(sample):
        versions = sample.get("versions", [])
        if len(versions) != 3 or not all(versions):
            return None
        return all(item in ("1.35.0", "v1.35.0") for item in versions)

    by_node(95, ok_guests, version_matches, "kubeadm, kubelet и kubectl имеют версию 1.35.0 на пяти узлах.")
    by_node(96, ok_guests, lambda s: s["kubelet"] == ["enabled", "active", "running"]
            if s.get("kubelet") and all(s["kubelet"]) else None,
            "На пяти узлах kubelet имеет состояния enabled и active (running).")
    by_node(98, ok_guests, lambda s: True if s.get("ha") and all(
        p["package"] and p["service"][1:] == ["active", "running"] for p in s["ha"].values()) else None,
        "На трёх control plane установлены оба пакета и обе службы работают.", CONTROL)

    if stats:
        for row, result in stats.items():
            if result.get("http") == 200 and result.get("haproxy_page"):
                record(row, "подтверждено", "HTTP 200, получена страница статистики HAProxy без учётных данных.")
            else:
                record(row, "проверить", f"HTTP {result['http']}, проверить страницу." if "http" in result
                       else result["error"])
    nodes = k8s.get("nodes")
    if nodes is not None:
        name_counts = Counter(node["name"] for node in nodes)
        if set(name_counts) == set(NAMES) and len(nodes) == 5 and all(node["ready"] for node in nodes):
            record(119, "подтверждено", "Kubernetes API вернул ровно пять требуемых узлов с Ready=True.")
        else:
            record(119, "проверить", "Список узлов или Ready расходятся с ожидаемыми значениями.")
        for row in (114, 117):
            record(row, "нужен эксперт", "Роли собраны из API. Сверить узлы, плейбук и журнал join.")
    if k8s.get("pods") is not None:
        for row in (109, 112, 115, 120):
            record(row, "нужен эксперт", "Состояние подов собрано из API. " + ASPECTS[row][1])
    check_extended(vms, ok_guests, k8s, vip, owner, ansible or {}, record, compare)
    return list(report.values())


def load_decisions(path, scope):
    if path is None:
        return {}
    with path.open(encoding="utf-8") as handle:
        data = json.loads(handle.read(65537))
    if not isinstance(data, dict) or data.get("scope") != scope or not isinstance(data.get("decisions"), dict):
        raise ValueError(f"Файл --decisions должен содержать scope {scope!r} и объект decisions.")
    by_id = {label.casefold(): row for row, label in CRITERION_IDS.items()}
    by_id.update({f"d{row}": row for row in ASPECTS})
    decisions = {}
    for label, decision in data["decisions"].items():
        key = label.strip().casefold()
        if re.fullmatch(r"б[0-9]+", key):
            key = "б-" + key[1:]
        cell = by_id.get(key)
        if cell is None:
            raise ValueError(f"Неизвестный пункт в --decisions: {label!r}.")
        criterion_id = CRITERION_IDS[cell]
        if cell in decisions:
            raise ValueError(f"Для {criterion_id} указано несколько решений.")
        decision = mapping(decision)
        points, reason = decision.get("points"), decision.get("evidence")
        if type(points) is not int or points not in (0, 1) or not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"В решении по {criterion_id} нужны целое points 0/1 и краткое доказательство в evidence.")
        decisions[cell] = (points, reason.strip())
    return decisions


def check_instructions(row):
    cell = row["excel_row"]
    location, commands, expected = MANUAL_CHECKS[cell]
    return {"criterion_id": CRITERION_IDS[cell], "excel_row": cell, "aspect": row["aspect"],
            "status": "не выполнено" if row["points"] == 0 else row["status"],
            "evidence": row["evidence"], "location": location,
            "commands": list(commands), "expected": expected,
            **({"expert_evidence": row["expert_evidence"]} if row.get("expert_evidence") else {})}


def manual_checks(aspects):
    return [check_instructions(row) for row in aspects if row["points"] is None]


def terminal_text(text, style, stream):
    if style and stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb":
        return f"\x1b[{style}m{text}\x1b[0m"
    return text


def manual_line(text, stream):
    print(terminal_text(text, "31", stream), file=stream)


def display_manual_heading(stream, title="На решение проверяющего"):
    print(file=stream)
    manual_line(title, stream)
    manual_line("Выполняйте команды в указанном месте и подставляйте значения своего стенда.", stream)


def display_check_details(item, stream):
    manual_line(f"  Данные проверки. {item['evidence']}", stream)
    if item.get("expert_evidence"):
        manual_line(f"  Решение эксперта. {item['expert_evidence']}", stream)
    manual_line(f"  Где проверить. {item['location']}", stream)
    manual_line("  Команды", stream)
    for command in item["commands"]:
        for line in command.splitlines():
            manual_line(f"    {line}", stream)
    manual_line(f"  Ожидается. {item['expected']}", stream)


def display_manual_check(item, stream):
    print(file=stream)
    manual_line(f"{item['criterion_id']}  {item['aspect']}  [{item['status']}]", stream)
    display_check_details(item, stream)


def review_aspects(aspects, decisions, interactive):
    def ask(prompt):
        print(prompt, end="", flush=True, file=sys.stderr)
        value = sys.stdin.readline()
        return value.strip() if value else None

    for row in aspects:
        cell = row["excel_row"]
        row["points"] = 1 if row["status"] == "подтверждено" else None
        row["decision_source"] = "автопроверка" if row["points"] is not None else None
        if cell in decisions:
            row["points"], row["expert_evidence"] = decisions[cell]
            row["decision_source"] = "эксперт"

    if not interactive:
        return
    pending = manual_checks(aspects)
    if not pending:
        return
    by_cell = {row["excel_row"]: row for row in aspects}
    print_score(score_totals(aspects), sys.stderr)
    display_manual_heading(sys.stderr)
    for item in pending:
        display_manual_check(item, sys.stderr)
        while True:
            choice = ask("Балл 1 или 0, Enter — отложить: ")
            if choice is None:
                return
            if choice == "":
                break
            if choice not in ("1", "0"):
                continue
            reason = ask("Краткое доказательство: ")
            if reason is None:
                return
            if reason:
                by_cell[item["excel_row"]].update(points=int(choice), expert_evidence=reason,
                                                 decision_source="эксперт")
                break
            print("Укажите основание решения.", file=sys.stderr)


def score_totals(aspects):
    awarded = sum(item["points"] == 1 for item in aspects)
    denied = [item["excel_row"] for item in aspects if item["points"] == 0]
    pending = [item["excel_row"] for item in aspects if item["points"] is None]
    return {"confirmed_points": sum(item["status"] == "подтверждено" for item in aspects),
            "awarded_points": awarded, "max_points": len(aspects),
            "final_points": None if pending else awarded, "pending_rows": pending, "failed_rows": denied,
            "mismatch_rows": [item["excel_row"] for item in aspects
                              if item["status"] == "проверить" and item["points"] is None]}


def print_box(lines, stream, width, *, border_style, text_style, center=False):
    border = "─" * (width + 2)
    side = terminal_text("│", border_style, stream)
    print(terminal_text(f"┌{border}┐", border_style, stream), file=stream)
    for text in lines:
        for line in textwrap.wrap(text, width, break_on_hyphens=False) or [""]:
            padded = line.center(width) if center else line.ljust(width)
            print(f"{side} {terminal_text(padded, text_style, stream)} {side}", file=stream)
    print(terminal_text(f"└{border}┘", border_style, stream), file=stream)


def print_score(report, stream):
    pending = report["final_points"] is None
    points = report["awarded_points"] if pending else report["final_points"]
    title = "Подтверждённая сумма" if pending else "Итоговый балл"
    score = f"{points}/{report['max_points']}"
    print(terminal_text(title, "1", stream), file=stream)
    print_box([score], stream, max(12, len(score)), border_style="32", text_style="1;31", center=True)
    if pending:
        print(f"Пунктов без решения — {len(report['pending_rows'])}.", file=stream)


def display(report):
    print(f"Модуль Б · {report['scope']} · {report['checked_at']}")
    print("Сегменты:", ", ".join(report["segments"]))
    for name in NAMES:
        vm = report["vms"].get(name)
        if vm is None:
            print(f"  {name}  {report['scope_issues'][name]}")
            continue
        address = vm.get("selected")
        value = ("{cidr}  {segment}/{nic}  {source}".format(**address) if address
                 else vm.get("network_note", "нет текущей конфигурации"))
        print(f"  {name}  VMID {vm['vmid']}  {vm['pve_node']}  {vm['status']}  {value}")
        if not address:
            for entry in vm.get("ipv4", []):
                print("    {source}: {segment}/{nic}  {cidr}".format(**entry))
            for note in vm.get("notes", []):
                print(f"    {note}")
    for note in report["notes"]:
        print(note)
    print()
    width = max(12, min(96, shutil.get_terminal_size((88, 24)).columns) - 4)
    unresolved, failed = [], []
    for item in report["aspects"]:
        title = f"{CRITERION_IDS[item['excel_row']]}  {item['aspect']}"
        if item["points"] == item["max_points"]:
            print_box([title, f"Выполнено — {item['points']}/{item['max_points']} балл"],
                      sys.stdout, width, border_style="1", text_style="1")
        else:
            check = check_instructions(item)
            if item["points"] is None:
                status = "На решение проверяющего"
                unresolved.append(check)
            else:
                status = f"Не выполнено — {item['points']}/{item['max_points']} балл"
                failed.append(check)
            print_box([title, status], sys.stdout, width, border_style="31", text_style="1;31")
            display_check_details(check, sys.stdout)
        print()
    print_score(report, sys.stdout)
    if unresolved:
        display_manual_heading(sys.stdout)
        for item in unresolved:
            display_manual_check(item, sys.stdout)
    if failed:
        display_manual_heading(sys.stdout, "Не выполнено")
        for item in failed:
            display_manual_check(item, sys.stdout)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__, epilog=USAGE_NOTES,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    automatic = len(sys.argv) == 1
    source = parser.add_mutually_exclusive_group(required=not automatic)
    source.add_argument("--pve-local", action="store_true", help="читать инвентарь через pvesh на узле Proxmox")
    source.add_argument("--pve-url", help="например https://pve.example:8006")
    parser.add_argument("--token-file", type=Path, help="файл API-токена PVE с правами 0600")
    parser.add_argument("--ca-file", type=Path, help="доверенный CA Proxmox в PEM")
    scope = parser.add_mutually_exclusive_group(required=not automatic)
    scope.add_argument("--pool", help="пул одного участника")
    scope.add_argument("--vmids", nargs="+", type=int, help="список VMID одного участника от организатора")
    parser.add_argument("--segment", action="append", default=[], required=not automatic,
                        help="VNet или bridge:VLAN. Можно повторять.")
    parser.add_argument("--cidr", action="append", type=IPv4Network, default=[], help="фактическая IPv4-подсеть. Можно повторять.")
    parser.add_argument("--bindings", type=Path, help="доверенные привязки DHCP или консоли в JSON")
    parser.add_argument("--lease-file", action="append", default=[], metavar="СЕГМЕНТ=ФАЙЛ",
                        help="файл IPv4-аренд dnsmasq для сегмента. Требуется --cidr.")
    parser.add_argument("--vip", type=IPv4Address, help="подтверждённый VIP. Исключается из адресов узлов.")
    parser.add_argument("--local-guest", action="store_true",
                        help="проверить текущую ВМ локально внутри стенда")
    parser.add_argument("--ssh-user", help="включить проверку по SSH через существующую учётную запись")
    parser.add_argument("--ssh-key", type=Path, help="выделенный SSH-ключ эксперта")
    parser.add_argument("--known-hosts", type=Path, help="доверенные ключи хостов с именами vmid-N")
    parser.add_argument("--stats", action="store_true", help="проверить VIP:9000/haproxy_stats с места запуска")
    parser.add_argument("--kubeconfig", type=Path, help="доверенный kubeconfig с правами чтения для VIP")
    parser.add_argument("--ansible-evidence", type=Path, metavar="КАТАЛОГ",
                        help="предоставленные экспертом плейбуки и журналы того же участника")
    parser.add_argument("--decisions", type=Path, metavar="JSON",
                        help="решения эксперта 0/1 с доказательствами для этого пула или списка VMID")
    parser.add_argument("--review", action="store_true", help="попросить у эксперта балл по оставшимся пунктам")
    parser.add_argument("--json", action="store_true", help="вывести полный отчёт в JSON")
    args = parser.parse_args()
    args.automatic = automatic
    args.pve_local = args.pve_local or automatic
    if args.pve_local and (args.token_file or args.ca_file or args.local_guest):
        parser.error("--pve-local запускается на узле Proxmox без --token-file, --ca-file и --local-guest.")
    if args.pve_url and not args.token_file:
        parser.error("--pve-url требует --token-file.")
    try:
        args.segment = [segment_name(item) for item in args.segment]
        lease_specs = []
        for spec in args.lease_file:
            segment, _, file = spec.partition("=")
            segment = segment_name(segment)
            if not file or segment not in args.segment or not args.cidr:
                raise ValueError("--lease-file требует разрешённый сегмент, файл и --cidr.")
            lease_specs.append((segment, Path(file)))
        args.lease_file = lease_specs
    except ValueError as exc:
        parser.error(str(exc))
    if args.vmids and (any(vmid < 100 for vmid in args.vmids) or len(set(args.vmids)) != len(args.vmids)):
        parser.error("--vmids ожидает уникальные VMID от 100.")
    if args.pool and not all(IDENTIFIER.fullmatch(part) for part in args.pool.split("/")):
        parser.error("Недопустимое имя пула.")
    ssh_fields = (args.ssh_user, args.ssh_key, args.known_hosts)
    if any(ssh_fields) and (not all(ssh_fields) or not re.fullmatch(r"[A-Za-z0-9_.-]+", args.ssh_user)):
        parser.error("Для SSH укажите вместе --ssh-user, --ssh-key и --known-hosts.")
    if (args.stats or args.kubeconfig) and not args.vip:
        parser.error("--stats и --kubeconfig требуют --vip.")
    if args.vip and (not ipv4(f"{args.vip}/32") or args.cidr and not any(args.vip in cidr for cidr in args.cidr)):
        parser.error("VIP должен быть адресом внутри заявленной сети.")
    for field in ("ssh_key", "known_hosts", "kubeconfig", "decisions"):
        path = getattr(args, field)
        if path:
            if not path.is_file():
                parser.error(f"Файл отсутствует: {path}")
            setattr(args, field, path.resolve())
    if args.ansible_evidence:
        if not args.ansible_evidence.is_dir():
            parser.error("--ansible-evidence требует существующий каталог.")
        args.ansible_evidence = args.ansible_evidence.resolve()
    if args.known_hosts and any(char in str(args.known_hosts) for char in ('"', '\\', '%', '$', '\r', '\n')):
        parser.error("Укажите known_hosts по пути без подстановок OpenSSH, кавычек и перевода строки.")
    return args


def main():
    args = parse_args()
    try:
        pve = LocalPVE() if args.pve_local else PVE(args.pve_url, args.token_file, args.ca_file)
        if args.automatic:
            discover_scope(pve, args)
        scope = args.pool or ("VMID " + ", ".join(map(str, sorted(args.vmids))))
        decisions = load_decisions(args.decisions, scope)
        ansible = load_ansible_evidence(args.ansible_evidence, scope)
        bindings = read_bindings(args.bindings) + read_leases(args.lease_file, args.cidr)
        vms, issues = inventory(pve, args, bindings)
        notes = []
        if args.pve_local and not args.ssh_user:
            notes.append("Инвентарь читается локально. Пункты, которым нужны данные из ВМ, отмечены для ручной проверки.")
        guests, stats, k8s, owner = {}, {}, {}, None
        safe_targets = len(vms) == 5 and all(vm.get("selected") and vm["status"] == "running"
                                            for vm in vms.values())
        local_name = local_guest_name(vms) if args.local_guest else None
        if local_name:
            notes.append(f"Текущая ВМ: {local_name}. Проверка выполняется локально.")
            if not args.ssh_user:
                notes.append("Для проверок остальных ВМ добавьте --ssh-user, --ssh-key и --known-hosts.")
        if not safe_targets:
            if local_name:
                guests = guest_samples(args, {local_name: vms[local_name]}, local_name)
            if args.ssh_user or args.stats or args.kubeconfig:
                notes.append("Сетевые проверки пропущены: требуется пять работающих ВМ с однозначными адресами.")
        else:
            guests = guest_samples(args, vms, local_name)
            owner = vip_owner(args.vip, vms) if args.vip else None
            if (args.stats or args.kubeconfig) and owner is None:
                notes.append("Проверки VIP пропущены: QGA не подтвердил VIP на одном из трёх control plane.")
            if owner:
                notes.append(f"VIP {args.vip} по данным QGA находится на {owner}.")
                if args.stats:
                    stats[101] = check_stats(args.vip)
                if args.kubeconfig:
                    k8s = k8s_samples(args.kubeconfig, args.vip)
                    if "error" in k8s:
                        notes.append(k8s["error"])
                if args.stats:
                    stats[121] = check_stats(args.vip)
        if (guests or args.kubeconfig or args.ansible_evidence) and yaml is None:
            notes.append("Для автоматического разбора YAML установите PyYAML на рабочем месте эксперта.")
        if guests and toml is None:
            notes.append("Для проверки TOML используйте Python 3.11+ или установите tomli.")
        aspects = assessment(vms, guests, k8s, stats, args.vip, owner, ansible)
        review_aspects(aspects, decisions, args.review)
        # Содержимое конфигураций и журналы остаются в памяти только на время проверки.
        for sample in guests.values():
            if isinstance(sample.get("extended"), dict):
                files = sample["extended"].pop("files", {})
                sample["extended"]["read_configs"] = [name for name, value in files.items() if value is not None]
        report = {"scope": scope,
                  "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  "segments": args.segment, "cidrs": list(map(str, args.cidr)),
                  "vms": vms, "scope_issues": issues, "notes": notes,
                  "guest_evidence": guests, "kubernetes_evidence": k8s, "haproxy_evidence": stats,
                  "ansible_evidence_files": sorted(ansible), "aspects": aspects,
                  **score_totals(aspects), "manual_checks": manual_checks(aspects)}
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            display(report)
    except (APIError, OSError, ValueError) as exc:
        print(f"Проверка прервана. {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
