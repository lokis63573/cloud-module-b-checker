# Проверка модуля Б

Выполняйте команды **в терминале ALT Linux на ВМ проверяемого участника**, например на `k8s-srv1`. Нужны Git, Python 3.9+, команда `ip` из пакета iproute2 и доступ с этой ВМ к API Proxmox.

## 1. Скачать

```bash
git clone https://github.com/lokis63573/cloud-module-b-checker.git
```

Если каталог уже есть, обновите его командой `git -C cloud-module-b-checker pull --ff-only`.

## 2. Запустить

Выполните из того же каталога, где запускали скачивание.

```bash
bash -c 'read -r -p "Адрес Proxmox (https://имя:8006): " pve && read -r -p "Путь к файлу токена Proxmox: " token && read -r -p "Пул участника: " pool && read -r -p "VNet или bridge:VLAN: " segment && read -r -p "Путь к сертификату CA Proxmox (Enter для системного CA): " ca || exit 1; args=(--local-guest --pve-url "$pve" --token-file "$token" --pool "$pool" --segment "$segment"); if [[ -n "$ca" ]]; then args+=(--ca-file "$ca"); fi; exec python3 ./cloud-module-b-checker/check_module_b.py "${args[@]}" "$@"' _
```

После запуска укажите по очереди:

1. **Адрес Proxmox** — например, `https://pve.example:8006`.
2. **Путь к файлу токена Proxmox** — например, `/home/expert/pve-token`. В файле с правами `0600` должна быть строка вида `пользователь@realm!id=секрет`. Используйте токен с правами чтения для пула участника.
3. **Пул участника** — его точное имя в Proxmox.
4. **Сегмент сети** — имя VNet или `bridge:VLAN`, например `vmbr0:120`. Укажите сегмент этого участника.
5. **Путь к сертификату CA Proxmox** — путь к доверенному файлу PEM. Нажмите Enter, если сертификат Proxmox уже доверен системе.

Скрипт находит текущую ВМ по IP и MAC в Proxmox, проверяет её локально и выводит баллы и команды для ручной проверки.

### Проверить остальные ВМ и сервисы

Добавьте нужные параметры **после `_`** в конце команды запуска:

- Остальные ВМ — `--ssh-user`, `--ssh-key` и `--known-hosts`. В `known_hosts` ключи записываются с именами `vmid-N`, где `N` — номер ВМ в Proxmox.
- Kubernetes и HAProxy — `--vip`, `--kubeconfig` и `--stats`.
- Плейбуки и журналы Ansible — `--ansible-evidence`.

Для автоматического чтения YAML нужен PyYAML. Для TOML нужен Python 3.11+ или пакет tomli. Справка по всем параметрам доступна через `python3 ./cloud-module-b-checker/check_module_b.py --help`.
