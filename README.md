# Проверка модуля Б

Скопируйте обе строки в терминал ALT Linux на ВМ проверяемого участника, например на `k8s-srv1`. Нужны Git, Python 3.9+, команда `ip` из iproute2, доступ к Proxmox API и авторизация в GitHub для закрытого репозитория. Если репозиторий уже скачан, сначала обновите его командой `git -C cloud-module-b-checker pull --ff-only`.

```bash
git clone https://github.com/lokis63573/cloud-module-b-checker.git
bash -c 'read -r -p "Адрес Proxmox (https://имя:8006): " pve && read -r -p "Путь к файлу токена Proxmox: " token && read -r -p "Пул участника: " pool && read -r -p "VNet или bridge:VLAN: " segment && read -r -p "Путь к сертификату CA Proxmox (Enter для системного CA): " ca || exit 1; args=(--local-guest --pve-url "$pve" --token-file "$token" --pool "$pool" --segment "$segment"); if [[ -n "$ca" ]]; then args+=(--ca-file "$ca"); fi; exec python3 ./cloud-module-b-checker/check_module_b.py "${args[@]}" "$@"' _
```

Скрипт определяет текущую ВМ по IP и MAC в пуле Proxmox и проверяет её локально. Укажите файл токена с правами `0600` в формате `пользователь@realm!id=секрет` и пул с сегментом одного участника. Для запуска внутри стенда используйте токен с правами проверки только этого пула.

Для проверки остальных ВМ добавьте после `_` в конце второй строки параметры `--ssh-user`, `--ssh-key` и `--known-hosts`. Для проверки Kubernetes и HAProxy добавьте `--vip`, `--kubeconfig` и `--stats`. Для проверки плейбуков и журналов укажите `--ansible-evidence`. На машине запуска нужен PyYAML для чтения YAML и Python 3.11+ или tomli для TOML. Все параметры описаны в `--help`. Скрипт выводит баллы и команды для пунктов, которые требуют ручной проверки.
