# Проверка модуля Б

Скопируйте обе строки в терминал Linux или macOS. Нужны Git, Python 3.9+ и доступ к репозиторию. Для закрытого репозитория Git использует вашу авторизацию на GitHub.

```bash
git clone https://github.com/lokis63573/cloud-module-b-checker.git
bash -c 'read -r -p "Адрес Proxmox (https://имя:8006): " pve && read -r -p "Путь к файлу токена Proxmox: " token && read -r -p "Пул участника: " pool && read -r -p "VNet или bridge:VLAN: " segment && read -r -p "Путь к сертификату CA Proxmox (Enter для системного CA): " ca || exit 1; args=(--pve-url "$pve" --token-file "$token" --pool "$pool" --segment "$segment"); if [[ -n "$ca" ]]; then args+=(--ca-file "$ca"); fi; exec python3 ./cloud-module-b-checker/check_module_b.py "${args[@]}" "$@"' _
```

Базовый запуск читает инвентарь Proxmox. Укажите файл токена с правами `0600` в формате `пользователь@realm!id=секрет` и пул с сегментом одного участника.

Для полной проверки добавьте после `_` в конце второй строки параметры `--ssh-user`, `--ssh-key`, `--known-hosts`, `--vip`, `--stats` и `--kubeconfig` со своими значениями. Для разбора YAML установите PyYAML на компьютере эксперта. Для TOML нужен Python 3.11+ или пакет tomli. Дополнительные параметры описаны в `--help`. Скрипт показывает баллы и выделяет пункты, которые требуют решения эксперта.
