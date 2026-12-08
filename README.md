# Проверка модуля Б

В веб-интерфейсе Proxmox выберите **сам узел → Shell**. Выполните обе команды в одной консоли под `root`. Нужны `curl` и Python 3.9+.

## 1. Скачать скрипт

```bash
curl -fLSs https://raw.githubusercontent.com/lokis63573/cloud-module-b-checker/main/check_module_b.py -o check_module_b.py
```

Эта же команда скачивает обновления.

## 2. Запустить проверку

```bash
read -r -p "Пул участника в Proxmox: " pool && read -r -p "VNet или bridge:VLAN участника: " segment && python3 ./check_module_b.py --pve-local --pool "$pool" --segment "$segment"
```

Укажите точное имя пула участника и имя его VNet или пару `bridge:VLAN`. Например, `team07` и `vmbr0:120`. Если пулов нет, вместо `--pool "$pool"` можно указать `--vmids` и VMID проверяемого участника.

Скрипт читает инвентарь через `pvesh get` в Shell Proxmox. Адрес сервера, токен, сертификат и SSH для этого запуска не нужны. В отчёте будут баллы и команды для ручной проверки пунктов, которым нужны данные внутри гостевых ВМ или Kubernetes.

Для дополнительных автоматических проверок внутри ВМ есть параметры `--ssh-user`, `--ssh-key` и `--known-hosts`. Параметры Kubernetes, HAProxy, Ansible и режим проверки из гостевой ALT Linux описаны в `python3 ./check_module_b.py --help`.
