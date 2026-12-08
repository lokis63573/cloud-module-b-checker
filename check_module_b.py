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
        "--test-workload",
        action="store_true",
        help="Запустить временный тестовый под для проверки DNS и сети внутри кластера",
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
            },
            "results": [dataclasses.asdict(r) for r in results],
        }
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"JSON-отчёт сохранён в: {out_path}")

    any_fail = any(r.status == "FAIL" for r in results)
    return 1 if any_fail else 0


if __name__ == "__main__":
    sys.exit(main())
