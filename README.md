# СМДАИ

Система превентивной маркировки данных и атрибуции источников утечек информации. Она встраивает скрытые метки в файлы CSV, JSON и SQL, а также в данные при выгрузке из PostgreSQL. При проверке найденного фрагмента система ищет метку и по реестру определяет, кому была выдана копия.

## Запуск через Docker

Понадобятся Docker и Docker Compose. В PowerShell из корня проекта выполните:

```powershell
Copy-Item .env.example .env
```

В файле `.env` задайте собственные значения для `POSTGRES_PASSWORD`, `SMDAI_MARK_SECRET`, `SMDAI_JWT_SECRET` и `SMDAI_BOOTSTRAP_ADMIN_PASSWORD`. Имя администратора задаётся переменной `SMDAI_BOOTSTRAP_ADMIN_USERNAME`.

```powershell
docker compose up -d --build
docker compose ps
```

Откройте [https://localhost:8443/](https://localhost:8443/) и войдите с учётными данными администратора из `.env`. При первом запуске стенд выпускает локальный сертификат. Для доверия к нему экспортируйте сертификат центра сертификации и добавьте его в хранилище доверенных корневых сертификатов текущего пользователя Windows.

```powershell
docker compose cp nginx:/certs/ca.crt ./smdai-ca.crt
certutil -user -addstore Root .\smdai-ca.crt
```

## Структура проекта

- `src/smdai/` — ядро маркировки, серверное приложение и веб-интерфейс.
- `deploy/` — конфигурация Docker-сервисов и учебная база PostgreSQL.
- `examples/` — файлы с демонстрационными данными.
- `tests/` — тесты приложения.
