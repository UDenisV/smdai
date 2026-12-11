#!/bin/sh
# Роль только для чтения реестра — для просмотра БД через Adminer (профиль tools).
# Выполняется при первой инициализации тома pgdata. Для уже развёрнутой БД:
#   docker compose exec db sh /docker-entrypoint-initdb.d/10-viewer.sh
set -e
if [ -z "$POSTGRES_VIEWER_PASSWORD" ]; then
  echo "POSTGRES_VIEWER_PASSWORD не задан — роль smdai_viewer не создана"
  exit 0
fi
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'smdai_viewer') THEN
    CREATE ROLE smdai_viewer LOGIN;
  END IF;
END \$\$;
ALTER ROLE smdai_viewer PASSWORD '${POSTGRES_VIEWER_PASSWORD}';
GRANT CONNECT ON DATABASE "${POSTGRES_DB}" TO smdai_viewer;
GRANT USAGE ON SCHEMA public TO smdai_viewer;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO smdai_viewer;
-- таблицы, которые приложение создаст позже, тоже доступны только на чтение
ALTER DEFAULT PRIVILEGES FOR ROLE "${POSTGRES_USER}" IN SCHEMA public GRANT SELECT ON TABLES TO smdai_viewer;
SQL
echo "Роль smdai_viewer (только чтение) готова"
