-- Демонстрационная «корпоративная» база CRM для показа выгрузки из СУБД.
-- Запуск: docker compose --profile demo up -d
-- Подключение в СМДАИ: сервер demo-db, порт 5432, база crm,
-- пользователь smdai_reader, пароль Demo-reader-1, SSL disable.
--
-- Данные вымышленные, но правдоподобные: ФИО согласованы по роду, адреса почты
-- образованы транслитерацией имени, телефоны — в российском формате.

CREATE SCHEMA crm;
CREATE SCHEMA hr;

-- Справочники имён: фамилия (мужская форма) и её транслитерация; женская форма
-- образуется окончанием «а»/«a». Отчества — от основы с окончанием «ич»/«на».
CREATE TEMP TABLE names AS SELECT
  ARRAY['Иванов','Смирнов','Кузнецов','Попов','Васильев','Петров','Соколов','Михайлов','Новиков','Фёдоров',
        'Морозов','Волков','Алексеев','Лебедев','Семёнов','Егоров','Павлов','Козлов','Степанов','Николаев',
        'Орлов','Андреев','Макаров','Никитин','Захаров','Зайцев','Соловьёв','Борисов','Яковлев','Григорьев',
        'Романов','Воробьёв','Сергеев','Кузьмин','Фролов','Александров','Дмитриев','Королёв','Гусев','Киселёв'] AS last_ru,
  ARRAY['ivanov','smirnov','kuznetsov','popov','vasiliev','petrov','sokolov','mikhailov','novikov','fedorov',
        'morozov','volkov','alekseev','lebedev','semenov','egorov','pavlov','kozlov','stepanov','nikolaev',
        'orlov','andreev','makarov','nikitin','zakharov','zaitsev','soloviev','borisov','yakovlev','grigoriev',
        'romanov','vorobiev','sergeev','kuzmin','frolov','aleksandrov','dmitriev','korolev','gusev','kiselev'] AS last_en,
  ARRAY['Александр','Дмитрий','Максим','Сергей','Андрей','Алексей','Артём','Илья','Кирилл','Михаил',
        'Никита','Матвей','Роман','Егор','Арсений','Иван','Денис','Евгений','Тимофей','Владимир'] AS male_ru,
  ARRAY['aleksandr','dmitry','maksim','sergey','andrey','aleksey','artem','ilya','kirill','mikhail',
        'nikita','matvey','roman','egor','arseny','ivan','denis','evgeny','timofey','vladimir'] AS male_en,
  ARRAY['Анастасия','Мария','Анна','Виктория','Екатерина','Наталья','Марина','Полина','София','Дарья',
        'Алиса','Ксения','Александра','Елена','Ольга','Татьяна','Ирина','Юлия','Светлана','Вероника'] AS female_ru,
  ARRAY['anastasia','maria','anna','viktoria','ekaterina','natalia','marina','polina','sofia','daria',
        'alisa','ksenia','aleksandra','elena','olga','tatiana','irina','yulia','svetlana','veronika'] AS female_en,
  ARRAY['Александров','Дмитриев','Сергеев','Андреев','Алексеев','Михайлов','Иванов','Владимиров',
        'Николаев','Викторов','Петров','Юрьев','Олегов','Игорев','Евгеньев'] AS patr;

CREATE TABLE crm.clients (
    id          bigint PRIMARY KEY,
    full_name   text NOT NULL,
    email       text,
    phone       text,
    city        text,
    segment     text,
    comment     text,
    balance     numeric(14, 2),
    created_at  date
);

INSERT INTO crm.clients
SELECT s.g,
       CASE WHEN s.female THEN n.last_ru[s.li] || 'а ' || n.female_ru[s.fi] || ' ' || n.patr[s.pi] || 'на'
            ELSE n.last_ru[s.li] || ' ' || n.male_ru[s.fi] || ' ' || n.patr[s.pi] || 'ич' END,
       CASE WHEN s.female THEN n.female_en[s.fi] || '.' || n.last_en[s.li] || 'a'
            ELSE n.male_en[s.fi] || '.' || n.last_en[s.li] END
         || CASE WHEN s.g % 3 = 0 THEN (s.g % 89 + 10)::text ELSE '' END
         || '@' || (ARRAY['mail.ru','yandex.ru','gmail.com','bk.ru','inbox.ru','rambler.ru','list.ru'])[(s.g % 7 + 1)::int],
       '+7 (9' || lpad(((s.g * 37) % 100)::text, 2, '0') || ') ' || lpad(((s.g * 7919) % 1000)::text, 3, '0')
         || '-' || lpad(((s.g * 104729) % 100)::text, 2, '0') || '-' || lpad(((s.g * 1299709) % 100)::text, 2, '0'),
       (ARRAY['Москва','Москва','Москва','Москва','Санкт-Петербург','Санкт-Петербург','Новосибирск','Екатеринбург',
              'Казань','Нижний Новгород','Челябинск','Самара','Омск','Ростов-на-Дону','Уфа','Красноярск',
              'Воронеж','Пермь','Волгоград','Тюмень'])[((s.g * 13) % 20 + 1)::int],
       (ARRAY['Розничный','Розничный','Розничный','Розничный','Корпоративный','Корпоративный','Премиальный'])[((s.g * 17) % 7 + 1)::int],
       (ARRAY['Постоянный клиент, скидка 5%',
              'Просил перезвонить после 15:00',
              'Оплата по безналичному расчёту',
              'Доставка курьером до двери',
              'Предпочитает связь по электронной почте',
              'Интересовался рассрочкой на 12 месяцев',
              'Жалоба на сроки доставки урегулирована',
              'Участник программы лояльности',
              'Требуется закрывающий пакет документов',
              'Новый клиент, пришёл по рекомендации',
              'Уточнить реквизиты перед отгрузкой',
              'Не звонить в выходные дни'])[((s.g * 23) % 12 + 1)::int],
       round(((s.g * 7331) % 5000000) / 100.0, 2),
       DATE '2018-01-01' + ((s.g * 31) % 2900)::int
-- фамилия, имя и отчество выбираются по разным «разрядам» номера — сочетаний десятки тысяч
FROM (SELECT g, (g / 7) % 2 = 0 AS female, ((g * 7919) % 40 + 1)::int AS li,
             (((g / 40) * 104729) % 20 + 1)::int AS fi, (((g / 800) * 13) % 15 + 1)::int AS pi
      FROM generate_series(1::bigint, 200000) g) s, names n;

CREATE TABLE crm.contracts (
    id          integer PRIMARY KEY,
    client_id   bigint REFERENCES crm.clients (id),
    number      text,
    subject     text,
    amount      numeric(14, 2),
    signed_on   date
);

INSERT INTO crm.contracts
SELECT g, (g * 7) % 200000 + 1,
       'Д-' || to_char(DATE '2023-01-01' + ((g * 3) % 1000)::int, 'YYYY') || '/' || lpad(g::text, 5, '0'),
       (ARRAY['Поставка оборудования','Техническое обслуживание','Консультационные услуги','Аренда помещения',
              'Внедрение программного обеспечения','Обучение персонала','Аудит информационной безопасности',
              'Сопровождение бухгалтерского учёта'])[((g * 11) % 8 + 1)::int],
       round(((g * 104729) % 90000000) / 100.0, 2),
       DATE '2023-01-01' + ((g * 3) % 1000)::int
FROM generate_series(1::bigint, 20000) g;

CREATE TABLE hr.employees (
    id          integer PRIMARY KEY,
    full_name   text,
    position    text,
    department  text,
    salary      numeric(12, 2)
);

INSERT INTO hr.employees
SELECT s.g,
       CASE WHEN s.female THEN n.last_ru[s.li] || 'а ' || n.female_ru[s.fi] || ' ' || n.patr[s.pi] || 'на'
            ELSE n.last_ru[s.li] || ' ' || n.male_ru[s.fi] || ' ' || n.patr[s.pi] || 'ич' END,
       (ARRAY['Менеджер по продажам','Бухгалтер','Аналитик данных','Инженер','Юрисконсульт'])[s.d],
       (ARRAY['Отдел продаж','Бухгалтерия','Отдел аналитики','Техническая служба','Юридический отдел'])[s.d],
       60000 + (s.g * 337) % 140000
FROM (SELECT g, (g / 3) % 2 = 0 AS female, (g * 31) % 40 + 1 AS li, ((g / 40) * 53) % 20 + 1 AS fi,
             ((g / 7) * 71) % 15 + 1 AS pi, (g * 7) % 5 + 1 AS d
      FROM generate_series(1, 1500) g) s, names n;

DROP TABLE names;
ANALYZE;

-- Учётная запись СМДАИ: только чтение.
CREATE ROLE smdai_reader LOGIN PASSWORD 'Demo-reader-1';
GRANT USAGE ON SCHEMA crm, hr TO smdai_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA crm, hr TO smdai_reader;
