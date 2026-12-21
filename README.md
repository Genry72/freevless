# freevless

Чекер конфигураций из реестра источников с публикацией в `Genry72/freevless:master`:

- `vps.txt` — конфигурации, проверенные с VPS (Telegram + YouTube + googlevideo CDN);
- `mobile.txt` — конфигурации, проверенные с мобильного выхода (ASN из `MOBILE_ASNS`), включая мобильно-специфичные;
- старый `list.txt` удаляется.

## Источники

Источники лежат в `sources.json` (вшиваются в бинарник): актуальные списки `aneek0/goida-vpn-configs` (кроме устаревшего `2.txt`), проверенные прямые источники и белые/чёрные списки. У каждого источника есть флаги `vps` и `mobile`:

- VPS-скан использует все источники с `vps: true`;
- мобильный скан — только источники с `mobile: true`, которые уже давали рабочие конфиги с мобильной сети (плюс новые после скрининга).

Дубликаты конфигураций схлопываются по каноническому ключу; TCP проверяется один раз на `host:port`.

## Режимы

- `-mode=vps` (по умолчанию) — сканирует VPS-источники, публикует `vps.txt`, читает `/state/mobile_results.json` и публикует `mobile.txt`, удаляет `list.txt`.
- `-mode=mobile` — запускается в отдельном контейнере на мобильном хосте, без GitHub-токена:
  1. проверяет egress ASN по `MOBILE_ASNS` (МегаФон, Tele2, МТС, Билайн, Yota по умолчанию);
  2. проверяет зарубежные и российские маяки: при белых списках, VPN-egress или недоступности сети цикл пропускается, `mobile.txt` не обновляется;
  3. сканирует `mobile: true` источники, пишет JSON в `/state/mobile_results.json` и отправляет его на VPS по SSH.

Другие флаги: `-once`, `-dry-run`, `-out FILE`, `-xray PATH`.

## Параметры

- `PROBE_TIMEOUT` (`4s`), `TCP_TIMEOUT` (`1500ms`), `BATCH_SIZE` (`100`), `PROBE_WORKERS` (`80`), `TCP_WORKERS` (`128`), `CHECK_INTERVAL` (`30m`).
- `GITHUB_REPO` (`Genry72/freevless`), `GITHUB_BRANCH` (`master`), `GITHUB_TOKEN` — только на VPS.
- `VPS_OUT_PATH` (`vps.txt`), `MOBILE_OUT_PATH` (`mobile.txt`), `LEGACY_LIST_PATH` (`list.txt`).
- `MOBILE_RESULTS_FILE` (`/state/mobile_results.json`), `MOBILE_RESULTS_MAX_AGE` (`2h`).
- `MOBILE_ASNS`, `EGRESS_INFO_URL`, `FOREIGN_BEACONS`, `RU_BEACONS`, `PREFLIGHT_TIMEOUT`.
- `MOBILE_RESULTS_OUT`, `MOBILE_UPLOAD_DEST`, `MOBILE_UPLOAD_KEY`, `SSH_KNOWN_HOSTS`.

## Сборка и деплой VPS

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o freevless .
# в каталоге приложения: .env с GITHUB_TOKEN, каталог state/ рядом
docker build -t freevless:latest .
docker compose up -d
```

В `docker-compose.yaml` каталог `${STATE_DIR:-./state}` монтируется в `/state:ro`, внешний бинарник xray — из `${XRAY_PATH:-./xray}`.

Для приёма мобильного результата на VPS создаётся `/usr/local/bin/freevless-receive-mobile` (валидирует JSON и атомарно пишет `${STATE_DIR:-./state}/mobile_results.json`); публичный ключ мобильного хоста добавляется в `authorized_keys` с `restrict,command="/usr/local/bin/freevless-receive-mobile"`.

## Отдельный контейнер на мобильном хосте

Каталог приложения содержит `freevless`, `xray`, `Dockerfile.mobile`, `docker-compose.mobile.yaml`, `.env.mobile`, `vps_key`, `state/`.

```bash
docker build -f Dockerfile.mobile -t freevless-mobile:latest .
docker compose -f docker-compose.mobile.yaml up -d
```

Контейнер работает со своим xray и бинарником независимо от других контейнеров. При белых списках или VPN-egress цикл пропускается, `mobile.txt` остаётся последним нормальным.

## Проверка перед публикацией

```bash
go test ./...
```
