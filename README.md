# gigachat-proxy

Лёгкий OpenAI-совместимый прокси к GigaChat от Сбера. Только стандартная библиотека Python, без зависимостей, ~25 МБ RAM.
Сделан для [nanobot](https://github.com/HKUDS/nanobot) на Raspberry Pi 3B, но подойдёт любому клиенту, который умеет
OpenAI `/v1/chat/completions` (со стримом и вызовом инструментов).

## Как это стыкуется
В nanobot 0.4.2 провайдера GigaChat нет. Зато любой лишний ключ в `providers`
с `apiBase` становится OpenAI-совместимым провайдером. Напрямую в GigaChat так не
пойти: ему нужен access-токен, который живёт 30 минут, и OpenAI-формат он понимает
лишь частично (инструменты называются functions, один вызов за ход, другой формат ответа).

Поэтому рядом крутится маленький прокси `gigachat_proxy.py` (только stdlib, ~25 МБ RAM,
по образцу сервера GigaAM). Он слушает `127.0.0.1:8772` и:
- меняет ключ авторизации на токен и обновляет его заранее;
- переводит tools ↔ functions, упрощает схемы инструментов (anyOf и списки типов GigaChat-2 не принимает);
- раскладывает параллельные вызовы инструментов в цепочку (GigaChat v1 умеет один за ход);
- переименовывает инструмент `web_search` (у GigaChat есть встроенный с тем же именем);
- стримит ответ в формате OpenAI;
- пускает к GigaChat один запрос за раз, остальные ждут до 80 с;
- доверяет сертификату Минцифры (`russian_trusted_root_ca.pem` рядом), проверку TLS не отключает.

```
nanobot ──OpenAI──▶ gigachat_proxy :8772 ──токен + GigaChat API──▶ api.giga.chat
```
Код nanobot не трогаем, `uv tool upgrade nanobot-ai` ничего не сломает.

Официальный прокси Сбера gpt2giga делает то же, но тянет FastAPI, openai, anthropic,
google-genai и съел бы 100–200 МБ. На Pi 3B с 280 МБ свободной памяти это лишнее.

## Что важно знать заранее
- **Один поток.** Физлицу GigaChat даёт один одновременный запрос. Субагенты будут ждать друг друга.
- **Freemium на 12 месяцев:** Lite (`GigaChat-2`) 250 млн токенов, Pro (`GigaChat-2-Pro`)
  40 млн, Max (`GigaChat-2-Max`) 25 млн, `GigaChat-3-Ultra` 50 млн. Контекст 128K.
  Новые пакеты с 1.11.2026 не продаются, работает то, что уже начислено.
- **Картинки** не передаются, вместо них модель видит пометку.
- Проверено с nanobot 0.4.2 и `GigaChat-2-Max` на настоящем API (Telegram и WebUI, вызовы инструментов),
  а также на макете через официальный OpenAI SDK. Цифры по пакетам токенов актуальны на декабрь 2026.
- Защита от зацикливания: три одинаковых вызова функции подряд, и прокси переспрашивает модель без функций
  (`GIGACHAT_LOOP_LIMIT` в env).
- Пустой обрезанный ответ: иногда GigaChat тратит весь `max_tokens` и не выдаёт ни текста, ни вызова
  функции. Прокси отвечает на это ошибкой 502 `server_error`, а не пустым 200, чтобы nanobot ушёл
  в `fallbackModels`. Поэтому заголовки стрима отправляются только с первым непустым куском.

## Установка

1. Ключ. developers.sber.ru → Studio → проект GigaChat API → «Настройки API» →
   «Получить ключ» → скопировать **Ключ авторизации** (длинная base64-строка).
   Scope для физлица `GIGACHAT_API_PERS`.

2. Файлы:
   ```bash
   git clone https://github.com/last-dinosaur/gigachat-proxy.git ~/gigachat
   mkdir -p ~/.config/gigachat
   openssl x509 -in ~/gigachat/russian_trusted_root_ca.pem -noout -fingerprint -sha256
   ```
   Отпечаток должен быть `D2:6D:2D:02:31:B7:C3:9F:92:CC:73:85:12:BA:54:10:35:19:E4:40:5D:68:B5:BD:70:3E:97:88:CA:8E:CF:31`.
   Это корневой сертификат Минцифры (Russian Trusted Root CA, тот же раздаёт gu-st.ru).

3. Ключ в env (шаблон `env.example`):
   ```bash
   cp ~/gigachat/env.example ~/.config/gigachat/env
   nano ~/.config/gigachat/env        # вписать GIGACHAT_CREDENTIALS
   chmod 600 ~/.config/gigachat/env
   ```

4. Юнит:
   ```bash
   cp ~/gigachat/gigachat-proxy.service ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now gigachat-proxy
   journalctl --user-unit gigachat-proxy -n 20 -o cat
   ```

5. Проверка (первые две команды токенов генерации не тратят):
   ```bash
   curl -s http://127.0.0.1:8772/health
   curl -s http://127.0.0.1:8772/v1/models | python3 -m json.tool | grep '"id"'
   curl -s http://127.0.0.1:8772/v1/chat/completions -H 'Content-Type: application/json' \
     -d '{"model":"GigaChat-2-Max","messages":[{"role":"user","content":"Столица Франции?"}]}' \
     | python3 -m json.tool | grep content
   ```
   Вторая показывает модели, доступные твоему ключу. Если в ней нет `GigaChat-2-Max`,
   возьми имя из списка и подставь ниже.

## Подключение к nanobot

Сначала сделай копию конфига: `cp ~/.nanobot/config.json ~/.nanobot/config.json.bak`.

В `providers` добавить:
```json
"gigachat": {
  "apiKey": "local",
  "apiBase": "http://127.0.0.1:8772/v1",
  "api": { "supportedApis": ["chat_completions"], "preferredApi": "chat_completions" }
}
```
`apiKey` любой непустой: прокси слушает только localhost, настоящий ключ лежит у него.
`api` нужен, чтобы nanobot не пробовал Responses API.

В корень конфига (рядом с `agents`) добавить пресет:
```json
"modelPresets": {
  "giga": {
    "model": "GigaChat-2-Max",
    "provider": "gigachat",
    "supportsImages": false,
    "contextWindowTokens": 128000,
    "maxTokens": 4096,
    "temperature": 0.3
  }
}
```
Если `modelPresets` уже есть, добавь `"giga": {...}` внутрь. Можно завести и второй,
например `"giga-ultra"` с `"model": "GigaChat-3-Ultra"`.

Проверить JSON и перезапустить:
```bash
python3 -m json.tool ~/.nanobot/config.json > /dev/null && systemctl --user restart nanobot
```

В Telegram:
- `/model giga` — переключить этот чат на GigaChat; `/model` — что сейчас; `/model default` — назад на основную модель.
- Проверка инструментов: «найди в интернете погоду в Москве на завтра». Если бот искал
  и ответил, вызов функций работает. Параллельно смотри `journalctl --user-unit gigachat-proxy -f -o cat`:
  на каждый запрос там строка с моделью, числом сообщений, функций, временем и токенами.

### Как запасную модель (по желанию)
В `agents.defaults`:
```json
"fallbackModels": ["giga"]
```
При сбое основной модели бот уйдёт в GigaChat.

## Обслуживание
- Проверка живости без трат токенов: `curl -s http://127.0.0.1:8772/v1/models` (проверяет и прокси, и ключ).
- `curl -s http://127.0.0.1:8772/health` отдаёт `"busy": true`, пока идёт генерация. В это время
  `/v1/models` может получить от GigaChat 429: поток один. Это не квота, мониторинг должен это учитывать.
- Сменить ключ: `~/.config/gigachat/env` → `systemctl --user restart gigachat-proxy`. Nanobot не трогать.
- Логи: `journalctl --user-unit gigachat-proxy -n 50 -o cat`. Тексты переписки не пишутся.

## Если не работает
| Симптом | Что делать |
|---|---|
| `/v1/models` → 401 с «OAuth» | ключ авторизации не тот или scope не `GIGACHAT_API_PERS`. Вставлять именно «Ключ авторизации», без `Basic ` |
| 402 | кончился пакет токенов этой модели. Возьми другую (Lite/Pro/Ultra) |
| `/v1/models` → 429 Too Many Requests | идёт генерация, а поток один (см. `"busy"` в `/health`). Не квота, повтори позже |
| 502 «empty response truncated by max_tokens» | модель упёрлась в лимит и ничего не выдала. nanobot перейдёт на запасную модель, если она задана |
| 429 «занят другим запросом» | второй запрос ждал дольше 80 с. Нормально при субагентах, nanobot повторит |
| 422 / 400 про functions или schema | GigaChat не принял описание какого-то инструмента. Включи `GIGACHAT_LOG_BODY=1` в env, рестарт прокси, повтори и открой issue с куском журнала (без ключей) |
| `CERTIFICATE_VERIFY_FAILED` | нет или не тот `russian_trusted_root_ca.pem` рядом с `gigachat_proxy.py` |
| бот пишет «сейчас поищу», но ничего не делает | модель не вызвала функцию. Попробуй `GigaChat-2-Max` или `GigaChat-3-Ultra`, Lite с инструментами слабее |

## Лицензия
MIT, см. `LICENSE`. `russian_trusted_root_ca.pem` — публичный корневой сертификат Минцифры, лежит здесь для удобства.
