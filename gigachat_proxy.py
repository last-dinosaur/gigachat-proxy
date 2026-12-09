#!/usr/bin/env python3
"""Лёгкий OpenAI-совместимый прокси к GigaChat для nanobot. Только stdlib.

nanobot ──OpenAI /v1/chat/completions──▶ 127.0.0.1:8772 ──▶ api.giga.chat

Что делает:
  * меняет ключ авторизации на access-токен (живёт 30 мин) и обновляет его заранее;
  * переводит OpenAI tools/tool_calls в GigaChat functions/function_call и обратно;
  * стримит ответ в формате OpenAI (SSE), nanobot всегда просит stream;
  * держит один запрос к GigaChat за раз (у физлиц один поток), остальные ждут;
  * доверяет «Russian Trusted Root CA» (файл рядом со скриптом), проверку TLS не отключает.

Эндпоинты: POST /v1/chat/completions, GET /v1/models, GET /health.
Настройки через переменные окружения, см. env.example.
"""
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
import traceback
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
CREDENTIALS = os.environ.get("GIGACHAT_CREDENTIALS", "").strip()
SCOPE = os.environ.get("GIGACHAT_SCOPE", "GIGACHAT_API_PERS")
BASE_URL = os.environ.get("GIGACHAT_BASE_URL", "https://api.giga.chat/v1").rstrip("/")
AUTH_URL = os.environ.get("GIGACHAT_AUTH_URL", "https://ngw.devices.sberbank.ru:9443/api/v2/oauth")
CA_FILE = os.path.expanduser(os.environ.get("GIGACHAT_CA_FILE", str(HERE / "russian_trusted_root_ca.pem")))
DEFAULT_MODEL = os.environ.get("GIGACHAT_MODEL", "GigaChat-2-Max")
HOST = os.environ.get("GIGACHAT_PROXY_HOST", "127.0.0.1")
PORT = int(os.environ.get("GIGACHAT_PROXY_PORT", "8772"))
TIMEOUT = float(os.environ.get("GIGACHAT_TIMEOUT", "120"))   # ожидание данных от GigaChat
MAX_WAIT = float(os.environ.get("GIGACHAT_MAX_WAIT", "80"))  # очередь; у nanobot таймаут 90 с
LOG_BODY = os.environ.get("GIGACHAT_LOG_BODY", "0") == "1"   # писать в журнал запрос целиком

# У GigaChat есть встроенная функция web_search, своё имя с ним конфликтует
RENAME_OUT = {"web_search": "user_web_search"}
RENAME_IN = {v: k for k, v in RENAME_OUT.items()}
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

SLOT = threading.Semaphore(1)


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# ---------- TLS и токен ----------

def make_ssl_context():
    ctx = ssl.create_default_context()
    if os.path.exists(CA_FILE):
        ctx.load_verify_locations(CA_FILE)
    else:
        log(f"ВНИМАНИЕ: нет файла сертификата {CA_FILE}, вход в GigaChat может не пройти")
    return ctx


SSL_CTX = make_ssl_context()


class UpstreamError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body[:300]}")
        self.status, self.body = status, body


def connect(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme == "http":  # только для локальных тестов
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=TIMEOUT)
    else:
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=SSL_CTX, timeout=TIMEOUT)
    path = u.path + (f"?{u.query}" if u.query else "")
    return conn, path


class Token:
    def __init__(self):
        self.lock = threading.Lock()
        self.value, self.expires = None, 0.0

    def get(self, force=False):
        with self.lock:
            if force or not self.value or time.time() > self.expires - 120:
                self._refresh()
            return self.value

    def _refresh(self):
        if not CREDENTIALS:
            raise UpstreamError(401, "GIGACHAT_CREDENTIALS не задан")
        conn, path = connect(AUTH_URL)
        try:
            conn.request("POST", path, body=urllib.parse.urlencode({"scope": SCOPE}), headers={
                "Authorization": f"Basic {CREDENTIALS}",
                "RqUID": str(uuid.uuid4()),
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            })
            r = conn.getresponse()
            body = r.read().decode("utf-8", "replace")
        finally:
            conn.close()
        if r.status != 200:
            raise UpstreamError(r.status, "OAuth: " + body)
        d = json.loads(body)
        self.value = d["access_token"]
        exp = d.get("expires_at") or 0
        self.expires = exp / 1000 if exp > 1e11 else (exp or time.time() + 1800)
        log("Токен GigaChat обновлён")


TOKEN = Token()


def upstream(method, path, payload=None, stream=False):
    """Запрос к GigaChat. Возвращает (conn, response). При 401 один раз обновляет токен."""
    for attempt in (1, 2):
        conn, base_path = connect(BASE_URL + path)
        headers = {"Authorization": f"Bearer {TOKEN.get(force=attempt == 2)}",
                   "Accept": "text/event-stream" if stream else "application/json"}
        data = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode()
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, base_path, body=data, headers=headers)
            r = conn.getresponse()
        except Exception:
            conn.close()
            if attempt == 2:
                raise
            time.sleep(2)
            continue
        if r.status == 401 and attempt == 1:
            r.read()
            conn.close()
            continue
        if r.status != 200:
            body = r.read().decode("utf-8", "replace")
            conn.close()
            raise UpstreamError(r.status, body)
        return conn, r
    raise UpstreamError(502, "не удалось связаться с GigaChat")


# ---------- OpenAI → GigaChat ----------

def text_of(content):
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for part in content:
            if isinstance(part, str):
                out.append(part)
            elif isinstance(part, dict):
                if part.get("type") in ("text", "input_text", "output_text"):
                    out.append(part.get("text") or "")
                elif part.get("type") in ("image_url", "input_image", "image"):
                    out.append("[изображение не передано: GigaChat-прокси без картинок]")
        return "\n".join(x for x in out if x)
    return str(content)


def json_object_str(value):
    """GigaChat требует, чтобы результат функции был JSON-объектом."""
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    s = text_of(value).strip()
    if not s:
        return "{}"
    try:
        parsed = json.loads(s)
        if isinstance(parsed, dict):
            return json.dumps(parsed, ensure_ascii=False)
        return json.dumps({"result": parsed}, ensure_ascii=False)
    except ValueError:
        return json.dumps({"result": s}, ensure_ascii=False)


def parse_args(raw):
    if isinstance(raw, dict):
        return raw
    try:
        v = json.loads(raw or "{}")
        return v if isinstance(v, dict) else {"value": v}
    except ValueError:
        return {"raw": raw}


JSON_TYPES = ("string", "number", "integer", "boolean", "array", "object")


def simplify_schema(schema):
    """GigaChat понимает подмножество JSON Schema: у каждого поля должен быть один
    из базовых типов. Убираем anyOf/oneOf/allOf/$ref/const и списки типов,
    поле без типа (любое значение) делаем строкой, массиву без items даём строки."""
    if not isinstance(schema, dict):
        return {"type": "string"}
    s = dict(schema)
    for key in ("anyOf", "oneOf", "allOf"):
        variants = s.pop(key, None)
        if isinstance(variants, list):
            branches = [v for v in variants if isinstance(v, dict) and v.get("type") != "null"]
            if branches:
                s = {**branches[0], **s}
    if "const" in s:
        s.setdefault("enum", [s.pop("const")])
    for key in ("$schema", "$id", "$ref", "$defs", "definitions", "additionalProperties",
                "strict", "examples", "title", "not", "if", "then", "else",
                "patternProperties", "dependentSchemas", "prefixItems"):
        s.pop(key, None)
    t = s.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x in JSON_TYPES), None)
    if t not in JSON_TYPES:
        if isinstance(s.get("properties"), dict):
            t = "object"
        elif "items" in s:
            t = "array"
        elif isinstance(s.get("enum"), list) and s["enum"]:
            v = s["enum"][0]
            t = ("boolean" if isinstance(v, bool) else "integer" if isinstance(v, int)
                 else "number" if isinstance(v, float) else "string")
        else:
            t = "string"
    s["type"] = t
    if t == "string" and isinstance(s.get("enum"), list):
        s["enum"] = [str(v) for v in s["enum"] if v is not None]
    if t == "object":
        props = s.get("properties") if isinstance(s.get("properties"), dict) else {}
        s["properties"] = {k: simplify_schema(v) for k, v in props.items()}
        if isinstance(s.get("required"), list):
            s["required"] = [r for r in s["required"] if r in s["properties"]]
    else:
        s.pop("properties", None)
        s.pop("required", None)
    if t == "array":
        s["items"] = simplify_schema(s.get("items") if isinstance(s.get("items"), dict) else {})
    else:
        s.pop("items", None)
    return s


def convert_tools(tools):
    out = []
    for t in tools or []:
        fn = t.get("function") if isinstance(t, dict) else None
        if not isinstance(fn, dict) or not fn.get("name"):
            continue
        params = simplify_schema(fn.get("parameters") or {"type": "object", "properties": {}})
        out.append({
            "name": RENAME_OUT.get(fn["name"], fn["name"]),
            "description": (fn.get("description") or fn["name"])[:1024],
            "parameters": params,
        })
    return out


def convert_messages(messages):
    out = []
    system_parts = []
    pending = {}  # tool_call_id → имя функции
    i = 0
    while i < len(messages):
        m = messages[i]
        role = m.get("role", "user")
        if role in ("system", "developer"):
            if not out:
                system_parts.append(text_of(m.get("content")))
            else:
                out.append({"role": "user", "content": text_of(m.get("content"))})
            i += 1
            continue
        if role == "assistant" and m.get("tool_calls"):
            calls = [c for c in m["tool_calls"] if isinstance(c, dict) and c.get("function")]
            # результаты, которые идут следом
            results, j = {}, i + 1
            while j < len(messages) and messages[j].get("role") == "tool":
                results[messages[j].get("tool_call_id")] = messages[j]
                j += 1
            text = text_of(m.get("content"))
            # GigaChat v1 знает один вызов за ход: раскладываем параллельные вызовы в цепочку
            for n, c in enumerate(calls):
                name = c["function"].get("name", "")
                msg = {"role": "assistant", "content": text if n == 0 else "",
                       "function_call": {"name": RENAME_OUT.get(name, name),
                                         "arguments": parse_args(c["function"].get("arguments"))}}
                cid = c.get("id") or ""
                if UUID_RE.match(cid):
                    msg["functions_state_id"] = cid
                out.append(msg)
                res = results.pop(cid, None)
                if res is None and len(calls) == 1 and len(results) == 1:
                    res = results.popitem()[1]
                out.append({"role": "function", "name": RENAME_OUT.get(name, name),
                            "content": json_object_str(res.get("content") if res else
                                                       {"result": "нет результата"})})
            i = j
            continue
        if role == "tool":  # результат без вызова перед ним
            out.append({"role": "user", "content": "Результат инструмента: " + text_of(m.get("content"))})
            i += 1
            continue
        if role not in ("user", "assistant"):
            role = "user"
        out.append({"role": role, "content": text_of(m.get("content"))})
        i += 1

    # склеиваем подряд идущие текстовые сообщения одной роли
    merged = []
    for m in out:
        if (merged and m["role"] in ("user", "assistant") and merged[-1]["role"] == m["role"]
                and "function_call" not in m and "function_call" not in merged[-1]):
            merged[-1]["content"] = (merged[-1]["content"] + "\n\n" + m["content"]).strip()
        else:
            merged.append(m)
    if system_parts:
        merged.insert(0, {"role": "system", "content": "\n\n".join(p for p in system_parts if p)})
    return merged


LOOP_LIMIT = int(os.environ.get("GIGACHAT_LOOP_LIMIT", "3"))


def repeated_calls(messages):
    """Сколько последних вызовов функций подряд одинаковы (имя + аргументы)."""
    # считаем только хвост текущего хода: после последнего сообщения пользователя
    last_user = max((i for i, m in enumerate(messages) if m["role"] == "user"), default=-1)
    calls = [json.dumps(m["function_call"], sort_keys=True, ensure_ascii=False)
             for m in messages[last_user + 1:] if m.get("function_call")]
    n = 0
    for c in reversed(calls):
        if calls and c == calls[-1]:
            n += 1
        else:
            break
    return n


def convert_request(req):
    payload = {
        "model": req.get("model") or DEFAULT_MODEL,
        "messages": convert_messages(req.get("messages") or []),
        "stream": bool(req.get("stream")),
    }
    t = req.get("temperature")
    if isinstance(t, (int, float)) and t > 0:
        payload["temperature"] = t
    if isinstance(req.get("top_p"), (int, float)):
        payload["top_p"] = req["top_p"]
    mt = req.get("max_tokens") or req.get("max_completion_tokens")
    if isinstance(mt, int) and mt > 0:
        payload["max_tokens"] = mt
    functions = convert_tools(req.get("tools"))
    tc = req.get("tool_choice")
    repeats = repeated_calls(payload["messages"])
    if functions and repeats >= LOOP_LIMIT:
        # модель раз за разом зовёт одно и то же: забираем функции, пусть ответит по результатам
        log(f"цикл: {repeats} одинаковых вызова подряд, этот запрос без функций")
        functions = []
    if functions and tc != "none":
        payload["functions"] = functions
        if isinstance(tc, dict) and (tc.get("function") or {}).get("name"):
            n = tc["function"]["name"]
            payload["function_call"] = {"name": RENAME_OUT.get(n, n)}
        else:
            payload["function_call"] = "auto"
    return payload


# ---------- GigaChat → OpenAI ----------

FINISH = {"stop": "stop", "length": "length", "function_call": "tool_calls",
          "blacklist": "content_filter", "error": "stop"}


def tool_call_from(fc, state_id):
    name = fc.get("name", "")
    args = fc.get("arguments", {})
    return {"id": state_id or f"call_{uuid.uuid4().hex[:24]}", "type": "function",
            "function": {"name": RENAME_IN.get(name, name),
                         "arguments": args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)}}


def convert_response(d, model):
    choices = []
    for c in d.get("choices") or []:
        msg = c.get("message") or {}
        out = {"role": "assistant", "content": msg.get("content") or ""}
        finish = FINISH.get(c.get("finish_reason"), c.get("finish_reason") or "stop")
        if msg.get("function_call"):
            out["tool_calls"] = [tool_call_from(msg["function_call"], msg.get("functions_state_id"))]
            out["content"] = out["content"] or None
            finish = "tool_calls"
        choices.append({"index": c.get("index", 0), "message": out, "finish_reason": finish})
    return {"id": f"chatcmpl-{uuid.uuid4().hex}", "object": "chat.completion",
            "created": d.get("created") or int(time.time()), "model": d.get("model") or model,
            "choices": choices, "usage": d.get("usage") or {}}


# ---------- HTTP ----------

class Handler(BaseHTTPRequestHandler):
    server_version = "gigachat-proxy/1"

    def log_message(self, fmt, *args):  # без шума access-лога
        pass

    def send_json(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_error_json(self, code, message):
        kind = {401: "authentication_error", 402: "insufficient_quota", 429: "rate_limit_exceeded",
                502: "server_error"}
        self.send_json(code, {"error": {"message": message, "type": kind.get(code, "api_error"),
                                        "code": code}})

    def do_GET(self):
        path = self.path.split("?")[0].rstrip("/")
        if path == "/health":
            busy = not SLOT.acquire(blocking=False)
            if not busy:
                SLOT.release()
            return self.send_json(200, {"ok": True, "busy": busy, "token_until": int(TOKEN.expires)})
        if path in ("/v1/models", "/models"):
            try:
                conn, r = upstream("GET", "/models")
                body = json.loads(r.read())
                conn.close()
                return self.send_json(200, body)
            except UpstreamError as e:
                log(f"models: {e}")
                return self.send_error_json(e.status, f"GigaChat: {e.body[:500]}")
            except Exception as e:
                log(f"models: {type(e).__name__}: {e}")
                return self.send_error_json(502, f"GigaChat недоступен: {e}")
        self.send_error_json(404, "not found")

    def do_POST(self):
        path = self.path.split("?")[0].rstrip("/")
        if path not in ("/v1/chat/completions", "/chat/completions"):
            return self.send_error_json(404, "only /v1/chat/completions")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            payload = convert_request(req)
        except Exception as e:
            return self.send_error_json(400, f"bad request: {e}")
        want_stream = payload["stream"]
        include_usage = bool((req.get("stream_options") or {}).get("include_usage"))
        model = payload["model"]
        if LOG_BODY:
            log("→ " + json.dumps(payload, ensure_ascii=False)[:20000])
        t0 = time.time()
        if not SLOT.acquire(timeout=MAX_WAIT):
            log("очередь: не дождались свободного потока")
            return self.send_error_json(429, "GigaChat занят другим запросом (один поток), попробуй позже")
        try:
            try:
                conn, r = upstream("POST", "/chat/completions", payload, stream=want_stream)
            except UpstreamError as e:
                log(f"{model}: ошибка {e.status}: {e.body[:500]}")
                return self.send_error_json(e.status if 400 <= e.status < 600 else 502,
                                            f"GigaChat: {e.body[:500]}")
            except Exception as e:
                log(f"{model}: нет связи: {type(e).__name__}: {e}")
                return self.send_error_json(502, f"GigaChat недоступен: {e}")
            try:
                if want_stream:
                    usage = self.relay_stream(r, model, include_usage)
                else:
                    d = json.loads(r.read())
                    resp = convert_response(d, model)
                    usage = resp.get("usage")
                    ch = (resp.get("choices") or [{}])[0]
                    m = ch.get("message") or {}
                    if (ch.get("finish_reason") == "length" and not m.get("tool_calls")
                            and not (m.get("content") or "").strip()):
                        log(f"{model}: пустой ответ, обрезан по лимиту токенов → 502 для fallback")
                        self.send_error_json(502, "GigaChat: server_error: empty response truncated by max_tokens")
                    else:
                        self.send_json(200, resp)
            finally:
                conn.close()
            log(f"{model}: {len(payload['messages'])} сообщ., {len(payload.get('functions', []))} функц., "
                f"{time.time() - t0:.1f} с, токены {usage or '-'}")
        except (BrokenPipeError, ConnectionResetError):
            log(f"{model}: клиент отключился")
        except Exception as e:
            log(f"{model}: сбой прокси: {type(e).__name__}: {e}\n{traceback.format_exc()}")
        finally:
            SLOT.release()

    def relay_stream(self, r, model, include_usage):
        # Заголовки 200 OK шлём только когда пришёл осмысленный кусок (текст не из одних
        # пробелов или вызов функции). Если GigaChat упёрся в лимит токенов и не выдал
        # ничего полезного, отвечаем ошибкой 502 — тогда nanobot переключится на запасную модель.
        cid, created = f"chatcmpl-{uuid.uuid4().hex}", int(time.time())
        started = False
        pending = []

        def emit(choices, usage=None):
            obj = {"id": cid, "object": "chat.completion.chunk", "created": created,
                   "model": model, "choices": choices}
            if usage is not None:
                obj["usage"] = usage
            self.wfile.write(b"data: " + json.dumps(obj, ensure_ascii=False).encode() + b"\n\n")
            self.wfile.flush()

        def start():
            nonlocal started
            if started:
                return
            started = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            emit([{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}])
            for text in pending:
                emit([{"index": 0, "delta": {"content": text}, "finish_reason": None}])
            pending.clear()

        fc_name, fc_args, fc_obj, state_id = "", "", None, None
        finish, usage = None, None
        while True:
            line = r.readline()
            if not line:
                break
            line = line.strip()
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if data == b"[DONE]":
                break
            try:
                d = json.loads(data)
            except ValueError:
                continue
            if d.get("usage"):
                usage = d["usage"]
            for c in d.get("choices") or []:
                delta = c.get("delta") or {}
                if delta.get("functions_state_id"):
                    state_id = delta["functions_state_id"]
                fc = delta.get("function_call")
                if fc:
                    fc_name = fc.get("name") or fc_name
                    a = fc.get("arguments")
                    if isinstance(a, dict):
                        fc_obj = a
                    elif isinstance(a, str):
                        fc_args += a
                elif delta.get("content"):
                    if started:
                        emit([{"index": 0, "delta": {"content": delta["content"]}, "finish_reason": None}])
                    else:
                        pending.append(delta["content"])
                        if delta["content"].strip():
                            start()
                if c.get("finish_reason"):
                    finish = c["finish_reason"]
        if not started and not fc_name and finish == "length":
            log(f"{model}: пустой ответ, обрезан по лимиту токенов (usage {usage}) → 502 для fallback")
            self.send_error_json(502, "GigaChat: server_error: empty response truncated by max_tokens")
            return usage
        start()
        if fc_name:
            call = tool_call_from({"name": fc_name, "arguments": fc_obj if fc_obj is not None
                                   else (fc_args or "{}")}, state_id)
            call["index"] = 0
            emit([{"index": 0, "delta": {"tool_calls": [call]}, "finish_reason": None}])
            finish = "tool_calls"
        emit([{"index": 0, "delta": {}, "finish_reason": FINISH.get(finish, finish or "stop")}])
        if include_usage and usage:
            emit([], usage)
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()
        return usage


def main():
    if not CREDENTIALS:
        log("Не задан GIGACHAT_CREDENTIALS (ключ авторизации). Смотри env.example")
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    srv.daemon_threads = True
    log(f"gigachat-proxy слушает http://{HOST}:{PORT}, GigaChat {BASE_URL}, модель по умолчанию {DEFAULT_MODEL}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
