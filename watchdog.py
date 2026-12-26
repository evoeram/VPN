#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vphub-watchdog: локальный "клон" подписки с фиксированным HWID.

Что делает:
  1. Периодически забирает сабку vphub с фиксированным заголовком X-HWID
     (для панели это выглядит как ОДНО устройство).
  2. Вытаскивает реальные vless:// ноды (заглушки отбрасывает).
  3. Следит за ротацией нод (hash списка), пишет лог и state.json.
  4. Публикует актуальный список в ПРИВАТНУЮ GitHub-репку (Contents API,
     без git-клона). Клиенты подписываются на raw-ссылки:
        nodes.txt   - plain text список vless:// URI
        nodes.b64   - то же в base64 (для клиентов, ждущих base64)
        xray.json   - оригинальный Xray-JSON (с правилами роутинга)
  5. Если панель внезапно отдала заглушку/ошибку - НЕ публикует ничего,
     в репке остаётся последний рабочий список (клиенты не ломаются).
  6. Публикация в репку происходит ТОЛЬКО при ротации нод (или первом
     запуске), а не каждый цикл. Если публикация не удалась - повтор
     на следующем цикле.

Ссылки для клиентов (видны в логе при старте):
  https://<token>@raw.githubusercontent.com/<owner>/<repo>/<branch>/nodes.txt

Запуск:  python watchdog.py            (читает/создаёт config.json)
Остановка: Ctrl+C
"""

import base64
import collections
import hashlib
import json
import logging
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "config.json"
STATE_PATH = ROOT / "state.json"
RAW_PATH = ROOT / "last_raw.json"
LOG_PATH = ROOT / "watchdog.log"
HISTORY_PATH = ROOT / "history.json"
DASHBOARD_PATH = ROOT / "dashboard.html"
NAMES_PATH = ROOT / "names.json"
MAX_HISTORY = 300

DEFAULT_CONFIG = {
    # Основной и запасной адрес сабки (fallback подставляется автоматически,
    # если панель его отдаёт в заголовке fallback-url)
    "sub_urls": [
        "https://connect.vphub.me/sub/YOUR_SUB_TOKEN"
    ],
    # ФИКСИРОВАННЫЙ HWID. Один и тот же навсегда - это твой "одно устройство".
    # НЕ меняй его без необходимости: смена = новый слот в панели.
    "hwid": "WATCHDOG-VPHUB-01",
    "user_agent": "Happ/1.13.0 (Android)",
    "interval_sec": 1800,          # как часто проверять сабку (30 мин)
    "timeout_sec": 20,
    # Куда публикуется подписка. provider: "github" или "gitverse".
    # Токен: github - fine-grained PAT (Contents: Read and Write),
    #        gitverse - Настройки -> Управление токенами (чекбокс "Репозитории").
    "publish": {
        "provider": "gitverse",
        "owner": "",               # например "evoeram"
        "repo": "",                # например "VPN"  (создать заранее)
        "branch": "main",
        "token": "",
        "path_txt": "nodes.txt",
        "path_b64": "nodes.b64",
        "path_xray": "xray.json"
    }
}

STUB_ADDR = "0.0.0.0"

log = logging.getLogger("vphub-watchdog")


# ----------------------------------------------------------------------------
# Конфиг
# ----------------------------------------------------------------------------
def load_config() -> dict:
    if CONFIG_PATH.exists():
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        merged = {**DEFAULT_CONFIG, **cfg}
    else:
        merged = {**DEFAULT_CONFIG}
        CONFIG_PATH.write_text(json.dumps(merged, ensure_ascii=False, indent=2),
                               encoding="utf-8")
        log.info("Создан %s. Заполни секцию publish (provider/owner/repo/token).", CONFIG_PATH)
    # publish может быть одним таргетом (dict) или списком таргетов
    pub = merged.get("publish") or {}
    if isinstance(pub, dict):
        pub = {**DEFAULT_CONFIG["publish"], **pub}
        merged["publish"] = [pub]
    else:
        merged["publish"] = [{**DEFAULT_CONFIG["publish"], **p} for p in pub]
    return merged


# ----------------------------------------------------------------------------
# Парсинг сабки
# ----------------------------------------------------------------------------
def extract_vless_uris(items):
    """Из JSON-сабки (массив items в формате Happ/Xray) -> [(tag, uri)]."""
    uris = []
    for item in items if isinstance(items, list) else []:
        for o in item.get("outbounds") or []:
            if o.get("protocol") != "vless":
                continue
            vnext = (o.get("settings") or {}).get("vnext") or []
            if not vnext:
                continue
            s = vnext[0]
            if not s.get("address") or s["address"] == STUB_ADDR:
                continue  # заглушка
            users = s.get("users") or [{}]
            u = users[0] or {}
            st = o.get("streamSettings") or {}
            q = []
            q.append(("encryption", u.get("encryption", "none")))
            if u.get("flow"):
                q.append(("flow", u["flow"]))
            if st.get("security"):
                q.append(("security", st["security"]))
            real = st.get("realitySettings") or {}
            tls = st.get("tlsSettings") or {}
            sni = real.get("serverName") or tls.get("serverName")
            if sni:
                q.append(("sni", sni))
            fp = real.get("fingerprint") or tls.get("fingerprint")
            if fp:
                q.append(("fp", fp))
            if real.get("publicKey"):
                q.append(("pbk", real["publicKey"]))
            if real.get("shortId"):
                q.append(("sid", real["shortId"]))
            if st.get("network"):
                q.append(("type", st["network"]))
            ws = st.get("wsSettings") or {}
            if ws.get("path"):
                q.append(("path", ws["path"]))
            host = (ws.get("headers") or {}).get("Host")
            if host:
                q.append(("host", host))
            grpc = st.get("grpcSettings") or {}
            if grpc.get("serviceName"):
                q.append(("serviceName", grpc["serviceName"]))
            query = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in q)
            tag = o.get("tag") or "node"
            uris.append((tag, f"vless://{u.get('id')}@{s['address']}:{s['port']}?{query}#{tag}"))
    return uris


def normalize_uris(uris, labels=None):
    """Панель при каждом запросе случайно раздаёт теги-слоты (proxy, bs-type-1, ...)
    по фиксированному пулу серверов и добавляет дубли. Поэтому сравнивать нужно
    пул серверов, а не слоты: одна нода = один uuid@адрес:порт, без учёта тега,
    sni и прочих параметров слота. Имя ноды берётся из labels (кэш «адрес -> имя»),
    по умолчанию - сам адрес."""
    by_key = {}
    for tag, uri in uris:
        base = uri.split("#", 1)[0]      # без тега
        key = base.split("?", 1)[0]      # vless://uuid@адрес:порт
        cur = by_key.get(key)
        if cur is None or base < cur:    # детерминированный выбор параметров
            by_key[key] = base
    out = []
    for key, base in by_key.items():
        addr = key.split("@", 1)[1]
        tag = (labels or {}).get(addr, addr)
        out.append((addr, f"{base}#{tag}"))
    out.sort()
    return out


# ----------------------------------------------------------------------------
# Человеческие имена серверов (гео по IP, кэш в names.json)
# ----------------------------------------------------------------------------
def load_labels() -> dict:
    if NAMES_PATH.exists():
        try:
            return json.loads(NAMES_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_labels(labels: dict) -> None:
    NAMES_PATH.write_text(
        json.dumps(labels, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8")


def make_labels(addrs, cache: dict) -> dict:
    """addrs: набор 'адрес:порт'. Возвращает кэш 'адрес:порт -> имя'.
    Новым серверам даёт имя по гео (ip-api, один батч-запрос), кэшируется
    навсегда - имя сервера не меняется от фетча к фетчу. Если гео недоступно,
    имя = сам адрес (как раньше)."""
    result = dict(cache)
    unknown = sorted({a for a in addrs if a not in result})
    if not unknown:
        return result
    ips = [a.rsplit(":", 1)[0] for a in unknown]
    try:
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=status,countryCode,city",
            data=json.dumps(ips).encode(), method="POST",
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            info = json.loads(r.read().decode())
    except Exception as e:
        log.warning("Гео-имена недоступны (%s), новые ноды названы адресами", e)
        for a in unknown:
            result[a] = a
        return result

    # нумерация внутри одной локации: NL-Amsterdam-1, NL-Amsterdam-2, ...
    seq = collections.Counter()
    for name in result.values():
        m = re.match(r"^(.*)-(\d+)$", name)
        if m:
            seq[m.group(1)] = max(seq[m.group(1)], int(m.group(2)))
    for a, rec in zip(unknown, info):
        if isinstance(rec, dict) and rec.get("status") == "success":
            base = rec.get("countryCode") or "XX"
            if rec.get("city"):
                base = f"{base}-{rec['city']}"
        else:
            base = a.rsplit(":", 1)[0]
        seq[base] += 1
        result[a] = f"{base}-{seq[base]}"
    return result


# ----------------------------------------------------------------------------
# Хостинги репок: GitHub / GitVerse (Contents API)
# ----------------------------------------------------------------------------
PROVIDERS = {
    "github": {
        "api": "https://api.github.com/repos",
        "accept": "application/vnd.github+json",
        "raw": "https://{token}@raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}",
    },
    "gitverse": {
        "api": "https://api.gitverse.ru/repos",
        "accept": "application/vnd.gitverse.object+json;version=1",
        "raw": "https://{token}@gitverse.ru/{owner}/{repo}/raw/{branch}/{path}",
    },
}


class RepoPublisher:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        p = PROVIDERS[cfg.get("provider", "github")]
        self.api = f"{p['api']}/{cfg['owner']}/{cfg['repo']}/contents"
        self.accept = p["accept"]
        self.raw_tpl = p["raw"]

    def configured(self) -> bool:
        return all([self.cfg.get("owner"), self.cfg.get("repo"), self.cfg.get("token")])

    def raw_url(self, path: str) -> str:
        return self.raw_tpl.format(token=self.cfg["token"], owner=self.cfg["owner"],
                                   repo=self.cfg["repo"], branch=self.cfg["branch"], path=path)

    def _request(self, method: str, path_with_ref: str, payload: dict | None = None):
        url = f"{self.api}/{path_with_ref}"
        req = urllib.request.Request(
            url, method=method,
            headers={
                "Authorization": f"Bearer {self.cfg['token']}",
                "Accept": self.accept,
                "User-Agent": "vphub-watchdog",
                "Content-Type": "application/json",
            },
            data=json.dumps(payload).encode() if payload is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, (e.read().decode("utf-8", "replace")[:300])

    def put_file(self, path: str, text: str, message: str) -> bool:
        """Создаёт/обновляет файл в репке. True - был коммит, False - без изменений."""
        branch = self.cfg["branch"]
        status, data = self._request("GET", f"{path}?ref={branch}")
        sha = None
        if status == 200 and isinstance(data, dict) and data.get("type") != "dir":
            sha = data.get("sha")
            current = base64.b64decode(data.get("content") or "").decode("utf-8", "replace")
            if current == text:
                return False
        elif status == 200:
            # GitVerse на несуществующий файл отвечает 200 и пустым списком []
            pass
        elif status != 404:
            raise RuntimeError(f"GET {path}: HTTP {status}: {data}")

        payload = {
            "message": message,
            "content": base64.b64encode(text.encode()).decode(),
            "branch": branch,
        }
        if sha:
            payload["sha"] = sha
        status, data = self._request("PUT", path, payload)
        if status not in (200, 201):
            raise RuntimeError(f"PUT {path}: HTTP {status}: {data}")
        return True


# ----------------------------------------------------------------------------
# Журнал событий и визуальный дашборд
# ----------------------------------------------------------------------------
def load_history() -> list:
    try:
        data = json.loads(HISTORY_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def record_event(kind: str, **kw) -> dict:
    """Добавляет событие в history.json (последние MAX_HISTORY штук)."""
    hist = load_history()
    ev = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "kind": kind, **kw}
    hist.append(ev)
    try:
        HISTORY_PATH.write_text(json.dumps(hist[-MAX_HISTORY:], ensure_ascii=False, indent=1),
                                encoding="utf-8")
    except Exception:
        log.exception("Не удалось записать %s", HISTORY_PATH)
    return ev


_last_dash_ts = 0.0


def write_dashboard(state: dict):
    payload = json.dumps({
        "state": {**{k: state.get(k) for k in (
            "hash", "last_good_fetch", "last_attempt", "last_error",
            "last_source", "stub_mode", "changes", "last_change",
            "fetches_ok", "fetches_fail", "publishes_ok", "publishes_fail",
            "last_publish", "last_publish_error")},
            "uris_count": len(state.get("uris") or [])},
        "history": load_history()[-80:],
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
    }, ensure_ascii=False).replace("</", "<\\/")
    DASHBOARD_PATH.write_text(
        DASHBOARD_TMPL.replace("__DATA__", payload), encoding="utf-8")


def save_state(state: dict):
    """Пишет state.json. Дашборд перегенерируется только при новом событии
    или раз в 15 минут (чтобы не гонять ~10КБ записи на диск каждую минуту)."""
    global _last_dash_ts
    STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=2),
                          encoding="utf-8")
    now = time.time()
    try:
        hist_mtime = HISTORY_PATH.stat().st_mtime if HISTORY_PATH.exists() else 0
    except OSError:
        hist_mtime = 0
    if hist_mtime > _last_dash_ts or now - _last_dash_ts > 900:
        try:
            write_dashboard(state)
            _last_dash_ts = now
        except Exception:
            log.exception("Не удалось записать %s", DASHBOARD_PATH)


DASHBOARD_TMPL = """<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="30">
<title>watchdog — статус</title>
<style>
:root{--bg:#0f1420;--card:#1a2233;--fg:#e6ecf5;--mut:#8b98ad;--ok:#4ade80;--err:#f87171;--warn:#fbbf24}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 "Segoe UI",system-ui,sans-serif;padding:24px;max-width:900px}
h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mut);font-size:12px;margin-bottom:20px;word-break:break-all}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;font-weight:600;vertical-align:middle}
.b-ok{background:#143624;color:var(--ok)}.b-err{background:#3b1a1a;color:var(--err)}.b-warn{background:#3a2f10;color:var(--warn)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--card);border-radius:10px;padding:12px 14px}
.card .v{font-size:20px;font-weight:700}.card .l{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.5px}
.timeline{background:var(--card);border-radius:10px;padding:8px 0;margin-bottom:24px}
.ev{display:flex;gap:12px;padding:8px 16px;border-bottom:1px solid #232c40;align-items:baseline}.ev:last-child{border:0}
.t{color:var(--mut);white-space:nowrap;font-variant-numeric:tabular-nums;min-width:140px}
.i{width:20px;text-align:center}
.d{flex:1;word-break:break-word}.d small{color:var(--mut)}
.k-rotation{color:var(--warn)}.k-error,.k-publish_fail{color:var(--err)}.k-init,.k-publish{color:var(--ok)}
.empty{color:var(--mut);padding:16px;text-align:center}
h2{font-size:15px;margin:0 0 10px}
</style></head><body>
<h1>Watchdog подписки <span id="badge"></span></h1>
<div class="sub">обновлено: <span id="gen"></span> · страница перезагружается раз в 30с, данные пишутся при событиях (и раз в 15 мин) · источник: <span id="src"></span></div>
<div class="cards" id="cards"></div>
<h2>События</h2>
<div class="timeline" id="tl"></div>
<script>
const D = __DATA__;
const s = D.state || {};
const ok = !s.last_error && !s.stub_mode;
const badge = document.getElementById('badge');
badge.className = 'badge ' + (ok ? 'b-ok' : (s.stub_mode ? 'b-warn' : 'b-err'));
badge.textContent = ok ? 'работает' : (s.stub_mode ? 'заглушка от панели' : 'ошибка');
document.getElementById('gen').textContent = D.generated || '';
document.getElementById('src').textContent = s.last_source || '';
const cards = [
  ['Нод', s.uris_count || 0],
  ['Ротаций всего', s.changes || 0],
  ['Последняя ротация', s.last_change || '—'],
  ['Фетчи ок / ошибки', (s.fetches_ok || 0) + ' / ' + (s.fetches_fail || 0)],
  ['Публикации ок / ошибки', (s.publishes_ok || 0) + ' / ' + (s.publishes_fail || 0)],
  ['Последняя публикация', s.last_publish || '—'],
];
document.getElementById('cards').innerHTML = cards.map(c =>
  `<div class="card"><div class="v">${c[1]}</div><div class="l">${c[0]}</div></div>`).join('');
const ICO = {start:'🚀', init:'✅', rotation:'🔄', publish:'⬆️', publish_fail:'⚠️', error:'❌', stub:'🚧'};
const NAME = {start:'запуск watchdog', init:'первый успешный фетч', rotation:'ротация нод',
              publish:'публикация в репку', publish_fail:'ошибка публикации',
              error:'ошибка фетча', stub:'панель вернула заглушку'};
const evs = (D.history || []).slice().reverse();
document.getElementById('tl').innerHTML = evs.length ? evs.map(e => {
  let d = NAME[e.kind] || e.kind;
  if (e.kind === 'rotation') d += `: ${e.old} → ${e.new} нод`;
  if (e.kind === 'init') d += `: ${e.count} нод`;
  if (e.provider) d += ` [${e.provider}]`;
  if (e.files != null) d += `: файлов ${e.files}`;
  if (e.message) d += ` — ${e.message}`;
  if (e.error) d += ` — ${e.error}`;
  return `<div class="ev"><span class="t">${e.ts}</span><span class="i">${ICO[e.kind] || '•'}</span><span class="d k-${e.kind}">${d}</span></div>`;
}).join('') : '<div class="empty">пока событий нет</div>';
</script></body></html>"""


# ----------------------------------------------------------------------------
# Watchdog
# ----------------------------------------------------------------------------
class Watchdog:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.pubs = [RepoPublisher(p) for p in cfg["publish"] if p.get("owner")]
        self.pub = self.pubs[0] if self.pubs else None
        self.lock = threading.Lock()
        self.labels = load_labels()
        self.state = {
            "uris": [],              # [(tag, uri)] последний ХОРОШИЙ список
            "hash": "",
            "last_good_fetch": None,
            "last_attempt": None,
            "last_error": None,
            "last_source": None,
            "stub_mode": None,       # признак, что панель отдала заглушку
            "changes": 0,
            "last_change": None,
            "fetches_ok": 0,
            "fetches_fail": 0,
            "publishes_ok": 0,
            "publishes_fail": 0,
            "last_publish": None,
            "last_publish_error": None,
        }

    # ---- сеть ----
    def _fetch_one(self, url: str):
        req = urllib.request.Request(url, headers={
            "User-Agent": self.cfg["user_agent"],
            "X-HWID": self.cfg["hwid"],
            "Accept-Encoding": "identity",
            **self.cfg.get("extra_headers", {}),
        })
        with urllib.request.urlopen(req, timeout=self.cfg["timeout_sec"]) as r:
            body = r.read().decode("utf-8", "replace")
            return body, {k.lower(): v for k, v in r.headers.items()}

    def fetch(self):
        """Пробует все URL по очереди. Возвращает (items, headers, source) или raises."""
        urls = list(self.cfg["sub_urls"])
        errs = []
        for url in urls:
            try:
                body, hdrs = self._fetch_one(url)
                # панель может подсказать запасной домен
                fb = hdrs.get("fallback-url")
                if fb and fb not in urls:
                    urls.append(fb)
                items = json.loads(body)
                if not isinstance(items, list):
                    raise ValueError("unexpected sub format (not a JSON array)")
                return items, hdrs, url
            except Exception as e:
                errs.append(f"{url} -> {e}")
        raise RuntimeError("; ".join(errs))

    # ---- публикация ----
    def publish(self, uris, raw_items, now: str) -> bool:
        """Публикует файлы. True - хотя бы один таргет успешно обработан."""
        if not self.pubs:
            return True
        if not all(p.configured() for p in self.pubs):
            self.state["last_publish_error"] = "publish: не заполнены owner/repo/token у одного из таргетов"
            return False
        txt = "\n".join(u for _, u in uris) + "\n"
        b64 = base64.b64encode(txt.encode()).decode()
        xray = json.dumps(raw_items, ensure_ascii=False)
        errors = []
        try:
            any_ok = False
            for pub in self.pubs:
                files = [
                    (pub.cfg["path_txt"], txt, f"nodes update {now}"),
                    (pub.cfg["path_b64"], b64, f"nodes update {now}"),
                    (pub.cfg["path_xray"], xray, f"xray config update {now}"),
                ]
                committed = 0
                try:
                    for path, text, msg in files:
                        if pub.put_file(path, text, msg):
                            committed += 1
                            log.info("[%s] Опубликован %s (коммит)",
                                     pub.cfg["provider"], path)
                    any_ok = True
                    if committed:
                        record_event("publish", provider=pub.cfg["provider"], files=committed)
                    else:
                        log.info("[%s] без изменений, коммитов нет", pub.cfg["provider"])
                except Exception as e:
                    errors.append(f"{pub.cfg['provider']}: {e}")
                    log.error("[%s] Публикация не удалась: %s", pub.cfg["provider"], e)
                    record_event("publish_fail", provider=pub.cfg["provider"],
                                 error=str(e)[:200])

            with self.lock:
                if any_ok:
                    self.state["publishes_ok"] += 1
                    self.state["last_publish"] = now
                    self.state["last_publish_error"] = "; ".join(errors) or None
                else:
                    self.state["publishes_fail"] += 1
                    self.state["last_publish_error"] = "; ".join(errors)
        finally:
            with self.lock:
                save_state(self.state)
        return any_ok

    # ---- цикл ----
    def refresh_once(self):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        try:
            items, hdrs, source = self.fetch()
        except Exception as e:
            with self.lock:
                self.state["last_attempt"] = now
                self.state["last_error"] = str(e)
                self.state["fetches_fail"] += 1
            log.warning("Фетч не удался: %s", e)
            record_event("error", message=str(e)[:200])
            save_state(self.state)
            return

        raw_uris = extract_vless_uris(items)
        stub_mode = len(raw_uris) == 0
        if raw_uris:
            conn_keys = sorted({
                u.split("#", 1)[0].split("?", 1)[0].split("@", 1)[1]
                for _, u in raw_uris})          # 'адрес:порт'
            old_labels = dict(self.labels)
            self.labels = make_labels(conn_keys, self.labels)
            if self.labels != old_labels:
                save_labels(self.labels)
        uris = normalize_uris(raw_uris, self.labels)
        h = hashlib.sha256(
            "\n".join(u for _, u in uris).encode()
        ).hexdigest() if uris else ""

        changed = False
        prev_hash = self.state["hash"]
        prev_uris = list(self.state["uris"])

        with self.lock:
            self.state["last_attempt"] = now
            self.state["last_source"] = source
            self.state["stub_mode"] = stub_mode

            if stub_mode:
                # панель отдала заглушки (лимит/ошибка) - ничего не публикуем,
                # в репке остаётся последний рабочий список
                self.state["last_error"] = "панель вернула заглушку (0 реальных нод)"
                log.warning("Заглушка от панели (лимит устройств?), в репке остаётся "
                            "прошлый список (%d нод)", len(self.state["uris"]))
                record_event("stub")
                save_state(self.state)
                return

            self.state["last_error"] = None
            self.state["fetches_ok"] += 1

            if h != self.state["hash"]:
                if self.state["hash"]:  # это не первый удачный фетч
                    self.state["changes"] += 1
                    self.state["last_change"] = now
                    log.info("=== РОТАЦИЯ НОД ОБНАРУЖЕНА (%d -> %d нод) ===",
                             len(self.state["uris"]), len(uris))
                else:
                    log.info("Первый успешный фетч: %d нод", len(uris))
                self.state["uris"] = uris
                self.state["hash"] = h
                self.state["last_good_fetch"] = now
                (ROOT / "nodes.txt").write_text(
                    "\n".join(u for _, u in uris) + "\n", encoding="utf-8")
                changed = True
                if prev_hash:
                    record_event("rotation", old=len(prev_uris), new=len(uris))
                else:
                    record_event("init", count=len(uris))
            else:
                self.state["last_good_fetch"] = now
                log.info("ОК: %d нод, без изменений", len(uris))

            save_state(self.state)

        if not changed:
            return  # ноды не менялись - в репку не пишем

        # публикуем вне локов (сетевые запросы)
        if not self.publish(uris, items, now):
            # публикация не удалась - вернём прежний hash/uris, чтобы
            # повторить попытку на следующем цикле
            with self.lock:
                self.state["hash"] = prev_hash
                self.state["uris"] = prev_uris
                save_state(self.state)
            log.warning("Публикация не удалась, повтор на следующем цикле")

    def refresh_loop(self):
        while True:
            time.sleep(self.cfg["interval_sec"])
            try:
                self.refresh_once()
            except Exception:
                log.exception("Неожиданная ошибка в цикле")

    def start(self):
        t = threading.Thread(target=self.refresh_loop, daemon=True)
        t.start()
        return t


# ----------------------------------------------------------------------------
def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.StreamHandler(sys.stdout),
                  logging.FileHandler(LOG_PATH, encoding="utf-8")])

    cfg = load_config()
    wd = Watchdog(cfg)
    record_event("start")

    log.info("=" * 60)
    log.info("vphub-watchdog запущен. HWID: %s", cfg["hwid"])
    if wd.pubs:
        log.info("Публикация в %d репок:", len(wd.pubs))
        for pub in wd.pubs:
            log.info("  [%s] %s/%s (ветка %s)", pub.cfg["provider"],
                     pub.cfg["owner"], pub.cfg["repo"], pub.cfg["branch"])
            if pub.configured():
                log.info("    plain: %s", pub.raw_url(pub.cfg["path_txt"]))
                log.info("    b64:   %s", pub.raw_url(pub.cfg["path_b64"]))
                log.info("    xray:  %s", pub.raw_url(pub.cfg["path_xray"]))
        log.info("Статус: state.json / watchdog.log (HTTP-сервера больше нет)")
    else:
        log.warning("Секция publish в config.json пуста - публикация отключена")
    log.info("=" * 60)

    if not wd.pubs or not all(p.configured() for p in wd.pubs):
        log.error("Публикация не настроена: заполни все таргеты в config.json (provider/owner/repo/token) и перезапусти")
        sys.exit(1)

    wd.start()
    # первый фетч - сразу, синхронно, чтобы в лог было видно результат
    wd.refresh_once()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        log.info("Остановка")


if __name__ == "__main__":
    main()
