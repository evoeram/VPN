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
import hashlib
import json
import logging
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
# Watchdog
# ----------------------------------------------------------------------------
class Watchdog:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.pubs = [RepoPublisher(p) for p in cfg["publish"] if p.get("owner")]
        self.pub = self.pubs[0] if self.pubs else None
        self.lock = threading.Lock()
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
                    if committed == 0:
                        log.info("[%s] без изменений, коммитов нет", pub.cfg["provider"])
                except Exception as e:
                    errors.append(f"{pub.cfg['provider']}: {e}")
                    log.error("[%s] Публикация не удалась: %s", pub.cfg["provider"], e)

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
                STATE_PATH.write_text(json.dumps(self.state, ensure_ascii=False, indent=2),
                                      encoding="utf-8")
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
            return

        uris = extract_vless_uris(items)
        stub_mode = len(uris) == 0
        h = hashlib.sha256(
            "\n".join(u for _, u in sorted(uris)).encode()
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
            else:
                self.state["last_good_fetch"] = now
                log.info("ОК: %d нод, без изменений", len(uris))

            STATE_PATH.write_text(json.dumps(self.state, ensure_ascii=False, indent=2),
                                  encoding="utf-8")

        if not changed:
            return  # ноды не менялись - в репку не пишем

        # публикуем вне локов (сетевые запросы)
        if not self.publish(uris, items, now):
            # публикация не удалась - вернём прежний hash/uris, чтобы
            # повторить попытку на следующем цикле
            with self.lock:
                self.state["hash"] = prev_hash
                self.state["uris"] = prev_uris
                STATE_PATH.write_text(json.dumps(self.state, ensure_ascii=False, indent=2),
                                      encoding="utf-8")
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
