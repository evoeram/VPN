# Yandex Cloud Function: прокси приватной GitHub-подписки для Happ.
#
# НАСТРОЙКА (один раз, ~10 минут):
#   1. console.cloud.yandex.ru → войди через Яндекс ID.
#      Если первый раз — создай биллинг-аккаунт (привяжи карту;
#      Serverless бесплатен в рамках лимитов: 1 млн вызовов/мес).
#   2. Слева в поиске набери Cloud Functions → Создать функцию
#      Имя: vphub-sub
#   3. Редактор кода:
#        - Среда выполнения: python312
#        - Точка входа: handler
#        - Таймаут: 10 сек, Память: 128 МБ
#        - Вставь ВСЁ содержимое этого файла (без этих комментариев
#          можно, они не мешают)
#   4. Переменные окружения (в редакторе функции, вкладка "Редактор"):
#        GH_TOKEN = github_pat_...   (твой fine-grained PAT)
#        GH_USER  = evoeram
#        GH_REPO  = VPN
#   5. Сохрани ("Создать версию").
#   6. Включи публичный доступ: вкладка "Обзор" → ссылка вызова →
#      "Доступ всем пользователям" (Public). Скопируй URL вида
#      https://functions.yandexcloud.net/<id>
#   7. Подписка для Happ:  <URL>/vpn   (ещё есть /vpn.b64 и /vpn.json)

import base64
import json
import os
import urllib.parse
import urllib.request

FILES = {
    "/vpn": "nodes.txt",     # plain vless-список
    "/vpn.b64": "nodes.b64", # base64
    "/vpn.json": "xray.json" # полный Xray-конфиг
}


def _gh_get(path):
    token = os.environ["GH_TOKEN"]
    user = os.environ["GH_USER"]
    repo = os.environ["GH_REPO"]
    url = f"https://api.github.com/repos/{user}/{repo}/contents/{path}?ref=main"
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "vphub-watchdog-fn",
    })
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read().decode())


def handler(event, context):
    url = event.get("url") or ""
    path = urllib.parse.urlsplit(url).path.rstrip("/") or "/"
    file = FILES.get(path)
    if not file:
        return _resp(404, "use /vpn, /vpn.b64 or /vpn.json\n")
    try:
        data = _gh_get(file)
    except Exception as e:
        return _resp(502, f"github error: {e}\n")
    body = base64.b64decode(data.get("content") or "").decode("utf-8")
    return _resp(200, body)


def _resp(code, text):
    return {
        "statusCode": code,
        "headers": {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
            "profile-update-interval": "1",
        },
        "body": text,
    }
