// Cloudflare Worker: прокси приватной GitVerse-подписки для Happ.
//
// Настройка (если воркер уже создан - просто обнови код и секреты):
//   1. Edit code -> вставить этот файл целиком -> Deploy
//   2. Settings -> Variables and Secrets:
//        Type: Secret, Name: TOKEN,  Value: токен GitVerse (bb074d...)
//        Type: Secret, Name: OWNER,  Value: evoeram
//        Type: Secret, Name: REPO,   Value: VPN
//      (старые GH_TOKEN/GH_USER/GH_REPO можно удалить)
//   3. Подписка для Happ:
//        https://<имя-воркера>.<account>.workers.dev/vpn

const FILES = {
  "/vpn":      "nodes.txt",   // plain vless-список
  "/vpn.b64":  "nodes.b64",   // base64
  "/vpn.json": "xray.json",   // полный Xray-конфиг
};

const API = "https://api.gitverse.ru/repos";   // GitVerse Public API

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const file = FILES[url.pathname];
    if (!file) {
      return new Response("use /vpn, /vpn.b64 or /vpn.json\n", { status: 404 });
    }

    const api = `${API}/${env.OWNER}/${env.REPO}/contents/${file}?ref=master`;
    const r = await fetch(api, {
      headers: {
        "Authorization": `Bearer ${env.TOKEN}`,
        // raw-режим: сервер отдаёт содержимое файла как есть, без JSON-обёртки
        "Accept": "application/vnd.gitverse.raw+json;version=1",
        "User-Agent": "vphub-watchdog-worker",
      },
      cache: "no-store",
    });

    if (!r.ok) {
      return new Response(`gitverse error: ${r.status}\n`, { status: 502 });
    }

    return new Response(r.body, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "profile-update-interval": "1",
      },
    });
  },
};
