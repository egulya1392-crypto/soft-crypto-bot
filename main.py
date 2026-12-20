import urllib.request
import urllib.parse
import json
import time
import ssl
import os
import threading
import base64
import hashlib
import secrets
import string
from http.server import BaseHTTPRequestHandler, HTTPServer

ssl._create_default_https_context = ssl._create_unverified_context

TOKEN = os.environ.get("TOKEN", "ВСТАВЬ_ТОКЕН_ЗДЕСЬ")
API_URL = f"https://api.telegram.org/bot{TOKEN}/"

KEY_LEN_SINGLE = 20
KEY_LEN_TRIPLE = 100
LAYERS = 3

# ==========================================
# МЯГКОЕ КРИПТО (SHA-256 + XOR, без HMAC)
# ==========================================
def derive_key(password: str) -> bytes:
    return hashlib.sha256(password.encode("utf-8")).digest()

def xor_stream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        need = min(len(block), len(data) - len(out))
        for i in range(need):
            out.append(data[len(out)] ^ block[i])
        counter += 1
    return bytes(out)

def soft_encrypt(plain: str, password: str) -> str:
    key = derive_key(password)
    nonce = os.urandom(16)
    data = plain.encode("utf-8")
    ct = xor_stream(data, key, nonce)
    blob = nonce + ct
    return base64.urlsafe_b64encode(blob).decode("ascii")

def soft_decrypt(token: str, password: str):
    try:
        blob = base64.urlsafe_b64decode(token.encode("ascii"))
        nonce = blob[:16]
        ct = blob[16:]
        key = derive_key(password)
        data = xor_stream(ct, key, nonce)
        return data.decode("utf-8", errors="replace")
    except Exception:
        return None

def gen_key(length):
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))

# ==========================================
# TELEGRAM API
# ==========================================
def api_call(method, data=None):
    url = API_URL + method
    if data is not None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    else:
        req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=35) as resp:
        return json.loads(resp.read().decode("utf-8"))

def send_message(chat_id, text, parse_mode=None):
    payload = {"chat_id": chat_id, "text": text}
    if parse_mode:
        payload["parse_mode"] = parse_mode
    return api_call("sendMessage", payload)

def send_key_html(chat_id, label, key):
    text = f"🔑 {label}: <tg-spoiler>{key}</tg-spoiler>"
    return send_message(chat_id, text, parse_mode="HTML")

def set_commands():
    NBSP = "\u00A0"
    commands = [
        {"command": "start", "description": "Запустить бота"},
        {"command": "help", "description": "Список команд"},
        {"command": "enc", "description": "Мягко зашифровать 1 слой (ключ 20)" + NBSP},
        {"command": "enc3", "description": "Мягко зашифровать 3 слоя (ключ 100)" + NBSP},
        {"command": "dec", "description": "Мягко расшифровать 1 слой" + NBSP},
        {"command": "dec3", "description": "Мягко расшифровать 3 слоя" + NBSP},
        {"command": "key", "description": "Ключ 100 знаков" + NBSP},
        {"command": "key20", "description": "Ключ 20 знаков" + NBSP},
    ]
    api_call("setMyCommands", {"commands": commands})

# ==========================================
# ОБРАБОТКА
# ==========================================
def handle_message(msg):
    chat_id = str(msg["chat"]["id"])
    text = msg.get("text", "").strip()
    if not text:
        return

    if text in ("/start", "/help"):
        send_message(chat_id,
            "🔐 Мягкий шифровальщик (SHA-256 + XOR)\n\n"
            "Любой ключ даёт какой-то текст. Правильный — исходный.\n\n"
            "Команды:\n"
            "/enc <текст> — 1 слой, ключ 20\n"
            "/enc3 <текст> — 3 слоя, ключ 100\n"
            "/dec <шифр> <ключ> — 1 слой\n"
            "/dec3 <шифр> <ключ> — 3 слоя\n"
            "/key — ключ 100\n"
            "/key20 — ключ 20"
        )
        return

    if text == "/key":
        key = gen_key(KEY_LEN_TRIPLE)
        send_key_html(chat_id, "Ключ (100 знаков)", key)
        return

    if text == "/key20":
        key = gen_key(KEY_LEN_SINGLE)
        send_key_html(chat_id, "Ключ (20 знаков)", key)
        return

    if text.startswith("/enc3"):
        plain = text.replace("/enc3", "", 1).strip()
        if not plain:
            send_message(chat_id, "Напиши так: /enc3 Привет")
            return
        key = gen_key(KEY_LEN_TRIPLE)
        layer = plain
        for _ in range(LAYERS):
            layer = soft_encrypt(layer, key)
        send_message(chat_id, f"🔒 Мягко (3 слоя):\n{layer}")
        send_key_html(chat_id, "Ключ (100)", key)
        return

    if text.startswith("/enc"):
        plain = text.replace("/enc", "", 1).strip()
        if not plain:
            send_message(chat_id, "Напиши так: /enc Привет")
            return
        key = gen_key(KEY_LEN_SINGLE)
        encrypted = soft_encrypt(plain, key)
        send_message(chat_id, f"🔒 Мягко (1 слой):\n{encrypted}")
        send_key_html(chat_id, "Ключ (20)", key)
        return

    if text.startswith("/dec3"):
        arg = text.replace("/dec3", "", 1).strip()
        parts = arg.split(" ", 1)
        if len(parts) < 2:
            send_message(chat_id, "Напиши так: /dec3 <шифр> <ключ>")
            return
        token, key = parts[0], parts[1]
        layer = token
        for _ in range(LAYERS):
            nxt = soft_decrypt(layer, key)
            if nxt is None:
                break
            layer = nxt
        send_message(chat_id, f"🔓 Мягко (3 слоя, любой ключ):\n{layer}")
        return

    if text.startswith("/dec"):
        arg = text.replace("/dec", "", 1).strip()
        parts = arg.split(" ", 1)
        if len(parts) < 2:
            send_message(chat_id, "Напиши так: /dec <шифр> <ключ>")
            return
        token, key = parts[0], parts[1]
        plain = soft_decrypt(token, key)
        if plain is None:
            send_message(chat_id, "❌ Шифр повреждён (не base64).")
        else:
            send_message(chat_id, f"🔓 Мягко (1 слой, любой ключ):\n{plain}")
        return

    send_message(chat_id, "Не понял команду. Напиши /help.")

# ==========================================
# HTTP-СЕРВЕР
# ==========================================
class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Soft crypto bot is running!")
    def log_message(self, format, *args):
        pass

def run_health_server():
    port = int(os.environ.get("PORT", 8080))
    server = HTTPServer(("0.0.0.0", port), HealthHandler)
    server.serve_forever()

threading.Thread(target=run_health_server, daemon=True).start()

# ==========================================
# САМОПИНГ
# ==========================================
def self_ping():
    app_url = os.environ.get("RENDER_EXTERNAL_URL")
    if not app_url:
        return
    while True:
        try:
            with urllib.request.urlopen(app_url, timeout=10) as resp:
                print(f"🔄 Самопинг: {resp.status}")
        except Exception as e:
            print(f"⚠️ Самопинг не удался: {e}")
        time.sleep(600)

threading.Thread(target=self_ping, daemon=True).start()

# ==========================================
# ЗАПУСК
# ==========================================
set_commands()
print("🚀 Мягкий шифровальщик запущен...")
last_update_id = 0

while True:
    try:
        res = api_call("getUpdates", {
            "offset": last_update_id + 1,
            "timeout": 25,
            "allowed_updates": ["message"]
        })
        for update in res.get("result", []):
            last_update_id = update["update_id"]
            try:
                if "message" in update:
                    handle_message(update["message"])
            except Exception as e:
                print("Ошибка обработки update:", e)
    except Exception as e:
        print("Ошибка getUpdates:", e)
        time.sleep(3)
