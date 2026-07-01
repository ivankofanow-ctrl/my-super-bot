#!/usr/bin/env python3
"""
Tron Sweeper Bot 🚀
Сметает весь входящий TRX с TrustWallet на Bybit.
Подписывает транзакции локально (не отправляет ключ на сервер).
"""

import json
import time
import logging
import sys
import hashlib
import urllib.request
import urllib.error
from ecdsa import SECP256k1, SigningKey, VerifyingKey
from ecdsa.util import sigencode_string

# ═══════════════════════════════════════════════════════════
#  НАСТРОЙКИ
# ═══════════════════════════════════════════════════════════

# Приватный ключ от TrustWallet (64 hex символа, без 0x)
PRIVATE_KEY = "7b55428c54717726e93da178207ccf5fc37036bc77648cfa4f6dd91e3d1cc90c"

# Твой TRX адрес из TrustWallet (с которого забираем TRX)
WALLET_ADDRESS = "TQsWRMCc5AW4MAssyVLcuUNZos3rZ2BLpS"

# TRON адрес депозита Bybit (куда пересылаем)
BYBIT_ADDRESS = "TGcVYvbkgnBSirsL9xhDwFL7BZGqNQe2qv"

# Минимальная сумма TRX для вывода (0 = всё, даже 1 TRX)
MIN_SWEEP = 0

# Проверка каждые N секунд
CHECK_INTERVAL = 2

# ═══════════════════════════════════════════════════════════

API_URL = "https://api.trongrid.io"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("SWEEPER")


# ─── Base58 decode (для TRON адресов) ──────────────────────

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s: str) -> bytes:
    """Декодирует base58 строку в байты."""
    n = 0
    for c in s:
        n = n * 58 + BASE58_ALPHABET.index(c)

    result = bytearray()
    while n > 0:
        result.append(n & 0xFF)
        n >>= 8
    result.reverse()

    leading = sum(1 for c in s if c == "1")
    return bytes([0] * leading) + bytes(result)


def to_hex_address(b58: str) -> str:
    """Конвертирует T... адрес в 41-префикс hex."""
    decoded = b58decode(b58)
    if len(decoded) != 25:
        raise ValueError(f"Неверная длина адреса: {len(decoded)}")
    return decoded[:21].hex()


# ─── HTTP запросы к TronGrid ──────────────────────────────


def post(endpoint: str, payload: dict, retries: int = 2) -> dict:
    """POST запрос к TronGrid API."""
    for attempt in range(retries):
        try:
            data = json.dumps(payload).encode()
            req = urllib.request.Request(
                f"{API_URL}{endpoint}",
                data=data,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            log.warning(f"⚠️  HTTP {e.code}: {body[:200]}")
            return {"Error": f"HTTP {e.code}"}
        except Exception as e:
            if attempt < retries - 1:
                time.sleep(1)
                continue
            return {"Error": str(e)}
    return {"Error": "Max retries"}


# ─── Локальная подпись транзакции ─────────────────────────


def sign_transaction(tx: dict, private_key_hex: str) -> dict:
    """Подписывает TRON транзакцию локально через ECDSA secp256k1."""
    raw_data_hex = tx.get("raw_data_hex", "")
    if not raw_data_hex:
        raise ValueError("Нет raw_data_hex в транзакции")

    if raw_data_hex.startswith("0x"):
        raw_data_hex = raw_data_hex[2:]

    raw_bytes = bytes.fromhex(raw_data_hex)
    tx_hash = hashlib.sha256(raw_bytes).digest()

    sk = SigningKey.from_string(bytes.fromhex(private_key_hex), curve=SECP256k1)
    vk = sk.verifying_key

    sig_64 = sk.sign_digest_deterministic(tx_hash, sigencode=sigencode_string)

    # Восстанавливаем публичные ключи из подписи и находим recovery ID
    recovered = VerifyingKey.from_public_key_recovery_with_digest(
        sig_64, tx_hash, SECP256k1
    )

    recid = -1
    for i, rvk in enumerate(recovered):
        if rvk.to_string() == vk.to_string():
            recid = i
            break

    if recid < 0:
        raise ValueError("Не удалось определить recovery ID")

    # Полная подпись: r (32) + s (32) + v (1) = 65 байт
    full_sig = sig_64 + bytes([recid])

    tx["signature"] = [full_sig.hex()]
    return tx


# ─── TronGrid API методы ─────────────────────────────────


def get_balance(hex_addr: str) -> int:
    """Получить баланс TRX в SUN (1 TRX = 1_000_000 SUN)."""
    result = post("/wallet/getaccount", {"address": hex_addr})
    if "Error" in result:
        return -1
    return result.get("balance", 0)


def send_trx(to_hex: str, amount_sun: int) -> dict:
    """Отправить TRX на адрес (локальная подпись + TronGrid)."""
    # Шаг 1: Создаём транзакцию
    tx = post("/wallet/createtransaction", {
        "owner_address": wallet_hex,
        "to_address": to_hex,
        "amount": amount_sun,
    })
    if "Error" in tx:
        log.error(f"❌  createtransaction: {tx['Error']}")
        return tx

    # Шаг 2: Подписываем локально
    try:
        signed_tx = sign_transaction(tx, PRIVATE_KEY)
    except Exception as e:
        log.error(f"❌  Ошибка подписи: {e}")
        return {"Error": str(e)}

    # Шаг 3: Отправляем в сеть (без обёртки — TronGrid ждёт сам объект)
    result = post("/wallet/broadcasttransaction", signed_tx)
    return result


# ─── MAIN ─────────────────────────────────────────────────


def main():
    # Валидация
    if not PRIVATE_KEY:
        log.error("❌ PRIVATE_KEY не задан!")
        sys.exit(1)
    if not WALLET_ADDRESS:
        log.error("❌ WALLET_ADDRESS не задан!")
        sys.exit(1)

    # Конвертируем адреса в hex
    global wallet_hex
    try:
        wallet_hex = to_hex_address(WALLET_ADDRESS)
        bybit_hex = to_hex_address(BYBIT_ADDRESS)
    except Exception as e:
        log.error(f"❌ Ошибка в адресе: {e}")
        sys.exit(1)

    min_sweep_sun = int(MIN_SWEEP * 1_000_000)

    log.info(f"🏦  Кошелёк: {WALLET_ADDRESS}")
    log.info(f"🎯  Bybit:    {BYBIT_ADDRESS}")
    log.info("💰  Режим:     сметаю всё подчистую")
    log.info("⏳  Мониторинг запущен...\n")

    check_count = 0

    while True:
        try:
            # Получаем баланс
            balance_sun = get_balance(wallet_hex)

            if balance_sun < 0:
                time.sleep(CHECK_INTERVAL)
                continue

            balance_trx = balance_sun / 1_000_000

            # Лог каждые 2 секунды
            check_count += 1
            log.info(f"💤  Баланс: {balance_trx:.6f} TRX  |  Жду депозит...")

            # Если есть TRX — отправляем всё
            if balance_sun > min_sweep_sun:
                log.info(f"💰  Найдено {balance_trx:.6f} TRX  →  Отправляю...")

                result = send_trx(bybit_hex, balance_sun)

                if "Error" in result:
                    log.error(f"❌  Ошибка: {result['Error']}")
                elif result.get("result", {}).get("txid") or result.get("txid"):
                    txid = (result.get("result", {}).get("txid")
                            or result.get("txid"))
                    log.info(f"✅  Отправлено! TXID: {txid}")
                    log.info(f"🔗  https://tronscan.org/#/transaction/{txid}")
                else:
                    log.info(f"⚠️  Ответ: {json.dumps(result, indent=2)[:200]}")
            else:
                pass  # Баланс 0 — ничего не делаем

        except KeyboardInterrupt:
            log.info("\n👋  Бот остановлен")
            break
        except Exception as e:
            log.error(f"⚠️  Ошибка: {e}")

        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    main()
