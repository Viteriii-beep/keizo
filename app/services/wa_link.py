"""WhatsApp vinculado por QR: Keizo envía el código y los avisos desde un WhatsApp tuyo, conectado como
"dispositivo vinculado" (igual que WhatsApp Web). Funciona al instante, sin cuenta de Meta ni plantillas.

Se vincula una sola vez desde el panel del dueño (/admin): se escanea el QR con el teléfono que enviará los
mensajes (WhatsApp → Dispositivos vinculados → Vincular un dispositivo). La sesión queda guardada en
SESSION_FILE y Keizo se reconecta solo cada vez que arranca.

Los clientes conectan su número escaneando el QR de su tarjeta: abre un chat con este WhatsApp y un mensaje
con un código de un solo uso (on_message). Solo se atienden esos mensajes y QUITAR (el dueño de un número lo
desconecta de una cuenta); el resto no se lee ni se responde.

Importante: WhatsApp no permite oficialmente los envíos automáticos desde una cuenta normal y puede
bloquear el número. Usa un número solo para Keizo (no tu número personal). Para crecer, la API oficial de
Meta ya está lista en Keizo (scripts/whatsapp_setup.py) y tiene prioridad cuando se configura.

Usa la librería neonize (motor whatsmeow). Si no está instalada, este módulo solo informa que falta.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from ..config import ROOT_DIR, settings

logger = logging.getLogger("kaizo.whatsapp.link")

# Las llaves de la sesión de WhatsApp: quien tenga este archivo puede escribir como ese número.
SESSION_FILE = ROOT_DIR / "whatsapp-kaizo.sqlite3"
SEND_TIMEOUT = 20  # segundos
# WhatsApp renueva el QR cada ~20 s y, tras unos minutos sin escanearlo, deja de mandar códigos nuevos sin cortar
# la conexión. Si pasa este tiempo sin un QR nuevo (o sin conectar), se considera vencido y se empieza otra vez.
STALE_AFTER = 75  # segundos
CODE_STALE_AFTER = 180  # segundos: el código para vincular por número dura más que un QR
MESSAGE_MAX_AGE = 15 * 60  # segundos: un código de conexión más viejo ya venció
OPT_OUT_WORDS = frozenset({"QUITAR", "STOP", "BAJA"})  # el dueño de un número lo desconecta respondiendo esto

_lock = threading.RLock()
_sent: deque[str] = deque(maxlen=200)  # ids de los últimos mensajes que envió Keizo
_pending: list[tuple[str, str]] = []  # (número, texto) que esperan a que termine de conectar
_client: Any = None
_pair_phone: str | None = None  # número a vincular por código (en vez de QR), mientras se pide el código
_state: dict[str, Any] = {
    "status": "off",
    "qr": None,
    "qr_at": 0.0,
    "seen": 0.0,
    "number": None,
    "error": None,
    "pair_code": None,  # el código de 8 caracteres para «Vincular con número de teléfono»
}


class LinkError(Exception):
    """No se pudo enviar por el WhatsApp vinculado."""


def installed() -> bool:
    return importlib.util.find_spec("neonize") is not None


def has_session() -> bool:
    return SESSION_FILE.exists()


def ready() -> bool:
    """True si hay un WhatsApp vinculado y conectado, listo para enviar."""
    return bool(_state["status"] == "on")


def _stale() -> bool:
    """Esperando un QR/código o la conexión desde hace demasiado: hay que empezar de nuevo."""
    if _state["status"] not in ("starting", "qr", "code"):
        return False
    limit = CODE_STALE_AFTER if _state["status"] == "code" else STALE_AFTER
    return time.time() - _state["seen"] > limit


def _alive() -> bool:
    """La conexión actual sirve: conectada, o esperando un QR/código o la conexión sin que haya vencido."""
    return _state["status"] == "on" or (_state["status"] in ("starting", "qr", "code") and not _stale())


def status() -> dict[str, Any]:
    with _lock:
        state = dict(_state)
        if _stale():  # un QR/código vencido no sirve: se muestra como "sin vincular" y se pide uno nuevo
            state.update(status="off", qr=None, pair_code=None)
    state["installed"] = installed()
    state["enabled"] = settings.whatsapp_link_enabled
    return state


def _set(**changes: Any) -> None:
    with _lock:
        _state.update(changes)


def _set_for(client: Any, **changes: Any) -> None:
    """Solo la conexión actual cambia el estado (una anterior que se está cerrando nunca lo pisa)."""
    with _lock:
        if _client is client:
            _state.update(changes)


def _clear_pairing() -> None:
    """Olvida el número y el código a medio vincular (al conectar, desvincular o detener)."""
    global _pair_phone
    with _lock:
        _pair_phone = None
        _state["pair_code"] = None


def _session_name() -> str:
    """Ruta del archivo de la sesión como la espera el motor (relativa si se puede: sin '\\' ni espacios)."""
    try:
        return SESSION_FILE.relative_to(Path.cwd()).as_posix()
    except ValueError:
        return SESSION_FILE.as_posix()


_saver_started = False


def restore_session() -> bool:
    """Trae la sesión guardada en la base al disco (si no hay una local). Para sobrevivir a los reinicios."""
    try:
        from . import wa_store

        return wa_store.load(SESSION_FILE)
    except Exception:
        logger.exception("WhatsApp vinculado: no se pudo restaurar la sesión desde la base")
        return False


def save_session() -> bool:
    """Guarda en la base una copia de la sesión actual, para que sobreviva a los reinicios del servidor."""
    try:
        from . import wa_store

        return wa_store.save(SESSION_FILE)
    except Exception:
        logger.exception("WhatsApp vinculado: no se pudo guardar la sesión en la base")
        return False


def _save_soon() -> None:
    """Guarda la sesión poco después de conectar (deja que el motor termine de escribirla en el archivo)."""
    time.sleep(8)
    if ready():
        save_session()


def _start_saver() -> None:
    """Un hilo que, mientras haya conexión, guarda la sesión cada pocos minutos (por si el servidor se corta)."""
    global _saver_started
    with _lock:
        if _saver_started:
            return
        _saver_started = True

    def loop() -> None:
        while True:
            time.sleep(300)
            if ready():
                save_session()

    threading.Thread(target=loop, name="keizo-whatsapp-saver", daemon=True).start()


def start_phone(phone: str) -> None:
    """Vincula por número de teléfono (sin QR): WhatsApp da un código que se escribe en el teléfono.

    Pone el número a vincular y arranca la conexión; en cuanto el motor queda listo para vincular (el mismo
    momento en que mostraría el QR) se pide a WhatsApp el código de 8 caracteres, que queda en el estado."""
    global _pair_phone
    digits = "".join(c for c in phone if c.isdigit())
    with _lock:
        _pair_phone = digits or None
        _state["pair_code"] = None
    start()


def _request_pair_code(client: Any) -> None:
    """Pide a WhatsApp el código para «Vincular con número de teléfono» (ya conectado y listo para vincular)."""
    with _lock:
        phone = _pair_phone
    if not phone:
        return
    try:
        code = client.PairPhone(phone, True)  # True: además avisa al teléfono con una notificación
    except Exception as exc:  # si falla, se deja el QR como alternativa
        logger.exception("WhatsApp vinculado: no se pudo generar el código por número")
        _set_for(client, status="error", pair_code=None, error=f"No se pudo generar el código: {str(exc)[:160]}")
        return
    _set_for(client, status="code", pair_code=str(code), qr=None, seen=time.time(), error=None)
    logger.info("WhatsApp vinculado: código de vinculación por número generado.")


def start() -> None:
    """Conecta el WhatsApp vinculado (o muestra el QR para vincular uno). Corre en segundo plano."""
    global _client
    if not settings.whatsapp_link_enabled:
        return
    if not installed():
        _set(status="error", error="Falta instalar el componente de WhatsApp (neonize).")
        return
    restore_session()  # si el disco se borró en un reinicio, recupera la sesión guardada en la base
    old = None
    with _lock:
        if _client is not None:
            if _alive():
                return
            # El QR venció o la conexión murió (p. ej. lo desvincularon desde el teléfono): se cierra y se
            # empieza otra vez, con un QR nuevo.
            old, _client = _client, None
        from neonize.client import NewClient
        from neonize.events import ConnectedEv, LoggedOutEv, MessageEv, PairStatusEv

        # Un id distinto en cada intento: el motor detiene las conexiones por id, así cerrar la anterior nunca
        # corta la nueva. La sesión se guarda en el archivo (el primer argumento), no en el id.
        client = NewClient(_session_name(), props=_device_props(), uuid=f"keizo-{time.time_ns()}")

        def on_qr(_c: Any, data: bytes) -> None:
            now = time.time()
            with _lock:
                phone_mode = bool(_pair_phone) and _client is client  # se está vinculando por número
                need_code = phone_mode and not _state.get("pair_code")
            if phone_mode:
                # Modo código: nunca se muestra el QR. Si aún no hay código, se pide (ya conectado y listo).
                if need_code:
                    _set_for(client, status="code", qr=None, qr_at=now, seen=now, error=None)
                    _spawn(lambda: _request_pair_code(client))
                else:
                    _set_for(client, seen=now)  # ya hay código: solo refresca el reloj, sigue esperando
                return
            _set_for(client, status="qr", qr=data.decode(errors="replace"), qr_at=now, seen=now, error=None)

        def on_pair(_c: Any, event: Any) -> None:
            if getattr(event, "Error", ""):
                _set_for(client, status="error", qr=None, error=f"No se pudo vincular: {event.Error}")
            else:
                _set_for(client, number=event.ID.User or None, qr=None, seen=time.time())

        def on_connected(_c: Any, _event: Any) -> None:
            _clear_pairing()  # ya quedó vinculado: se olvida el código/número a medio vincular
            _set_for(client, status="on", qr=None, pair_code=None, error=None)
            logger.info("WhatsApp vinculado y conectado: Keizo ya puede enviar el código y los avisos.")
            _spawn(_send_pending)  # lo que quedó esperando mientras terminaba de conectar (p. ej. la bienvenida)
            _spawn(_save_soon)  # respalda la sesión en la base para que sobreviva a los reinicios
            _start_saver()  # y la sigue respaldando cada pocos minutos

        def on_logged_out(_c: Any, _event: Any) -> None:
            _clear_pairing()
            _set_for(client, status="off", qr=None, pair_code=None, number=None, error="El WhatsApp se desvinculó desde el teléfono.")
            with _lock:
                _pending.clear()  # nada pendiente sale por una vinculación nueva
            logger.warning("El WhatsApp de Keizo se desvinculó desde el teléfono.")

        client.event.qr(on_qr)
        client.event(PairStatusEv)(on_pair)
        client.event(ConnectedEv)(on_connected)
        client.event(LoggedOutEv)(on_logged_out)
        client.event(MessageEv)(on_message)
        _client = client
        _state.update(status="starting", qr=None, seen=time.time(), error=None)
        threading.Thread(target=_run, args=(client,), name="keizo-whatsapp", daemon=True).start()
    if old is not None:
        threading.Thread(target=_close, args=(old,), name="keizo-whatsapp-close", daemon=True).start()


def _device_props() -> Any:
    """Cómo se vincula Keizo: con su nombre en «Dispositivos vinculados» y sin pedir el historial de chats (Keizo
    no lo necesita). Así el teléfono no tiene que copiar conversaciones viejas y termina de vincular en segundos."""
    from neonize.proto.waCompanionReg.WAWebProtobufsCompanionReg_pb2 import DeviceProps

    history = DeviceProps.HistorySyncConfig(fullSyncDaysLimit=1, fullSyncSizeMbLimit=1, storageQuotaMb=1, recentSyncDaysLimit=1)
    return DeviceProps(os="Keizo", platformType=DeviceProps.SAFARI, requireFullSync=False, historySyncConfig=history)


def _text_of(message: Any) -> str:
    body = message.Message
    return str(body.conversation or body.extendedTextMessage.text or "")


def _jid_number(client: Any, jid: Any) -> str | None:
    """El número de teléfono de un id de WhatsApp: directo, o buscando el que corresponde a un id oculto (LID)."""
    if jid.Server == "s.whatsapp.net":
        return str(jid.User) or None
    if jid.Server != "lid":
        return None
    try:
        found = client.get_pn_from_lid(jid)
    except Exception:
        return None
    return str(found.User) or None


def _sender_number(client: Any, source: Any) -> str | None:
    """El número real de quien escribió. WhatsApp a veces identifica al remitente con un id oculto (LID) en vez
    del número: entonces se usa el número que viene al lado (SenderAlt) o el que WhatsApp tiene guardado."""
    sender = source.Sender
    if sender.Server == "lid":
        alt = source.SenderAlt
        if alt.Server == "s.whatsapp.net" and alt.User:
            return str(alt.User)
    return _jid_number(client, sender)


def _is_self_chat(client: Any, chat: Any) -> bool:
    """True si el chat es «Tú» (el WhatsApp de Keizo consigo mismo), con su número o con su id oculto (LID)."""
    own = number()
    if not own:
        return False
    if chat.Server == "lid":
        try:
            own_lid = str(client.get_me().LID.User or "")
        except Exception:
            own_lid = ""
        if own_lid and own_lid == str(chat.User):
            return True
    return _jid_number(client, chat) == own


def _remember_sent(message_id: str | None) -> None:
    """Lo que Keizo envía no se vuelve a leer como si alguien le escribiera (en el chat «Tú» llega de vuelta)."""
    if message_id:
        with _lock:
            _sent.append(message_id)


def _spawn(work: Any) -> None:
    """Se responde fuera del hilo de WhatsApp (que no debe quedar esperando la base de datos ni el envío)."""
    threading.Thread(target=work, name="keizo-whatsapp-reply", daemon=True).start()


def _for_keizo(text: str) -> bool:
    """Solo dos cosas se leen: un código de conexión (KZ-…) o QUITAR para desconectar un número."""
    clean = text.strip().upper()
    return "KZ" in clean or clean in OPT_OUT_WORDS


def on_message(client: Any, message: Any) -> None:
    """Un mensaje que llegó al WhatsApp de Keizo. Solo se atienden los códigos de conexión (el QR de la tarjeta)
    y QUITAR; el resto de las conversaciones no se lee ni se responde. De lo que sale del propio WhatsApp de
    Keizo, solo cuenta el chat «Tú» (cuando el cliente usa el mismo número que Keizo)."""
    try:
        source = message.Info.MessageSource
        text = _text_of(message)
        if source.IsGroup or not _for_keizo(text):
            return
        with _lock:
            if str(getattr(message.Info, "ID", "") or "") in _sent:
                return
        stamp = int(message.Info.Timestamp or 0)
        seconds = stamp / 1000 if stamp > 10**11 else stamp
        if seconds and time.time() - seconds > MESSAGE_MAX_AGE:
            return  # llegó tarde (al reconectar): ese código ya venció
        chat = source.Chat
        if source.IsFromMe:  # escrito desde el teléfono de Keizo: solo vale en el chat consigo mismo
            sender = number() if _is_self_chat(client, chat) else None
            if not sender:
                return
        else:
            sender = _sender_number(client, source)
        if not sender:
            logger.warning("WhatsApp vinculado: llegó un código de conexión sin número de remitente")
            return
    except Exception:
        logger.exception("WhatsApp vinculado: no se pudo leer un mensaje")
        return

    def reply() -> None:
        from . import whatsapp  # aquí: whatsapp ya importa este módulo

        try:
            answer = whatsapp.handle_link_message(sender, text)
            if answer:
                from neonize.utils.jid import JIDToNonAD

                response = client.send_message(JIDToNonAD(chat), answer)
                _remember_sent(str(getattr(response, "ID", "") or ""))
        except Exception:
            logger.exception("WhatsApp vinculado: no se pudo responder un código de conexión")

    _spawn(reply)


def _close(client: Any) -> None:
    try:
        client.stop()
    except Exception:
        logger.exception("WhatsApp vinculado: no se pudo cerrar una conexión anterior")


def _run(client: Any) -> None:
    global _client
    try:
        client.connect()  # bloquea mientras la conexión siga viva
    except Exception as exc:  # una falla de WhatsApp nunca debe tumbar el servidor
        logger.exception("WhatsApp vinculado: se cortó la conexión")
        _set_for(client, status="error", qr=None, error=f"Se cortó la conexión con WhatsApp: {exc}")
    finally:
        with _lock:
            if _client is client:
                _client = None
                if _state["status"] in ("on", "starting", "qr", "code"):
                    _state.update(status="off", qr=None, pair_code=None)


def paired_number() -> str | None:
    """El número recién vinculado aunque WhatsApp todavía esté terminando de conectar (unos segundos tras escanear)."""
    with _lock:
        if _client is None or _state["status"] not in ("qr", "starting", "code", "on") or _stale():
            return None
        if _state["status"] == "qr" and _state["qr"]:
            return None  # el QR sigue en pantalla: todavía nadie lo escaneó
        found: str | None = _state["number"]
    return found


def send_text_soon(to: str, text: str) -> None:
    """Envía ya si está conectado; si se acaba de vincular y está terminando de conectar, en cuanto conecte."""
    if ready():
        send_text(to, text)
        return
    with _lock:
        _pending.append((to, text))


def _send_pending() -> None:
    with _lock:
        waiting, _pending[:] = list(_pending), []
    for to, text in waiting:
        try:
            send_text(to, text)
        except LinkError:
            logger.warning("WhatsApp vinculado: no se pudo enviar un mensaje que esperaba la conexión")


def number() -> str | None:
    """El número que envía (solo dígitos), si está vinculado."""
    with _lock:
        cached: str | None = _state["number"]
        client = _client
    if cached or client is None or not ready():
        return cached
    try:
        found = client.get_me().JID.User or None
    except Exception:
        return None
    _set(number=found)
    return found


def send_text(to: str, text: str) -> str | None:
    """Envía un mensaje de texto. Devuelve el id del mensaje en WhatsApp."""
    with _lock:
        client = _client
    if client is None or not ready():
        raise LinkError("El WhatsApp de Keizo no está vinculado.")
    from neonize.utils.jid import build_jid

    try:
        response = client.send_message(build_jid(to), text)
    except Exception as exc:
        raise LinkError(str(exc)[:200]) from exc
    sent = str(getattr(response, "ID", "") or "") or None
    _remember_sent(sent)
    return sent


def stop() -> None:
    """Corta la conexión (al apagar el servidor). La sesión queda guardada para la próxima vez."""
    global _client
    with _lock:
        client, _client = _client, None
        was_on = _state["status"] == "on"
        _state.update(status="off", qr=None, pair_code=None)
    _clear_pairing()
    if was_on:
        save_session()  # última copia a la base antes de apagar, por si el disco se borra
    if client is not None:
        try:
            client.stop()
        except Exception:
            logger.exception("WhatsApp vinculado: no se pudo detener")


def unlink() -> None:
    """Desvincula el WhatsApp (también desaparece de "Dispositivos vinculados" en el teléfono)."""
    with _lock:
        client = _client
    if client is not None and ready():
        try:
            client.logout()
        except Exception:
            logger.exception("WhatsApp vinculado: no se pudo cerrar la sesión en WhatsApp")
    stop()
    for suffix in ("", "-wal", "-shm", "-journal"):
        path = Path(f"{SESSION_FILE}{suffix}")
        if path.exists():
            os.remove(path)
    try:
        from . import wa_store

        wa_store.delete()  # también la copia guardada en la base, para que no se restaure al reiniciar
    except Exception:
        logger.exception("WhatsApp vinculado: no se pudo borrar la sesión guardada en la base")
    _set(status="off", number=None, error=None)


def qr_svg() -> str | None:
    """El QR actual para vincular, como SVG (cambia cada ~20 s: WhatsApp lo renueva)."""
    with _lock:
        data = _state["qr"]
    if not data:
        return None
    import io

    import segno  # viene con neonize

    out = io.BytesIO()
    segno.make_qr(data, error="l").save(out, kind="svg", scale=6, border=2, dark="#0b0b10", light="#ffffff")
    return out.getvalue().decode()
