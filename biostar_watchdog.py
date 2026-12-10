"""Attach Frida's date-offset hook to a running BioStar 1.x server.

Requires the Frida Python package (tested workflow: Frida 16.7.x).
This watchdog must stay running and needs sufficient privileges to attach.
"""

import csv
import logging
import subprocess
import time
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

import frida

PROCESS_NAME = "BSServer.exe"
SCRIPT_PATH = Path(__file__).resolve().with_name("spoof-date.js")
LOG_FILE_PATH = Path(__file__).resolve().with_name("biostar_watchdog.log")
LOG_MAX_BYTES = 5 * 1024 * 1024
LOG_BACKUP_COUNT = 3
CHECK_INTERVAL_SECONDS = 5
RETRY_DELAY_SECONDS = 10

LOGGER = logging.getLogger("biostar_watchdog")


def configure_logging():
    log_path = Path(LOG_FILE_PATH)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    formatter = logging.Formatter(
        "[%(asctime)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False
    LOGGER.handlers.clear()

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    LOGGER.addHandler(console_handler)
    LOGGER.addHandler(file_handler)


def log(message):
    LOGGER.info("%s", message)


def find_server_pid():
    """Find the current server by name; PID can change after a restart."""
    result = subprocess.run(
        ["tasklist", "/FI", f"IMAGENAME eq {PROCESS_NAME}", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        check=True,
    )
    for row in csv.reader(result.stdout.splitlines()):
        if len(row) >= 2 and row[0].lower() == PROCESS_NAME.lower():
            return int(row[1])
    return None


def release(session):
    if session is not None:
        try:
            session.detach()
        except Exception:
            pass  # Process may have exited already.


def attach_hook(device, pid, source):
    detached = threading.Event()
    ready = threading.Event()
    session = device.attach(pid)
    try:
        session.on("detached", lambda *args: detached.set())

        script = session.create_script(source)

        def on_message(message, data):
            if message.get("type") == "send":
                payload = message.get("payload")
                log(f"Frida: {payload}")
                if isinstance(payload, dict) and payload.get("status") == "ready":
                    ready.set()
            elif message.get("type") == "error":
                log("Frida JS error: " + message.get("stack", str(message)))
            elif message.get("type") == "log":
                log("Frida JS: " + str(message.get("payload")))

        script.on("message", on_message)
        script.load()
        if not ready.wait(3):
            raise RuntimeError("Frida hook did not confirm it was installed")
        return session, script, detached
    except Exception:
        release(session)
        raise


def main():
    configure_logging()
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    device = frida.get_local_device()
    active_pid = None
    session = None
    script = None  # Keep the injected script object alive.
    detached = None
    log(f"Watching {PROCESS_NAME} every {CHECK_INTERVAL_SECONDS}s")

    try:
        while True:
            try:
                pid = find_server_pid()
                needs_attach = (
                    pid is not None
                    and (pid != active_pid or (detached is not None and detached.is_set()))
                )

                if needs_attach:
                    release(session)
                    session = script = detached = None
                    active_pid = None
                    log(f"Found {PROCESS_NAME} (PID {pid}); attaching...")
                    session, script, detached = attach_hook(device, pid, source)
                    active_pid = pid
                    log(f"Hook active for PID {active_pid}")

                elif pid is None and active_pid is not None:
                    log(f"PID {active_pid} exited; waiting for restart")
                    release(session)
                    session = script = detached = None
                    active_pid = None

                time.sleep(CHECK_INTERVAL_SECONDS)

            except Exception as exc:
                log(f"Check/attach failed: {type(exc).__name__}: {exc}")
                release(session)
                session = script = detached = None
                active_pid = None
                time.sleep(RETRY_DELAY_SECONDS)

    except KeyboardInterrupt:
        log("Stopping watchdog")
    finally:
        release(session)


if __name__ == "__main__":
    main()
