from __future__ import annotations

TRANSLATIONS: dict[str, dict[str, str]] = {
    "en": {
        "launcher_open": "Open",
        "launcher_restart": "Restart",
        "launcher_stop": "Stop",
        "launcher_log": "Log",
        "launcher_hint": "Closing this window stops the server.",
        "launcher_starting": "Starting the server…",
        "launcher_stopping": "Stopping the server…",
        "launcher_running": "Running: {url}",
        "launcher_stopped": "Server stopped.",
        "launcher_already": "ShadowCut-AD is already open. Use its launcher window.",
        "launcher_err_port": "No free port between {first} and {last}.",
        "launcher_err_exited": "The server stopped unexpectedly. See the log.",
        "launcher_err_timeout": "The server did not respond within {seconds} s. See the log.",
        "launcher_err_spawn": "Could not start the server: {exc}",
        "launcher_err_browser": "Could not open a browser. Open {url} manually.",
    },
    "ru": {
        "launcher_open": "Открыть",
        "launcher_restart": "Перезапустить",
        "launcher_stop": "Остановить",
        "launcher_log": "Журнал",
        "launcher_hint": "При закрытии этого окна сервер остановится.",
        "launcher_starting": "Запуск сервера…",
        "launcher_stopping": "Остановка сервера…",
        "launcher_running": "Работает: {url}",
        "launcher_stopped": "Сервер остановлен.",
        "launcher_already": "ShadowCut-AD уже открыт. Управляйте им через окно лаунчера.",
        "launcher_err_port": "Нет свободного порта от {first} до {last}.",
        "launcher_err_exited": "Сервер неожиданно остановился. Подробности в журнале.",
        "launcher_err_timeout": "Сервер не ответил за {seconds} с. Подробности в журнале.",
        "launcher_err_spawn": "Не удалось запустить сервер: {exc}",
        "launcher_err_browser": "Не удалось открыть браузер. Откройте {url} вручную.",
    },
}


def t(lang: str, key: str, **kwargs: object) -> str:
    catalog = TRANSLATIONS.get(lang, TRANSLATIONS["en"])
    template = catalog.get(key) or TRANSLATIONS["en"].get(key) or key
    return template.format(**kwargs) if kwargs else template