"""Minimal WSGI application for observing gunicorn: every request gets 200 "ok"."""


def app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"ok"]
