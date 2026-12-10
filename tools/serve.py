#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
serve.py — 把仓库根目录作为静态站点伺服，好让 extracted/prompts.html 能真的播放。

浏览器默认不认识 `.prm` 扩展名（会当成 application/octet-stream 而不肯放进 <audio>），
所以这里把它映射成 audio/aac —— 它本来就是 ADTS AAC-LC 裸流。

    python3 tools/serve.py            # 0.0.0.0:8000
    python3 tools/serve.py --port 9000

然后打开  http://<host>:8000/extracted/prompts.html
"""
from __future__ import annotations

import argparse
import http.server
import os
import socketserver
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXTRA_MIME = {
    ".prm": "audio/aac",      # ADTS AAC-LC 裸流（提示音）
    ".idx": "application/octet-stream",
    ".wmfw": "application/octet-stream",
    ".kap": "application/octet-stream",
    ".pf": "application/octet-stream",
    ".app": "application/octet-stream",
    ".tsv": "text/tab-separated-values; charset=utf-8",
    ".bin": "application/octet-stream",
}


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, **EXTRA_MIME}

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=ROOT, **kw)

    def guess_type(self, path):
        ext = os.path.splitext(path)[1].lower()
        return EXTRA_MIME.get(ext) or super().guess_type(path)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="0.0.0.0")
    a = ap.parse_args()
    with Server((a.host, a.port), Handler) as httpd:
        print(f"serving {ROOT} on {a.host}:{a.port}", flush=True)
        print(f"  → http://{a.host}:{a.port}/extracted/prompts.html", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
