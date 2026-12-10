#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
serve.py — 把仓库根目录作为静态站点伺服，好让 extracted/prompts.html 能真的播放。

针对"在浏览器里逐条试听提示音"这个用途，做了三件 http.server 默认不做的事：

1. **`.prm` → `audio/aac`**。浏览器不认识 `.prm`，默认给 application/octet-stream，
   `<audio>` 会直接拒绝加载。而它本来就是 ADTS AAC-LC 裸流，这个映射是准确的。
2. **支持 HTTP Range 请求（206 Partial Content）**。SimpleHTTPRequestHandler
   只会回 200 + 整个文件；而浏览器的媒体元素在播放前通常先发
   `Range: bytes=0-1` 探测，拿不到 206 就可能拒绝播放或无法拖动进度条
   （Safari 尤其严格）。这里实现了单区间 Range，含 suffix range 与 416。
3. **`/` 重定向到 `/extracted/prompts.html`**，省得落在一个裸目录列表上。

用法：
    python3 tools/serve.py                 # 0.0.0.0:8000
    python3 tools/serve.py --port 9000
    python3 tools/serve.py --no-redirect   # 保留 / 的目录列表

然后打开  http://<host>:8000/
"""
from __future__ import annotations

import argparse
import http.server
import os
import re
import socketserver
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANDING = "/extracted/prompts.html"

EXTRA_MIME = {
    ".prm": "audio/aac",      # ADTS AAC-LC 裸流（提示音）
    ".idx": "application/octet-stream",
    ".wmfw": "application/octet-stream",
    ".kap": "application/octet-stream",
    ".pf": "application/octet-stream",
    ".app": "application/octet-stream",
    ".bin": "application/octet-stream",
    ".tsv": "text/tab-separated-values; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".json": "application/json; charset=utf-8",
}

RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")
CHUNK = 64 * 1024


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, **EXTRA_MIME}
    protocol_version = "HTTP/1.1"
    redirect_root = True

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=ROOT, **kw)

    def guess_type(self, path):
        return EXTRA_MIME.get(os.path.splitext(path)[1].lower()) or super().guess_type(path)

    # -- 让 HTTP/1.1 的长连接不至于卡住：没给 Content-Length 时就关掉连接 -----
    def send_response(self, code, message=None):
        self._resp_code = code
        super().send_response(code, message)
        if code >= 400:
            self.close_connection = True

    def end_headers(self):
        # 普通 200 的文件响应补上 Accept-Ranges，明确告诉客户端"可以发 Range"。
        # 浏览器媒体元素一般会直接探测、不看这个头，但按 RFC 7233 服务端应当广告它，
        # 少数客户端会据此决定是否启用拖动进度条。
        if getattr(self, "_resp_code", None) == 200:
            buf = b"".join(getattr(self, "_headers_buffer", []) or [])
            if b"accept-ranges" not in buf.lower() and \
                    os.path.isfile(self.translate_path(self.path)):
                self.send_header("Accept-Ranges", "bytes")
        super().end_headers()

    # -- / 重定向到试听页 ----------------------------------------------------
    def _maybe_redirect_root(self):
        if not self.redirect_root or self.path not in ("/", ""):
            return False
        if not os.path.isfile(os.path.join(ROOT, LANDING.lstrip("/"))):
            return False
        self.send_response(302)
        self.send_header("Location", LANDING)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return True

    # -- Range 支持 ----------------------------------------------------------
    def _parse_range(self, header, size):
        """返回 (start, end) 闭区间，或 None（语法不符 → 忽略该头），
        或 'unsatisfiable'。"""
        m = RANGE_RE.match(header.strip())
        if not m:
            return None                      # 多区间或语法不符：按整文件回 200
        a, b = m.group(1), m.group(2)
        if a == "" and b == "":
            return None
        if a == "":                          # suffix range: 最后 b 个字节
            n = int(b)
            if n == 0:
                return "unsatisfiable"
            return max(0, size - n), size - 1
        start = int(a)
        end = int(b) if b else size - 1
        if start >= size:
            return "unsatisfiable"
        return start, min(end, size - 1)

    def _serve_range(self, allow_body):
        """处理带 Range 的请求。返回 True 表示已自行响应完毕。"""
        header = self.headers.get("Range")
        if not header:
            return False
        path = self.translate_path(self.path)
        if not os.path.isfile(path):
            return False                     # 交给 super() 去 404 / 列目录
        size = os.path.getsize(path)
        span = self._parse_range(header, size)
        if span is None:
            return False                     # 无法解析 → 回整文件
        if span == "unsatisfiable":
            self.send_response(416)
            self.send_header("Content-Range", f"bytes */{size}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True
        start, end = span
        n = end - start + 1
        self.send_response(206)
        self.send_header("Content-Type", self.guess_type(path))
        self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Content-Length", str(n))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        if allow_body:
            with open(path, "rb") as fh:
                fh.seek(start)
                while n > 0:
                    buf = fh.read(min(CHUNK, n))
                    if not buf:
                        break
                    self.wfile.write(buf)
                    n -= len(buf)
        return True

    def do_GET(self):
        if self._maybe_redirect_root():
            return
        if self._serve_range(allow_body=True):
            return
        super().do_GET()

    def do_HEAD(self):
        if self._maybe_redirect_root():
            return
        if self._serve_range(allow_body=False):
            return
        super().do_HEAD()

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--no-redirect", action="store_true",
                    help="保留 / 的目录列表，不重定向到试听页")
    a = ap.parse_args()
    Handler.redirect_root = not a.no_redirect
    with Server((a.host, a.port), Handler) as httpd:
        print(f"serving {ROOT} on {a.host}:{a.port}", flush=True)
        print(f"  landing → {LANDING if not a.no_redirect else '/ (directory listing)'}",
              flush=True)
        print(f"  features: .prm→audio/aac, HTTP Range/206, UTF-8 路径", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
