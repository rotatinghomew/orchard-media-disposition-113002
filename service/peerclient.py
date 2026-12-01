"""访问本地演练设备的最小客户端。

设备服务可能暂停响应或掉线：连接类异常一律抛 Offline，由调用方
决定保持待确认，而不是当成失败处理。
"""
from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


class Offline(Exception):
    """设备服务当前不可达。"""


def _call(method, url, payload, timeout):
    request = Request(url, method=method)
    if payload is not None:
        request.data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request.add_header("Content-Type", "application/json")
    try:
        response = urlopen(request, timeout=timeout)
    except HTTPError as error:
        response = error
    except (URLError, TimeoutError, ConnectionError, OSError) as error:
        raise Offline(str(error)) from error
    with response:
        content = response.read()
    return response.status, json.loads(content) if content else None


class PeerClient:
    def __init__(self, base, timeout=4):
        self.base = base.rstrip("/")
        self.timeout = timeout

    def get(self, path):
        return _call("GET", self.base + path, None, self.timeout)

    def post(self, path, payload=None):
        return _call("POST", self.base + path, payload if payload is not None else {}, self.timeout)

    def facts(self, category):
        return self.get(f"/facts/{quote(category, safe='')}")

    def resource(self, name):
        return self.get(f"/resources/{quote(name, safe='')}")

    def receipt(self, command_id):
        return self.get(f"/receipts/{quote(command_id, safe='')}")

    def submit(self, command_id, request):
        return self.post(f"/actions/{quote(command_id, safe='')}", request)

    def cancel(self, command_id):
        return self.post(f"/control/cancel/{quote(command_id, safe='')}")
