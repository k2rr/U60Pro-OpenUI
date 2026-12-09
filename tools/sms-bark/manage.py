#!/usr/bin/env python3
"""Pair the local U60 with Bark and control opt-in forwarding over existing SSH."""
import getpass
import json
import os
import subprocess
from urllib.parse import urlsplit

BASE = "/data/u60pro/sms-bark"


def ssh(command, data=None):
    args = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=6"]
    if config := os.environ.get("U60_SSH_CONFIG"):
        args.extend(["-F", config])
    host = os.environ.get("U60_SSH_HOST", "u60")
    return subprocess.run([*args, "--", host, command], input=data, check=True)


def parse_device_key(raw):
    if "://" in raw:
        url = urlsplit(raw)
        if url.scheme != "https" or url.netloc != "api.day.app":
            raise ValueError("此版本使用 Bark 官方 HTTPS 服务。")
        raw = url.path.strip("/").split("/")[0]
    if (not raw.isascii() or not 8 <= len(raw) <= 128
            or not all(c.isalnum() or c in "-_" for c in raw)):
        raise ValueError("未识别出 Bark 设备 Key。")
    return raw


def pair():
    device = parse_device_key(getpass.getpass("Bark 设备 Key 或 api.day.app 推送地址（隐藏输入） ").strip())
    print("请在 iPhone 的 Bark「推送加密」中选择 AES256、GCM、NoPadding，并保存密钥。")
    key = getpass.getpass("输入 Bark 中相同的 32 字节 ASCII 加密密钥（隐藏输入） ")
    if not key.isascii() or len(key) != 32 or not key.isprintable():
        raise ValueError("AES256 加密密钥需要 32 个可打印 ASCII 字符。")
    data = json.dumps({"device_key": device, "aes_key": key}).encode()
    ssh(f"{BASE}/worker configure", data)
    print("配对已保存，转发处于关闭状态。")


def enable():
    response = input("启用后将把新收到的短信（含验证码）加密发往这台 iPhone。确认请输入「启用」 ")
    if response != "启用":
        return
    ssh(f"/bin/sh {BASE}/control.sh enable")
    print("转发已启用。首次启用以当前收件箱为起点。")


def disable():
    ssh(f"/bin/sh {BASE}/control.sh disable")
    print("已关闭短信转发和开机启动。")


def main():
    print("U60 Pro · Bark 通知")
    print("1 配对或修改密钥（仅保存）\n2 查看状态\n3 发送一条虚构测试通知\n4 启用新短信转发\n5 关闭转发\n回车退出")
    choice = input("选择 ").strip()
    if choice == "1":
        pair()
    elif choice == "2":
        ssh(f"{BASE}/worker status")
    elif choice == "3":
        if input("向已配对的 iPhone 发送一条虚构通知，请输入「测试」 ") == "测试":
            ssh(f"{BASE}/worker test")
            print("Bark 服务端已接受测试通知，实际到达请以 iPhone 显示为准。")
    elif choice == "4":
        enable()
    elif choice == "5":
        disable()
    elif choice:
        raise ValueError("请输入 1 到 5 中的一项。")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, KeyboardInterrupt, EOFError) as err:
        print("操作未完成。", str(err) if isinstance(err, ValueError) else "请检查设备连接和上方提示。")
        raise SystemExit(1)
