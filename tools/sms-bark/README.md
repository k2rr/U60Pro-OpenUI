# Bark 短信转发

U60 Pro B31 收到新短信后，可以把发件人、时间和正文用 AES-256-GCM 加密，发送到自己的 iPhone。管理入口在 OpenUI 的「蜂窝 → 短信 → 短信转发 · Bark」。此版本支持 Bark 官方服务 `api.day.app`。

## 构建和安装

准备 Go 1.23 或更新版本及 Python 3，在仓库根目录运行以下命令。生成的 Linux arm64 压缩包包含转发程序、网页管理程序和三个服务脚本。

```sh
sh tools/sms-bark/build.sh
```

通过项目原有的仪表盘构建与部署流程安装本分支的网页。设备已有本版 Bark 后端时，可以直接使用短信页。首次安装后端可使用以下命令，将 `openui-router` 换成自己已配置好的设备 SSH 别名。程序放在网页目录以外，首次安装只写入程序文件。

```sh
ssh openui-router 'set -eu
    umask 077
    base=/data/u60pro
    mkdir -p "$base"
    stage=$(mktemp -d "$base/.sms-bark.XXXXXXXX")
    cleanup() { rm -rf "$stage"; }
    trap cleanup EXIT
    tar -xzf - -C "$stage"
    for f in worker web-manager watch.sh control.sh service.init; do test -x "$stage/$f"; done
    if test -e "$base/sms-bark" || test -L "$base/sms-bark"; then exit 1; fi
    mv -T "$stage" "$base/sms-bark"
' < build/sms-bark-linux-arm64.tar.gz
```

## 配对和使用

在 iPhone 的 Bark「推送加密」中选择 AES256、GCM、NoPadding，设置 32 个可打印 ASCII 字符的密钥。打开 OpenUI 的「配对设置」，输入自己的推送地址和同一把密钥。

- **保存**只保存配对。再次打开设置会显示推送地址，密钥栏留空即可沿用已保存的值。网页接口只返回配对状态和推送地址。
- **测试通知**发送一条虚构通知，用于检查 Bark 是否能接收和解密。
- **保存并启动**从当前收件箱建立起点，并启用开机启动。此后新收到的短信（包括验证码）会转发。**关闭转发**停止监听并关闭开机启动。

设备监听固件的来信事件，也会定期核对收件箱。待发队列在本地保存密文，收到 Bark 回执后才移除。回执在网络中丢失时可能重复送达。密钥和运行状态保存在设备的 `/data/u60pro/sms-bark`，目录仅 root 可读。

也可以在电脑上用 `U60_SSH_HOST=openui-router python3 tools/sms-bark/manage.py` 打开交互式管理菜单。使用单独的 OpenSSH 配置文件时，通过 `U60_SSH_CONFIG` 指定路径。

## 本地测试

以下测试使用虚构短信、临时目录和模拟传输。网页时间格式测试位于 `web-app/tools/test-sms-date.cjs`。

```sh
(cd tools/sms-bark/worker && go test ./...)
(cd tools/sms-bark/web-manager && go test ./...)
```
