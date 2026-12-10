# 浙江工业大学自动登录（适配深澜 SRun）

在校园网离线时，用本机保存的账号登录。适用于浙江工业大学及使用兼容深澜账号密码门户的学校。首次启动时学校列表为空，请连接校园网，复制自己平时使用的认证页地址。每所学校分别配置，程序不会主动注销校园网会话。

## Windows

1. 在本仓库的 **Releases** 下载 Windows x64 压缩包，解压到准备长期存放的目录，双击 `SRunCampusLogin.exe`。
2. 在「学校与账号」点「新增学校」，填写名称和认证页完整网址。有 `ac_id` 时保留该参数，例如 `https://portal.example.edu/srun_portal_pc?ac_id=7`。账号需要运营商后缀时，请一并填写。
3. 输入密码，勾选「记住密码」，点本栏的「保存」。以后打开设置会显示当前学校的已存密码，点「隐藏」可以遮住。取消记住并保存，会清除该校密码并暂停该校自动登录。

双击托盘图标打开设置与日志，右键可切换登录 Windows 后自启，或退出监控。密码由当前 Windows 用户的 DPAPI 加密。程序和数据分开存放，用户数据目录为 `%LOCALAPPDATA%\SRunCampusLogin`。

## Linux

从 Releases 下载 Linux 压缩包并解压，进入含 `campus_login.py` 的目录运行：

```sh
python3 campus_login.py settings
```

在设置中添加学校、保存账号，然后点「启动监控」。桌面版使用 Tk，记住密码需要已经解锁的 Secret Service 密钥环和 `secret-tool`。在 Ubuntu 24.04 上，可安装桌面所需组件：

```sh
sudo apt install python3-tk libsecret-tools gnome-keyring
```

把程序放在固定位置后，可运行 `python3 campus_login.py install-desktop` 创建应用菜单入口。托盘菜单需要桌面支持 AppIndicator，以及 Python GObject 与 Ayatana AppIndicator 绑定；Ubuntu 对应包为 `python3-gi` 和 `gir1.2-ayatanaappindicator3-0.1`。没有托盘的桌面也可以通过应用菜单打开设置。[Ubuntu 软件包说明](https://packages.ubuntu.com/noble/gir1.2-ayatanaappindicator3-0.1)

常用命令：

```sh
python3 campus_login.py --help
python3 campus_login.py check     # 只检查在线状态
python3 campus_login.py monitor   # 在前台运行监控
python3 campus_login.py status    # 查询监控状态
python3 campus_login.py stop      # 停止监控，保留已建立的连接
```

在无桌面的机器上，可以只配置当前学校和账号，再在终端输入一次密码：

```sh
python3 campus_login.py configure --school "我的学校" --url 'https://portal.example.edu/srun_portal_pc?ac_id=7' --username 'your-account'
python3 campus_login.py monitor --session-password
```

该模式仅在本次监控进程内使用密码，退出后需重新输入。保存的 Linux 配置默认在 `~/.config/srun-campus-login/`，运行日志在 `~/.local/state/srun-campus-login/`。

## 检查时间和兼容范围

默认静默时段为本地时间 **00:30–08:00**。电脑开机、用户已登录且监控正在运行时，08:00 恢复检查，此后每 5 分钟检查。可根据学校规定修改静默时间。已在线时跳过登录。程序确认门户报告离线、外网探测也失败后，才会尝试登录。账号被拒绝后暂停自动尝试。

适配同源、IPv4、使用 SRBX1 的深澜账号密码页面。含图形或短信验证码、跳转统一身份认证、要求确认新协议的页面，请先在学校官网完成相应步骤。切换学校只使用所选配置。网络状态探测不携带校园网凭据。

## 源码

- `windows/` 包含原生 Win32 托盘、设置、DPAPI 存储、WinHTTP 和登录报文生成代码。安装 Visual Studio C++ x64 生成工具及 Windows SDK 后，在仓库根目录运行 `windows\build.cmd`，产物位于 `windows\build\SRunCampusLogin.exe`。
- `linux/` 包含桌面设置、命令行监控、XDG 配置与密钥环访问，以及 Python 实现的网络协议。
- `third_party/nlohmann/` 是 Windows 版本使用的 nlohmann/json 3.12.0，附上游许可证。

Windows 测试运行 `windows\tests\run.cmd`（需要 Node.js），Linux 测试运行 `python3 -m unittest discover -s tests -v`。测试使用合成账号和本机模拟门户。

此项目由使用者维护，非学校官方客户端。
