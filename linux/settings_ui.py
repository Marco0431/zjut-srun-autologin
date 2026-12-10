"""On-demand Tk settings. The monitor never imports tkinter."""
import copy
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

import local_store as store


def open_settings():
    from campus_login import control, start_detached
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise RuntimeError("无法打开图形会话。可用 configure 设置学校，再运行 monitor。") from exc
    root.title("校园网自动登录设置")
    root.minsize(580, 420)
    root.columnconfigure(0, weight=1)
    root.rowconfigure(0, weight=1)
    frame = ttk.Frame(root, padding=14)
    frame.grid(sticky="nsew")
    frame.columnconfigure(1, weight=1)
    frame.rowconfigure(9, weight=1)
    config = store.read_config()
    selected = None
    hydrated = False
    password_dirty = False
    before_autostart = store.is_autostart()
    school, address, username, password = [tk.StringVar(root) for _ in range(4)]
    remember = tk.BooleanVar(root, True)
    reveal = tk.BooleanVar(root, True)
    autostart = tk.BooleanVar(root, before_autostart)
    hint = tk.StringVar(root)
    start = tk.StringVar(root, store.format_time(config["start"]))
    end = tk.StringVar(root, store.format_time(config["end"]))

    def label(row, text):
        ttk.Label(frame, text=text).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=4)

    def warning(exc):
        messagebox.showerror("校园网自动登录", str(exc), parent=root)

    def mark_dirty(*_):
        nonlocal password_dirty
        if not hydrated:
            password_dirty = True

    password.trace_add("write", mark_dirty)

    def show_password():
        password_entry.configure(show="" if reveal.get() else "●")
        toggle.configure(text="隐藏" if reveal.get() else "显示")

    def read_selected_password():
        nonlocal hydrated, password_dirty
        hydrated = True
        try:
            password.set("")
            available = selected and remember.get()
            password_entry.configure(state="normal" if available else "disabled")
            toggle.configure(state="normal" if available else "disabled")
            if available and selected["slot"]:
                try:
                    password.set(store.keyring("lookup", selected, selected["slot"]))
                    hint.set("密码已保存在系统密钥环。留空沿用，输入新密码可替换。")
                except ValueError:
                    hint.set("密码暂时无法读取。请解锁密钥环或输入新密码。")
            elif available:
                hint.set("记住密码需要系统密钥环。")
            elif selected:
                hint.set("保存后将清除本校已存密码，并暂停无人值守登录。")
            else:
                hint.set("请先新增学校。")
            show_password()
        finally:
            hydrated = False
            password_dirty = False

    def load(p):
        nonlocal selected
        selected = p
        school_box["values"] = [x["name"] for x in config["schools"]]
        school.set(p["name"] if p else "")
        address.set(p["url"] if p else "")
        username.set(p["username"] if p else "")
        remember.set(p["remember"] if p else True)
        user_entry.configure(state="normal" if p else "disabled")
        remember_box.configure(state="normal" if p else "disabled")
        read_selected_password()

    def may_switch():
        if selected and (username.get() != selected["username"] or remember.get() != selected["remember"]
                         or (password_dirty and password.get())):
            return messagebox.askokcancel("切换学校", "放弃当前学校未保存的账号修改？", parent=root)
        return True

    def switch(_):
        chosen = next((p for p in config["schools"] if p["name"] == school.get()), None)
        if not chosen or chosen is selected:
            return
        if not may_switch():
            school.set(selected["name"])
            return
        config["active"] = chosen["key"]
        load(chosen)

    def add():
        name = simpledialog.askstring("新增学校", "学校名称", parent=root)
        if not name:
            return
        url = simpledialog.askstring("新增学校", "官方深澜认证网址（保留 ac_id 参数）", parent=root)
        if not url or not may_switch():
            return
        try:
            load(store.add_school(config, name, url))
        except ValueError as exc:
            warning(exc)

    def save_settings():
        nonlocal config, before_autostart
        try:
            updated = copy.deepcopy(config)
            updated["start"], updated["end"] = store.parse_time(start.get()), store.parse_time(end.get())
            p = store.active(updated)
            new_password = password.get() if remember.get() and password_dirty else ""
            if (p and remember.get() and not p["slot"] and not new_password
                    and (not p["remember"] or username.get().strip() != p["username"])):
                raise ValueError("请输入要记住的密码，或取消“记住密码”。")
            store.save(updated, p, username.get(), remember.get(), new_password)
            config = updated
            if autostart.get() != before_autostart:
                store.set_autostart(autostart.get())
                before_autostart = autostart.get()
            control("reload")
            load(store.active(config))
            notice.set("已保存")
            return True
        except (ValueError, OSError) as exc:
            warning(exc)
            return False

    def start_monitor():
        if save_settings():
            try:
                start_detached("monitor")
                root.after(500, refresh)
            except OSError as exc:
                warning(exc)

    def stop_monitor():
        try:
            notice.set(control("stop"))
            root.after(600, refresh)
        except OSError as exc:
            warning(exc)

    def refresh():
        try:
            last = control("status")
            running.set("监控已停止" if last == "NotRunning" else "监控状态：" + last)
            file = store.state_dir() / "status.log"
            lines = file.read_text(encoding="utf-8").splitlines()[-80:] if file.exists() else []
            new_log = "\n".join(lines) or "暂无运行记录。"
            if logbox.get("1.0", "end-1c") != new_log:
                logbox.configure(state="normal")
                logbox.delete("1.0", "end")
                logbox.insert("1.0", new_log)
                logbox.see("end")
                logbox.configure(state="disabled")
        except OSError:
            running.set("暂时无法读取监控状态")

    def tick():
        refresh()
        root.after(4000, tick)

    label(0, "学校")
    school_box = ttk.Combobox(frame, state="readonly", textvariable=school)
    school_box.grid(row=0, column=1, sticky="ew", pady=4)
    school_box.bind("<<ComboboxSelected>>", switch)
    ttk.Button(frame, text="新增学校", command=add).grid(row=0, column=2, padx=(8, 0))
    label(1, "认证网址")
    ttk.Entry(frame, textvariable=address, state="readonly").grid(row=1, column=1, columnspan=2, sticky="ew")
    label(2, "账号")
    user_entry = ttk.Entry(frame, textvariable=username)
    user_entry.grid(row=2, column=1, columnspan=2, sticky="ew", pady=4)
    label(3, "密码")
    password_entry = ttk.Entry(frame, textvariable=password, exportselection=False)
    password_entry.grid(row=3, column=1, sticky="ew")

    def toggle_visibility():
        reveal.set(not reveal.get())
        show_password()

    toggle = ttk.Button(frame, text="隐藏", command=toggle_visibility)
    toggle.grid(row=3, column=2, padx=(8, 0))
    remember_box = ttk.Checkbutton(frame, text="记住密码", variable=remember, command=read_selected_password)
    remember_box.grid(row=4, column=0, sticky="w")
    ttk.Label(frame, textvariable=hint, wraplength=430).grid(row=4, column=1, columnspan=2, sticky="w", pady=5)
    label(5, "静默时段")
    times = ttk.Frame(frame)
    times.grid(row=5, column=1, columnspan=2, sticky="w")
    ttk.Entry(times, textvariable=start, width=7).pack(side="left")
    ttk.Label(times, text=" 至 ").pack(side="left")
    ttk.Entry(times, textvariable=end, width=7).pack(side="left")
    ttk.Label(times, text="  起止相同表示全天允许登录").pack(side="left")
    ttk.Checkbutton(frame, text="桌面登录时启动监控", variable=autostart).grid(row=6, column=1, sticky="w")
    ttk.Button(frame, text="保存", command=save_settings).grid(row=6, column=2, sticky="e", pady=5)
    actions = ttk.Frame(frame)
    actions.grid(row=7, column=0, columnspan=3, sticky="ew")
    ttk.Button(actions, text="启动监控", command=start_monitor).pack(side="left")
    ttk.Button(actions, text="停止监控", command=stop_monitor).pack(side="left", padx=5)
    notice = tk.StringVar(root)
    ttk.Label(actions, textvariable=notice).pack(side="right")
    running = tk.StringVar(root)
    ttk.Label(frame, textvariable=running).grid(row=8, column=0, columnspan=3, sticky="w", pady=(10, 3))
    logbox = tk.Text(frame, state="disabled", height=5, width=65, wrap="word")
    logbox.grid(row=9, column=0, columnspan=3, sticky="nsew")
    load(store.active(config))
    tick()
    root.mainloop()
