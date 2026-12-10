"""Optional desktop indicator. Headless monitoring does not load GTK."""

import os
import threading


def start_indicator(on_settings, on_autostart, on_quit, is_autostart):
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return None
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        gi.require_version("AyatanaAppIndicator3", "0.1")
        from gi.repository import AyatanaAppIndicator3 as Indicator, GLib, Gtk
    except (ImportError, ValueError):
        return None

    stopping = threading.Event()

    def serve():
        if not Gtk.init_check()[0] or stopping.is_set():
            return
        icon = Indicator.Indicator.new("srun-campus-login", "network-wired",
                                       Indicator.IndicatorCategory.APPLICATION_STATUS)
        menu = Gtk.Menu()
        settings = Gtk.MenuItem.new_with_label("学校与账号")
        startup = Gtk.CheckMenuItem.new_with_label("登录桌面时自动启动")
        quit_item = Gtk.MenuItem.new_with_label("退出自动登录")

        def refresh(*_):
            startup.handler_block(toggle_handler)
            try:
                startup.set_active(bool(is_autostart()))
            finally:
                startup.handler_unblock(toggle_handler)

        def toggle(item):
            try:
                on_autostart(item.get_active())
            finally:
                refresh()

        settings.connect("activate", lambda _: on_settings())
        toggle_handler = startup.connect("toggled", toggle)
        quit_item.connect("activate", lambda _: on_quit())
        menu.connect("show", refresh)
        for item in (settings, startup, Gtk.SeparatorMenuItem(), quit_item):
            menu.append(item)
        refresh()
        menu.show_all()
        icon.set_menu(menu)
        icon.set_status(Indicator.IndicatorStatus.ACTIVE)
        if not stopping.is_set():
            Gtk.main()
        icon.set_status(Indicator.IndicatorStatus.PASSIVE)
        menu.destroy()

    thread = threading.Thread(target=serve, name="desktop-indicator", daemon=True)
    thread.start()

    class Handle:
        def close(self):
            stopping.set()
            if thread.is_alive():
                GLib.idle_add(Gtk.main_quit)
                if thread is not threading.current_thread():
                    thread.join(timeout=2)

    return Handle()
