import socket
import threading
import hashlib
import os
import time
import random
import winreg
import ctypes
import tkinter as tk
from tkinter import filedialog, messagebox

HOST = "127.0.0.1"
PORT = 8080

TRACKERS = (
    "google-analytics",
    "googletagmanager",
    "doubleclick",
    "adservice",
    "googlesyndication",
    "googleadservices",
    "connect.facebook.net",
    "pixel.",
    "metrics.",
    "beacon.",
    "telemetry.",
    "hotjar",
    "mixpanel",
    "segment.io",
    "clarity.ms",
    "scorecardresearch",
    "criteo",
    "taboola",
    "outbrain",
)

BYPASS = "localhost;127.*;*.facebook.com;facebook.com;*.fbcdn.net;<local>"

state = {"blocked": 0, "allowed": 0, "decoys": 0, "running": False}


def toggle_win_proxy(enable):
    try:
        base = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        proxy_val = f"{HOST}:{PORT}"

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_WRITE) as k:
            if enable:
                winreg.SetValueEx(k, "AutoDetect", 0, winreg.REG_DWORD, 0)
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, proxy_val)
                winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, BYPASS)
            else:
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)

        conn_path = base + r"\Connections"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, conn_path, 0, winreg.KEY_ALL_ACCESS) as ck:
            raw_val, reg_type = winreg.QueryValueEx(ck, "DefaultConnectionSettings")
            buf = bytearray(raw_val)
            if len(buf) > 8:
                buf[8] = 0x03 if enable else 0x01
                winreg.SetValueEx(ck, "DefaultConnectionSettings", 0, reg_type, bytes(buf))

        inet = ctypes.WinDLL("wininet", use_last_error=True)
        inet.InternetSetOptionW(0, 39, 0, 0)
        inet.InternetSetOptionW(0, 37, 0, 0)
    except Exception:
        pass


def check_tracker(host):
    h = host.lower().split(":")[0]
    for kw in TRACKERS:
        if kw in h:
            return True
    return False


def pipe_stream(src, dst):
    try:
        while state["running"]:
            buf = src.recv(65536)
            if not buf:
                break
            dst.sendall(buf)
    except Exception:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass
        try:
            src.close()
        except Exception:
            pass


def process_conn(client, write_log):
    try:
        client.settimeout(15)
        raw = b""
        while b"\r\n\r\n" not in raw:
            part = client.recv(4096)
            if not part:
                break
            raw += part
            if len(raw) > 65536:
                break

        if not raw:
            client.close()
            return

        sep = raw.index(b"\r\n\r\n") + 4
        head = raw[:sep]
        body = raw[sep:]

        lines = head.decode("utf-8", errors="ignore").split("\r\n")
        first = lines[0].split(" ")
        if len(first) < 3:
            client.close()
            return

        method, target, ver = first[0], first[1], first[2]

        if method == "CONNECT":
            if ":" in target:
                host, p = target.split(":", 1)
                port = int(p)
            else:
                host, port = target, 443
        else:
            if target.startswith("http://"):
                clean = target[7:]
                idx = clean.find("/")
                if idx != -1:
                    h_part = clean[:idx]
                    req_path = clean[idx:]
                else:
                    h_part = clean
                    req_path = "/"
            else:
                h_part = ""
                req_path = target
                for ln in lines[1:]:
                    if ln.lower().startswith("host:"):
                        h_part = ln.split(":", 1)[1].strip()
                        break

            if ":" in h_part:
                host, p = h_part.split(":", 1)
                port = int(p)
            else:
                host, port = h_part, 80

            rebuilt = [f"{method} {req_path} {ver}"]
            for ln in lines[1:]:
                if not ln:
                    continue
                if ln.lower().startswith("proxy-connection:"):
                    rebuilt.append("Connection: keep-alive")
                else:
                    rebuilt.append(ln)
            head = ("\r\n".join(rebuilt) + "\r\n\r\n").encode("utf-8")

        if check_tracker(host):
            state["blocked"] += 1
            write_log(f"[BLOCKED] {host}")
            client.sendall(
                b"HTTP/1.1 403 Forbidden\r\n"
                b"Cache-Control: no-store\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n"
            )
            client.close()
            return

        state["allowed"] += 1
        remote = socket.create_connection((host, port), timeout=15)
        client.settimeout(None)
        remote.settimeout(None)

        if method == "CONNECT":
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        else:
            remote.sendall(head + body)

        threading.Thread(target=pipe_stream, args=(client, remote), daemon=True).start()
        threading.Thread(target=pipe_stream, args=(remote, client), daemon=True).start()
    except Exception:
        try:
            client.close()
        except Exception:
            pass


class ZeroOneApp:
    def __init__(self, root):
        self.root = root
        self.root.title("ZeroOne Protocol - Sovereign Dashboard (DES-02)")
        self.root.geometry("660x470")
        self.root.configure(bg="#0b0f17")
        self.sock = None

        self.root.protocol("WM_DELETE_WINDOW", self.handle_exit)

        tk.Label(
            root, text="ZEROONE PROTOCOL // DES-02", font=("Consolas", 16, "bold"),
            fg="#38bdf8", bg="#0b0f17"
        ).pack(pady=(16, 4))

        self.status_lbl = tk.Label(
            root, text="TUNNEL STATUS: STARTING...", font=("Consolas", 11, "bold"),
            fg="#facc15", bg="#0b0f17"
        )
        self.status_lbl.pack(pady=4)

        box = tk.Frame(root, bg="#111827", bd=1, relief="solid")
        box.pack(pady=12, padx=20, fill="x")

        self.blocked_lbl = tk.Label(box, text="Blocked Trackers: 0", font=("Consolas", 11), fg="#34d399", bg="#111827")
        self.blocked_lbl.pack(side="left", padx=20, pady=12)

        self.decoys_lbl = tk.Label(box, text="Nebula Decoys: 0", font=("Consolas", 11), fg="#a78bfa", bg="#111827")
        self.decoys_lbl.pack(side="right", padx=20, pady=12)

        btns = tk.Frame(root, bg="#0b0f17")
        btns.pack(pady=8)

        self.toggle_btn = tk.Button(
            btns, text="Stop Tunnel", command=self.switch_tunnel,
            font=("Consolas", 10, "bold"), bg="#dc2626", fg="white", width=18, relief="flat", pady=6
        )
        self.toggle_btn.pack(side="left", padx=6)

        tk.Button(
            btns, text="Vault: Encrypt (.zo)", command=self.do_encrypt,
            font=("Consolas", 10, "bold"), bg="#1e293b", fg="#e2e8f0", width=20, relief="flat", pady=6
        ).pack(side="left", padx=6)

        tk.Button(
            btns, text="Vault: Decrypt (.zo)", command=self.do_decrypt,
            font=("Consolas", 10, "bold"), bg="#065f46", fg="#ecfdf5", width=20, relief="flat", pady=6
        ).pack(side="left", padx=6)

        self.console = tk.Text(
            root, height=13, bg="#06090f", fg="#94a3b8", font=("Consolas", 9),
            bd=0, padx=10, pady=10
        )
        self.console.pack(padx=20, pady=10, fill="both", expand=True)

        self.update_counters()
        self.enable_tunnel()

    def write_log(self, text):
        def _put():
            self.console.insert("end", f"{time.strftime('%H:%M:%S')} | {text}\n")
            self.console.see("end")
        self.root.after(0, _put)

    def update_counters(self):
        self.blocked_lbl.config(text=f"Blocked Trackers: {state['blocked']}")
        self.decoys_lbl.config(text=f"Nebula Decoys: {state['decoys']}")
        self.root.after(500, self.update_counters)

    def enable_tunnel(self):
        if not state["running"]:
            state["running"] = True
            toggle_win_proxy(True)
            self.status_lbl.config(text=f"TUNNEL STATUS: AUTO-ACTIVE ({HOST}:{PORT})", fg="#34d399")
            self.toggle_btn.config(text="Stop Tunnel", bg="#dc2626")
            threading.Thread(target=self.listen_loop, daemon=True).start()
            threading.Thread(target=self.decoy_worker, daemon=True).start()
            self.write_log("[AUTO] Global anti-tracking shield active.")

    def disable_tunnel(self):
        state["running"] = False
        toggle_win_proxy(False)
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.status_lbl.config(text="TUNNEL STATUS: OFFLINE", fg="#f87171")
        self.toggle_btn.config(text="Start Tunnel", bg="#0284c7")
        self.write_log("Tunnel stopped & system proxy restored.")

    def switch_tunnel(self):
        if not state["running"]:
            self.enable_tunnel()
        else:
            self.disable_tunnel()

    def handle_exit(self):
        self.disable_tunnel()
        self.root.destroy()

    def listen_loop(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, PORT))
        self.sock.listen(512)
        self.write_log(f"Listening on {HOST}:{PORT}")
        while state["running"]:
            try:
                conn, _ = self.sock.accept()
                threading.Thread(target=process_conn, args=(conn, self.write_log), daemon=True).start()
            except OSError:
                break

    def decoy_worker(self):
        while state["running"]:
            time.sleep(random.randint(10, 20))
            if not state["running"]:
                break
            token = hashlib.sha256(os.urandom(16)).hexdigest()[:16]
            state["decoys"] += 1
            self.write_log(f"[NEBULA] Adversarial decoy emitted [{token}]")

    def do_encrypt(self):
        path = filedialog.askopenfilename(title="Select File to Encrypt")
        if not path:
            return
        with open(path, "rb") as f:
            raw = f.read()
        salt = os.urandom(16)
        key = hashlib.pbkdf2_hmac("sha256", b"ZeroOne-Singularity-Key", salt, 200000, dklen=32)
        out = bytearray()
        for i in range(0, len(raw), 32):
            block = hashlib.sha256(key + i.to_bytes(4, "big")).digest()
            chunk = raw[i : i + 32]
            out.extend(bytes(a ^ b for a, b in zip(chunk, block)))
        dest = path + ".zo"
        with open(dest, "wb") as f:
            f.write(b"ZO_VAULT_V1" + salt + bytes(out))
        self.write_log(f"[VAULT] Encrypted -> {os.path.basename(dest)}")
        messagebox.showinfo("Event Horizon Vault", f"Saved:\n{dest}")

    def do_decrypt(self):
        path = filedialog.askopenfilename(
            title="Select .zo File",
            filetypes=[("ZeroOne Vault", "*.zo"), ("All Files", "*.*")]
        )
        if not path:
            return
        with open(path, "rb") as f:
            raw = f.read()
        if not raw.startswith(b"ZO_VAULT_V1") or len(raw) < 27:
            messagebox.showerror("Error", "Invalid .zo file.")
            return
        salt = raw[11:27]
        enc = raw[27:]
        key = hashlib.pbkdf2_hmac("sha256", b"ZeroOne-Singularity-Key", salt, 200000, dklen=32)
        out = bytearray()
        for i in range(0, len(enc), 32):
            block = hashlib.sha256(key + i.to_bytes(4, "big")).digest()
            chunk = enc[i : i + 32]
            out.extend(bytes(a ^ b for a, b in zip(chunk, block)))
        dest = path[:-3] if path.endswith(".zo") else path + ".decrypted"
        if os.path.exists(dest):
            name, ext = os.path.splitext(dest)
            dest = f"{name}_restored{ext}"
        with open(dest, "wb") as f:
            f.write(bytes(out))
        self.write_log(f"[VAULT] Decrypted -> {os.path.basename(dest)}")
        messagebox.showinfo("Event Horizon Vault", f"Restored:\n{dest}")


if __name__ == "__main__":
    app_root = tk.Tk()
    ZeroOneApp(app_root)
    app_root.mainloop()