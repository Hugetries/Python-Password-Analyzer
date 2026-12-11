"""Desktop window for the password analyzer: live strength meter, checklist and tips.

Run: python password_gui.py   (standard library only: tkinter ships with Python)
"""
import threading
import tkinter as tk
from tkinter import ttk

from password_analyzer import STORAGE_NOTE, evaluate, hibp_breach_count

# Red to green by level 0-4. Every colour is paired with text, so colour is never the only signal.
LEVEL_COLOURS = ["#c62828", "#e64a19", "#f9a825", "#7cb342", "#2e7d32"]
EMPTY = "#e0e0e0"
GOOD, BAD, MUTED = "#2e7d32", "#c62828", "#666666"
FONT = "Segoe UI"


class App:
    def __init__(self, root):
        self.root = root
        self.checking = False
        root.title("Password Strength Checker")
        root.minsize(460, 0)

        frm = ttk.Frame(root, padding=20)
        frm.pack(fill="both", expand=True)

        ttk.Label(frm, text="How strong is your password?", font=(FONT, 16, "bold")).pack(anchor="w")
        ttk.Label(frm, text="Results update as you type. Nothing is saved or sent.",
                  foreground=MUTED).pack(anchor="w", pady=(2, 12))

        row = ttk.Frame(frm)
        row.pack(fill="x")
        self.pwd = tk.StringVar()
        self.pwd.trace_add("write", lambda *_: self.refresh())
        self.entry = ttk.Entry(row, textvariable=self.pwd, show="•", font=(FONT, 12))
        self.entry.pack(side="left", fill="x", expand=True, ipady=4)
        self.show = tk.BooleanVar()
        ttk.Checkbutton(row, text="Show", variable=self.show,
                        command=lambda: self.entry.config(show="" if self.show.get() else "•")
                        ).pack(side="left", padx=(8, 0))

        self.meter = tk.Canvas(frm, height=10, highlightthickness=0)
        self.meter.pack(fill="x", pady=(14, 6))
        self.meter.bind("<Configure>", lambda _: self.draw_meter())
        self.verdict = ttk.Label(frm, font=(FONT, 12, "bold"), wraplength=420)
        self.verdict.pack(anchor="w")
        self.detail = ttk.Label(frm, foreground=MUTED, wraplength=420)
        self.detail.pack(anchor="w")

        ttk.Label(frm, text="Checklist", font=(FONT, 10, "bold")).pack(anchor="w", pady=(16, 4))
        self.checks = [ttk.Label(frm, font=(FONT, 10)) for _ in evaluate("")["checks"]]
        for lbl in self.checks:
            lbl.pack(anchor="w")

        self.tips_title = ttk.Label(frm, text="How to improve", font=(FONT, 10, "bold"))
        self.tips = ttk.Label(frm, wraplength=420, justify="left")

        self.breach_row = ttk.Frame(frm)
        self.breach_row.pack(fill="x", pady=(16, 0))
        self.breach_btn = ttk.Button(self.breach_row, text="Check data breaches", command=self.check_breaches)
        self.breach_btn.pack(side="left")
        self.breach_result = ttk.Label(self.breach_row, wraplength=280, justify="left")
        self.breach_result.pack(side="left", padx=(10, 0))
        ttk.Label(frm, text="Breach check sends only the first 5 characters of the password's "
                            "SHA-1 hash to haveibeenpwned.com, never the password.",
                  foreground=MUTED, wraplength=420, font=(FONT, 8)).pack(anchor="w", pady=(4, 0))

        ttk.Separator(frm).pack(fill="x", pady=12)
        ttk.Label(frm, text=STORAGE_NOTE, foreground=MUTED, wraplength=420, font=(FONT, 8)).pack(anchor="w")

        root.bind("<Return>", lambda _: self.check_breaches())
        root.bind("<Escape>", lambda _: self.pwd.set(""))
        self.entry.focus_set()
        self.refresh()

    def refresh(self):
        pwd = self.pwd.get()
        self.breach_result.config(text="")
        self.breach_btn.state(["!disabled"] if pwd and not self.checking else ["disabled"])
        if not pwd:
            self.level = None
            self.verdict.config(text="Start typing a password", foreground=MUTED)
            self.detail.config(text="")
            for lbl, (text, _) in zip(self.checks, evaluate("")["checks"]):
                lbl.config(text=f"○  {text}", foreground=MUTED)
            self.tips_title.pack_forget()
            self.tips.pack_forget()
        else:
            r = evaluate(pwd)
            self.level = r["level"]
            self.verdict.config(text=r["verdict"], foreground=LEVEL_COLOURS[r["level"]])
            # Entropy is an upper bound; next to "common password" it only confuses.
            bits = "" if r["level"] == 0 else f"   ·   {r['entropy']} bits of entropy"
            self.detail.config(text=f"Time to crack: {r['crack_time']}{bits}")
            for lbl, (text, ok) in zip(self.checks, r["checks"]):
                lbl.config(text=f"{'✔' if ok else '✘'}  {text}", foreground=GOOD if ok else BAD)
            if r["tips"]:
                self.tips.config(text="\n".join(f"•  {t}" for t in r["tips"]))
                self.tips_title.pack(anchor="w", pady=(16, 4), before=self.breach_row)
                self.tips.pack(anchor="w", before=self.breach_row)
            else:
                self.tips_title.pack_forget()
                self.tips.pack_forget()
        self.draw_meter()

    def draw_meter(self):
        c = self.meter
        c.delete("all")
        width, gap = c.winfo_width(), 4
        seg = (width - gap * 4) / 5
        for i in range(5):
            filled = self.level is not None and i <= self.level
            x = i * (seg + gap)
            c.create_rectangle(x, 0, x + seg, 10, width=0,
                               fill=LEVEL_COLOURS[self.level] if filled else EMPTY)

    def check_breaches(self):
        pwd = self.pwd.get()
        if not pwd or self.checking:
            return
        self.checking = True
        self.breach_btn.state(["disabled"])
        self.breach_btn.config(text="Checking…")
        box = {}

        def work():  # network call off the UI thread so the window never freezes
            try:
                box["count"] = hibp_breach_count(pwd)
            except OSError as e:
                box["error"] = e

        worker = threading.Thread(target=work, daemon=True)
        worker.start()

        def poll():  # tkinter is not thread-safe: read the result back on the UI thread
            if worker.is_alive():
                self.root.after(100, poll)
                return
            self.checking = False
            self.breach_btn.config(text="Check data breaches")
            self.breach_btn.state(["!disabled"] if self.pwd.get() else ["disabled"])
            if self.pwd.get() != pwd:
                return  # user kept typing: result is for an old password
            if "error" in box:
                self.breach_result.config(text="Couldn't check. Are you online?", foreground=MUTED)
            elif box["count"]:
                self.breach_result.config(
                    text=f"Found in {box['count']:,} breaches. Don't use this password.", foreground=BAD)
            else:
                self.breach_result.config(text="Not found in known breaches.", foreground=GOOD)

        poll()


def main():
    try:  # sharp text on high-DPI Windows screens
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (ImportError, AttributeError, OSError):
        pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
