"""Goose IaC Portal: a tkinter GUI that writes Terraform, Bicep and ARM for Azure resources."""
import tkinter as tk
from tkinter import filedialog, ttk

import iac

BG, PANEL, ACCENT, INK, MUTED = "#eef6f2", "#ffffff", "#f29d38", "#24343b", "#6b7d84"
MONO = ("Consolas", 10)


def draw_goose(c, x, y, s=1.0):
    """A cartoon goose in a hard hat (it builds infrastructure). (x, y) = feet."""
    def P(*pts):
        return [v * s + (x if i % 2 == 0 else y) for i, v in enumerate(pts)]
    c.create_line(P(-8, -12, -10, 0), fill=ACCENT, width=3 * s)            # legs
    c.create_line(P(6, -12, 8, 0), fill=ACCENT, width=3 * s)
    c.create_polygon(P(-18, 0, -10, -4, -2, 0), fill=ACCENT, outline="")  # feet
    c.create_polygon(P(0, 0, 8, -4, 16, 0), fill=ACCENT, outline="")
    c.create_oval(P(-34, -46, 28, -10), fill="white", outline=INK, width=2)          # body
    c.create_polygon(P(-34, -34, -46, -40, -36, -24), fill="white", outline=INK, width=2)  # tail
    c.create_arc(P(-22, -40, 14, -18), start=200, extent=140, style="arc", outline=MUTED, width=2)  # wing
    c.create_polygon(P(12, -38, 18, -80, 30, -80, 26, -36), fill="white", outline="")  # neck
    c.create_line(P(12, -38, 18, -80), fill=INK, width=2)
    c.create_line(P(26, -36, 30, -80), fill=INK, width=2)
    c.create_oval(P(10, -98, 36, -74), fill="white", outline=INK, width=2)  # head
    c.create_polygon(P(34, -90, 50, -85, 34, -80), fill=ACCENT, outline=INK)  # beak
    c.create_oval(P(25, -91, 30, -86), fill=INK)                             # eye
    c.create_oval(P(27, -90, 28.5, -88.5), fill="white", outline="")
    c.create_arc(P(8, -108, 38, -86), start=0, extent=180, fill="#ffd23f", outline=INK, width=2)  # hard hat
    c.create_line(P(4, -97, 42, -97), fill=INK, width=3)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Goose IaC Portal")
        self.geometry("1280x800")
        self.minsize(1000, 620)
        self.configure(bg=BG)
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=INK)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("Panel.TLabel", background=PANEL)
        style.configure("Panel.TCheckbutton", background=PANEL)
        style.configure("Help.TLabel", background=PANEL, foreground=MUTED, font=("Segoe UI", 8))
        style.configure("H.TLabel", background=PANEL, font=("Segoe UI", 13, "bold"))
        style.configure("Honk.TButton", background=ACCENT, foreground="white", font=("Segoe UI", 11, "bold"))
        style.map("Honk.TButton", background=[("active", "#d9822b")])
        self.res = None
        self.inputs = {}   # field key -> getter
        self.outputs = {}  # format -> Text
        self._header()
        body = ttk.Panedwindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        body.add(self._tree(body), weight=1)
        body.add(self._form_panel(body), weight=2)
        body.add(self._output_panel(body), weight=3)
        self.say("Honk! Pick a resource on the left.")

    # ------------------------------------------------------------ layout
    def _header(self):
        c = tk.Canvas(self, height=120, bg=BG, highlightthickness=0)
        c.pack(fill="x", padx=10, pady=(6, 4))
        draw_goose(c, 70, 112, 1.0)
        c.create_text(140, 38, anchor="w", text="Goose IaC Portal", font=("Segoe UI", 22, "bold"), fill=INK)
        c.create_text(142, 70, anchor="w", text="Terraform  ·  Bicep  ·  ARM  for Azure",
                      font=("Segoe UI", 11), fill=MUTED)
        # speech bubble from the goose
        c.create_polygon(560, 16, 1240, 16, 1240, 100, 620, 100, 600, 116, 600, 100, 560, 100,
                         fill=PANEL, outline=INK, width=2)
        self.bubble = c.create_text(580, 58, anchor="w", width=640, font=("Segoe UI", 10), fill=INK)
        self.canvas = c

    def _tree(self, parent):
        f = ttk.Frame(parent, style="Panel.TFrame", padding=8)
        ttk.Label(f, text="Resources", style="H.TLabel").pack(anchor="w", pady=(0, 6))
        t = ttk.Treeview(f, show="tree", selectmode="browse")
        t.pack(fill="both", expand=True)
        self.by_id = {}
        cats = {}
        for res in iac.CATALOG:
            if res.category not in cats:
                cats[res.category] = t.insert("", "end", text=res.category, open=True)
            self.by_id[t.insert(cats[res.category], "end", text=res.name)] = res
        t.bind("<<TreeviewSelect>>", lambda e: self.pick(self.by_id.get(t.focus())))
        self.tree = t
        return f

    def _form_panel(self, parent):
        outer = ttk.Frame(parent, style="Panel.TFrame", padding=8)
        self.form_title = ttk.Label(outer, text="", style="H.TLabel")
        self.form_title.pack(anchor="w")
        self.form_notes = ttk.Label(outer, text="", style="Help.TLabel", wraplength=360)
        self.form_notes.pack(anchor="w", pady=(0, 6))
        # scrollable area for fields
        cv = tk.Canvas(outer, bg=PANEL, highlightthickness=0)
        sb = ttk.Scrollbar(outer, orient="vertical", command=cv.yview)
        self.form = ttk.Frame(cv, style="Panel.TFrame")
        self.form.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
        win = cv.create_window((0, 0), window=self.form, anchor="nw")
        cv.bind("<Configure>", lambda e: cv.itemconfigure(win, width=e.width))
        cv.configure(yscrollcommand=sb.set)
        cv.bind_all("<MouseWheel>", lambda e: cv.yview_scroll(-e.delta // 120, "units")
                    if str(e.widget).startswith(str(cv)) else None)
        bottom = ttk.Frame(outer, style="Panel.TFrame")
        bottom.pack(side="bottom", fill="x", pady=(8, 0))
        sb.pack(side="right", fill="y")
        cv.pack(side="left", fill="both", expand=True)
        ttk.Label(bottom, text="Output as:", style="Panel.TLabel").pack(side="left")
        self.fmt = {f: tk.BooleanVar(value=True) for f in iac.FORMATS}
        for f in iac.FORMATS:
            ttk.Checkbutton(bottom, text=f, variable=self.fmt[f], style="Panel.TCheckbutton").pack(side="left", padx=4)
        self.honk = ttk.Button(bottom, text="Honk! Generate", style="Honk.TButton", command=self.generate,
                               state="disabled")
        self.honk.pack(side="right")
        return outer

    def _output_panel(self, parent):
        f = ttk.Frame(parent, style="Panel.TFrame", padding=8)
        top = ttk.Frame(f, style="Panel.TFrame")
        top.pack(fill="x")
        ttk.Label(top, text="Code", style="H.TLabel").pack(side="left")
        ttk.Button(top, text="Save…", command=self.save).pack(side="right")
        ttk.Button(top, text="Copy", command=self.copy).pack(side="right", padx=4)
        self.tabs = ttk.Notebook(f)
        self.tabs.pack(fill="both", expand=True, pady=(6, 0))
        for fmt in iac.FORMATS:
            frame = ttk.Frame(self.tabs)
            text = tk.Text(frame, font=MONO, wrap="none", bg="#1f2a30", fg="#e8f1ee", insertbackground="white",
                           undo=False, padx=8, pady=6)
            ys = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
            xs = ttk.Scrollbar(frame, orient="horizontal", command=text.xview)
            text.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
            ys.pack(side="right", fill="y")
            xs.pack(side="bottom", fill="x")
            text.pack(fill="both", expand=True)
            self.tabs.add(frame, text=fmt)
            self.outputs[fmt] = text
        return f

    # ------------------------------------------------------------ behaviour
    def say(self, msg):
        self.canvas.itemconfigure(self.bubble, text=msg)

    def pick(self, res):
        if res is None:
            return
        self.res = res
        for w in self.form.winfo_children():
            w.destroy()
        self.inputs = {}
        self.form_title.configure(text=res.name)
        self.form_notes.configure(text=res.notes)
        self.form.columnconfigure(0, weight=1)
        row = 0
        for f in res.fields:
            if f.kind == "bool":
                var = tk.BooleanVar(value=bool(f.default))
                ttk.Checkbutton(self.form, text=f.label, variable=var, style="Panel.TCheckbutton").grid(
                    row=row, column=0, sticky="w", pady=(6, 0))
                self.inputs[f.key] = var.get
            else:
                ttk.Label(self.form, text=f.label + ("" if f.required else "  (optional)"),
                          style="Panel.TLabel").grid(row=row, column=0, sticky="w", pady=(6, 0))
                row += 1
                if f.kind in ("lines", "code"):
                    w = tk.Text(self.form, height=max(3 if f.kind == "lines" else 8, str(f.default).count("\n") + 2),
                                font=MONO, relief="solid", borderwidth=1, undo=True)
                    w.insert("1.0", f.default)
                    self.inputs[f.key] = lambda w=w: w.get("1.0", "end")
                elif f.kind == "multi":
                    w = ttk.Frame(self.form, style="Panel.TFrame")
                    picks = {c: tk.BooleanVar(value=c in f.default) for c in f.choices}
                    for i, (c, var) in enumerate(picks.items()):
                        ttk.Checkbutton(w, text=c, variable=var, style="Panel.TCheckbutton").grid(
                            row=i // 2, column=i % 2, sticky="w", padx=(0, 12))
                    self.inputs[f.key] = lambda picks=picks: [c for c, var in picks.items() if var.get()]
                elif f.kind == "choice":
                    var = tk.StringVar(value=f.default)
                    w = ttk.Combobox(self.form, textvariable=var, values=f.choices,
                                     state="normal" if f.editable else "readonly")
                    self.inputs[f.key] = var.get
                else:
                    var = tk.StringVar(value=str(f.default))
                    w = ttk.Entry(self.form, textvariable=var)
                    self.inputs[f.key] = var.get
                w.grid(row=row, column=0, sticky="ew", padx=(0, 6))
            if f.help:
                row += 1
                ttk.Label(self.form, text=f.help, style="Help.TLabel", wraplength=360).grid(
                    row=row, column=0, sticky="w")
            row += 1
        self.honk.configure(state="normal")
        self.show({})
        self.say(f"{res.name}, nice choice. Fill in the fields, pick formats, then press Honk!")

    def values(self):
        return {k: get() for k, get in self.inputs.items()}

    def generate(self):
        formats = [f for f in iac.FORMATS if self.fmt[f].get()]
        if not formats:
            self.say("Honk? Tick at least one output format.")
            return
        code, errors = iac.generate(self.res, self.values(), formats)
        self.show({})
        if errors:
            self.say("HONK! Fix these first:\n• " + "\n• ".join(errors[:4]) +
                     (f"\n…and {len(errors) - 4} more" if len(errors) > 4 else ""))
            return
        self.show(code)
        self.tabs.select(iac.FORMATS.index(formats[0]))
        warning = self.res.warn and self.res.warn(iac.validate(self.res, self.values())[0])
        self.say(f"Here is your {', '.join(formats)} for {self.res.name}. Copy it or save it. Honk!" +
                 (f"\nHonk, careful: {warning}" if warning else ""))

    def show(self, code):
        """Fill the code tabs. Empty dict = clear them, so stale code is never shown."""
        for fmt, text in self.outputs.items():
            text.configure(state="normal")
            text.delete("1.0", "end")
            if code:
                text.insert("1.0", code.get(fmt, f"(not selected: tick {fmt} and press Honk)"))
            text.configure(state="disabled")

    def current(self):
        fmt = iac.FORMATS[self.tabs.index("current")]
        return fmt, self.outputs[fmt].get("1.0", "end-1c")

    def copy(self):
        fmt, code = self.current()
        self.clipboard_clear()
        self.clipboard_append(code)
        self.say(f"{fmt} copied to the clipboard.")

    def save(self):
        fmt, code = self.current()
        if not code.strip() or code.startswith("(not selected"):
            self.say("Nothing to save yet. Press Honk first.")
            return
        ext = iac.EXTENSIONS[fmt]
        path = filedialog.asksaveasfilename(defaultextension=ext, initialfile="main" + ext,
                                            filetypes=[(fmt, "*" + ext), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(code)
        except OSError as e:
            self.say(f"HONK! Could not save: {e}")
            return
        self.say(f"Saved {fmt} to {path}")


if __name__ == "__main__":
    App().mainloop()
