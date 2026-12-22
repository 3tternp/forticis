#!/usr/bin/env python3
"""Desktop front end for the CIS FortiGate audit."""
import os
import queue
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from cis_engine import audit, counts, score
from cis_report import RISKS, save_reports

REPORT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
COLOURS = {"Pass": "#1e7d45", "Fail": "#b3261e", "Manual": "#9a5b00"}
BG = "#f4f6f9"
MONO = ("Consolas", 10)


class App:
    def __init__(self, root):
        self.root = root
        self.report = None
        self.paths = {}
        self.hidden = set()
        self.results = queue.Queue()
        root.title("CIS FortiGate 7.0.x Compliance Checker")
        root.geometry("1100x760")
        root.minsize(860, 560)
        root.configure(bg=BG)
        style = ttk.Style()
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure(".", background=BG, font=("Segoe UI", 10))
        style.configure("Treeview", rowheight=26, background="white", fieldbackground="white")
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
        self._build()

    def _build(self):
        tk.Label(self.root, text="CIS FortiGate 7.0.x Compliance Checker", bg="#004080", fg="white",
                 font=("Segoe UI", 15, "bold"), pady=10).pack(fill="x")

        top = ttk.Frame(self.root, padding=(10, 8))
        top.pack(fill="x")
        self.open_button = ttk.Button(top, text="Open config and run…", command=self.choose)
        self.open_button.pack(side="left")
        self.redact = tk.BooleanVar()
        ttk.Checkbutton(top, text="Remove IPs from reports", variable=self.redact).pack(side="left", padx=10)
        self.html_button = ttk.Button(top, text="Open HTML report", command=self.open_html, state="disabled")
        self.html_button.pack(side="right")
        self.folder_button = ttk.Button(top, text="Reports folder", command=self.open_folder, state="disabled")
        self.folder_button.pack(side="right", padx=6)

        summary = ttk.Frame(self.root, padding=(10, 0))
        summary.pack(fill="x")
        self.cards = {}
        for name in ("Score", "Fail", "Manual", "Pass"):
            label = tk.Label(summary, text=f"–\n{name}", bg="white", fg=COLOURS.get(name, "#17202a"),
                             font=("Segoe UI", 13, "bold"), width=12, pady=6, relief="solid", bd=1)
            label.pack(side="left", padx=(0, 8))
            self.cards[name] = label
        self.status = ttk.Label(summary, text="Choose a FortiGate configuration backup to start.", wraplength=480)
        self.status.pack(side="left", padx=8)

        filters = ttk.Frame(self.root, padding=(10, 8))
        filters.pack(fill="x")
        ttk.Label(filters, text="Search").pack(side="left")
        self.search = tk.StringVar()
        ttk.Entry(filters, textvariable=self.search, width=28).pack(side="left", padx=(4, 10))
        self.status_filter = tk.StringVar(value="All statuses")
        self.risk_filter = tk.StringVar(value="All risks")
        for var, values in ((self.status_filter, ("All statuses", "Fail", "Manual", "Pass")),
                            (self.risk_filter, ("All risks",) + RISKS)):
            ttk.Combobox(filters, textvariable=var, values=values, state="readonly", width=13).pack(side="left", padx=4)
        self.hide_pass = tk.BooleanVar()
        self.show_hidden = tk.BooleanVar()
        self.show_evidence = tk.BooleanVar(value=True)
        ttk.Checkbutton(filters, text="Hide passed", variable=self.hide_pass).pack(side="left", padx=6)
        ttk.Checkbutton(filters, text="Show hidden", variable=self.show_hidden).pack(side="left", padx=6)
        ttk.Checkbutton(filters, text="Evidence panel", variable=self.show_evidence,
                        command=self.toggle_evidence).pack(side="right")
        for var in (self.search, self.status_filter, self.risk_filter, self.hide_pass, self.show_hidden):
            var.trace_add("write", lambda *_: self.refresh())

        self.panes = ttk.PanedWindow(self.root, orient="vertical")
        self.panes.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        table = ttk.Frame(self.panes)
        columns = (("status", "Status", 80), ("id", "ID", 90), ("title", "Title", 420),
                   ("risk", "Risk", 80), ("domain", "Domain", 190))
        self.tree = ttk.Treeview(table, columns=[c[0] for c in columns], show="headings", selectmode="browse")
        for key, heading, width in columns:
            self.tree.heading(key, text=heading)
            self.tree.column(key, width=width, stretch=key == "title")
        for name, colour in COLOURS.items():
            self.tree.tag_configure(name, foreground=colour)
        self.tree.tag_configure("hidden", foreground="#999999")
        bar = ttk.Scrollbar(table, command=self.tree.yview)
        self.tree.configure(yscrollcommand=bar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        bar.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda _: self.show_detail())
        self.panes.add(table, weight=3)

        self.detail = ttk.Frame(self.panes)
        actions = ttk.Frame(self.detail)
        actions.pack(fill="x", pady=4)
        ttk.Label(actions, text="Finding and evidence", font=("Segoe UI", 11, "bold")).pack(side="left")
        self.hide_button = ttk.Button(actions, text="Hide finding", command=self.toggle_hidden, state="disabled")
        self.hide_button.pack(side="right")
        self.text = tk.Text(self.detail, height=14, wrap="word", bg="white", font=("Segoe UI", 10), padx=10, pady=8)
        scroll = ttk.Scrollbar(self.detail, command=self.text.yview)
        self.text.configure(yscrollcommand=scroll.set, state="disabled")
        scroll.pack(side="right", fill="y")
        self.text.pack(fill="both", expand=True)
        self.text.tag_configure("head", font=("Segoe UI", 11, "bold"), spacing3=4)
        self.text.tag_configure("label", font=("Segoe UI", 10, "bold"))
        self.text.tag_configure("code", font=MONO, background="#f7f9fb", wrap="none")
        self.text.tag_configure("hit", font=MONO + ("bold",), background="#fff1b8", wrap="none")
        self.panes.add(self.detail, weight=2)

    # ---------- running
    def choose(self):
        path = filedialog.askopenfilename(
            title="Select FortiGate configuration", filetypes=(("Configuration", "*.conf *.cfg *.txt"), ("All files", "*")))
        if path:
            self.run(path)

    def run(self, path):
        self.open_button.configure(state="disabled")
        self.status.configure(text=f"Auditing {os.path.basename(path)}…")
        redact = self.redact.get()

        def work():
            try:
                report = audit(path, redact)
                self.results.put((report, save_reports(report, REPORT_DIR), None))
            except Exception as error:  # shown to the user in done()
                self.results.put((None, None, error))

        threading.Thread(target=work, daemon=True).start()
        self.root.after(100, self.done)

    def done(self):
        try:
            report, paths, error = self.results.get_nowait()
        except queue.Empty:
            self.root.after(100, self.done)
            return
        self.open_button.configure(state="normal")
        if error:
            self.status.configure(text="Audit failed.")
            messagebox.showerror("Audit failed", str(error))
            return
        self.report, self.paths, self.hidden = report, paths, set()
        n = counts(report["findings"])
        self.cards["Score"].configure(text=f"{score(report['findings'])}%\nScore")
        for name in ("Fail", "Manual", "Pass"):
            self.cards[name].configure(text=f"{n[name]}\n{name}")
        self.status.configure(text=f"{report['host']} · {report['source']} · HTML, CSV and TXT saved in reports/")
        self.html_button.configure(state="normal")
        self.folder_button.configure(state="normal")
        self.refresh()

    # ---------- display
    def refresh(self):
        if not self.report:
            return
        selected = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        query = self.search.get().strip().lower()
        order = {"Fail": 0, "Manual": 1, "Pass": 2}
        for f in sorted(self.report["findings"], key=lambda f: (order[f["status"]], RISKS.index(f["risk"]))):
            hidden = f["id"] in self.hidden
            haystack = " ".join([f["id"], f["title"], f["domain"], f["description"], *f["notes"],
                                 *(row[1] for row in f["evidence"])]).lower()
            if (self.status_filter.get() not in ("All statuses", f["status"])
                    or self.risk_filter.get() not in ("All risks", f["risk"])
                    or (self.hide_pass.get() and f["status"] == "Pass")
                    or (hidden and not self.show_hidden.get())
                    or query not in haystack):
                continue
            self.tree.insert("", "end", iid=f["id"], tags=("hidden" if hidden else f["status"],),
                             values=(f["status"], f["id"], f["title"], f["risk"], f["domain"]))
        rows = self.tree.get_children()
        keep = selected[0] if selected and selected[0] in rows else (rows[0] if rows else None)
        if keep:
            self.tree.selection_set(keep)
            self.tree.see(keep)
        self.show_detail()

    def current(self):
        selected = self.tree.selection()
        if not (self.report and selected):
            return None
        return next(f for f in self.report["findings"] if f["id"] == selected[0])

    def show_detail(self):
        f = self.current()
        t = self.text
        t.configure(state="normal")
        t.delete("1.0", "end")
        self.hide_button.configure(state="normal" if f else "disabled",
                                   text="Unhide finding" if f and f["id"] in self.hidden else "Hide finding")
        if f:
            t.insert("end", f"{f['id']}  {f['title']}  [{f['status']} · {f['risk']}]\n", "head")
            t.insert("end", "Evidence\n", "label")
            for note in f["notes"]:
                t.insert("end", f"• {note}\n")
            previous = None
            for number, line, hit in f["evidence"]:
                if previous is not None and number > previous + 1:
                    t.insert("end", "      ⋯\n", "code")
                t.insert("end", f"{number:>6} │ {line}\n", "hit" if hit else "code")
                previous = number
            if not f["evidence"] and not f["notes"]:
                t.insert("end", "No matching config lines.\n")
            for label, key in (("Description", "description"), ("Business impact", "impact"),
                               ("Remediation", "remediation"), ("Fix type", "fix")):
                t.insert("end", f"\n{label}: ", "label")
                t.insert("end", f[key])
        t.configure(state="disabled")

    def toggle_evidence(self):
        if self.show_evidence.get():
            self.panes.add(self.detail, weight=2)
        else:
            self.panes.forget(self.detail)

    def toggle_hidden(self):
        f = self.current()
        if f:
            self.hidden ^= {f["id"]}
            self.refresh()

    def open_html(self):
        webbrowser.open(Path(self.paths["html"]).as_uri())

    def open_folder(self):
        webbrowser.open(Path(REPORT_DIR).as_uri())


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
