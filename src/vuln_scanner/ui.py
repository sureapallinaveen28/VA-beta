"""A simple GUI for the vulnerability scanner."""

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
from typing import Optional

from .loader import load_vulnerabilities
from .core import scan


class VulnerabilityScannerUI:
    """A minimal Tkinter-based UI for running scans."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Vulnerability Scanner")
        self.root.geometry("700x500")

        self._build_ui()

    def _build_ui(self) -> None:
        frame = tk.Frame(self.root)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Data source selector
        csv_frame = tk.Frame(frame)
        csv_frame.pack(fill=tk.X, pady=(0, 10))

        tk.Label(csv_frame, text="Data source (CSV path or URL):").pack(side=tk.LEFT)
        self.csv_path_var = tk.StringVar()
        csv_entry = tk.Entry(csv_frame, textvariable=self.csv_path_var)
        csv_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(5, 5))
        tk.Button(csv_frame, text="Browse...", command=self._browse_csv).pack(side=tk.RIGHT)

        tk.Label(frame, text="(Leave blank to use an online database URL)").pack(anchor=tk.W)

        # Target
        target_frame = tk.Frame(frame)
        target_frame.pack(fill=tk.X, pady=(0, 10))

        tk.Label(target_frame, text="Target:").pack(side=tk.LEFT)
        self.target_var = tk.StringVar()
        target_entry = tk.Entry(target_frame, textvariable=self.target_var)
        target_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(5, 0))

        # Ports
        ports_frame = tk.Frame(frame)
        ports_frame.pack(fill=tk.X, pady=(0, 10))

        tk.Label(ports_frame, text="Ports (comma separated):").pack(side=tk.LEFT)
        self.ports_var = tk.StringVar()
        ports_entry = tk.Entry(ports_frame, textvariable=self.ports_var)
        ports_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(5, 0))

        # Run button
        run_frame = tk.Frame(frame)
        run_frame.pack(fill=tk.X, pady=(0, 10))

        tk.Button(run_frame, text="Run Scan", command=self._run_scan).pack(side=tk.LEFT)

        # Output
        output_label = tk.Label(frame, text="Scan Results:")
        output_label.pack(anchor=tk.W)

        self.output_text = scrolledtext.ScrolledText(frame, wrap=tk.WORD, height=18)
        self.output_text.pack(fill=tk.BOTH, expand=True)

    def _browse_csv(self) -> None:
        path = filedialog.askopenfilename(
            title="Select vulnerability CSV",
            filetypes=[("CSV files", "*.csv"), ("All files", "*")],
        )
        if path:
            self.csv_path_var.set(path)

    def _run_scan(self) -> None:
        csv_path = self.csv_path_var.get().strip()
        target = self.target_var.get().strip()
        ports = [p.strip() for p in self.ports_var.get().split(",") if p.strip()]

        if not csv_path:
            messagebox.showwarning(
                "Missing data source",
                "Please select a CSV file or enter a remote vulnerability database URL.",
            )
            return

        if not target:
            messagebox.showwarning("Missing Target", "Please enter a target to scan.")
            return

        try:
            vuln_list = load_vulnerabilities(csv_path)
        except Exception as exc:
            messagebox.showerror("Load Error", f"Could not load vulnerabilities: {exc}")
            return

        if not vuln_list:
            messagebox.showinfo(
                "No vulnerabilities", "No vulnerabilities were loaded. Check the CSV file contents."
            )
            return

        scan_ports: Optional[list[int]] = None
        if ports:
            scan_ports = []
            for p in ports:
                try:
                    scan_ports.append(int(p))
                except ValueError:
                    pass

        results = scan(target, vuln_list, ports=scan_ports)
        self._render_results(results)

    def _render_results(self, results: list[dict]) -> None:
        self.output_text.configure(state=tk.NORMAL)
        self.output_text.delete("1.0", tk.END)

        if not results:
            self.output_text.insert(tk.END, "No results\n")
        else:
            for r in results:
                line = f"{r.get('id')} | {r.get('title')} | {r.get('status')}"
                if r.get("port") is not None:
                    line += f" | port={r.get('port')}"
                if r.get("severity"):
                    line += f" | severity={r.get('severity')}"
                if r.get("plugin"):
                    line += f" | plugin={r.get('plugin')}"
                if r.get("banner"):
                    line += f" | banner={r.get('banner')}"
                line += "\n"
                self.output_text.insert(tk.END, line)

        self.output_text.configure(state=tk.DISABLED)


def main() -> None:
    root = tk.Tk()
    VulnerabilityScannerUI(root)
    root.mainloop()
