import tkinter as tk
from tkinter import messagebox
import threading

# --- Vault simulation ---
vault = {
    "email": "myemailpassword",
    "bank": "supersecret"
}

AUTO_LOCK_TIME = 10  # seconds

class VaultGUI:
    def __init__(self, master):
        self.master = master
        master.title("Secure Vault Demo")
        master.geometry("400x250")  # bigger fixed size
        master.resizable(False, False)  # prevent maximize/minimize issues

        # Listbox
        self.listbox = tk.Listbox(master, height=5)
        self.listbox.pack(pady=10, padx=10, fill=tk.BOTH, expand=True)

        # Buttons frame
        btn_frame = tk.Frame(master)
        btn_frame.pack(pady=5)

        self.show_btn = tk.Button(btn_frame, text="Reveal", width=10, command=self.reveal)
        self.show_btn.pack(side=tk.LEFT, padx=5)

        self.copy_btn = tk.Button(btn_frame, text="Copy", width=10, command=self.copy_to_clipboard)
        self.copy_btn.pack(side=tk.LEFT, padx=5)

        self.refresh_list()

        # Auto-lock timer
        self.reset_timer()
        master.bind_all("<Any-KeyPress>", lambda e: self.reset_timer())
        master.bind_all("<Button>", lambda e: self.reset_timer())

    def refresh_list(self):
        self.listbox.delete(0, tk.END)
        for key in vault.keys():
            self.listbox.insert(tk.END, key)

    def reveal(self):
        try:
            key = self.listbox.get(self.listbox.curselection())
        except tk.TclError:
            messagebox.showwarning("Warning", "Please select an entry first")
            return
        messagebox.showinfo("Password", vault[key])

    def copy_to_clipboard(self):
        try:
            key = self.listbox.get(self.listbox.curselection())
        except tk.TclError:
            messagebox.showwarning("Warning", "Please select an entry first")
            return
        self.master.clipboard_clear()
        self.master.clipboard_append(vault[key])
        # Use after() instead of threading.Timer to avoid freeze
        self.master.after(5000, self.master.clipboard_clear)
        messagebox.showinfo("Copied", "Password copied to clipboard")

    def lock(self):
        messagebox.showinfo("Locked", "Vault auto-locked")
        self.listbox.selection_clear(0, tk.END)
        # reset timer after lock
        self.reset_timer()

    def reset_timer(self):
        # cancel existing timer if exists
        try:
            self.master.after_cancel(self.timer_id)
        except AttributeError:
            pass
        # use after() for auto-lock
        self.timer_id = self.master.after(AUTO_LOCK_TIME * 1000, self.lock)

if __name__ == "__main__":
    root = tk.Tk()
    app = VaultGUI(root)
    root.update()
    root.mainloop()