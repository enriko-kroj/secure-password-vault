import tkinter as tk
from tkinter import simpledialog, messagebox
from vault.vault_file import VaultFile
from vault.users import UserManager
from vault.records import RecordManager

VAULT_PATH = "test.vault"
AUTO_LOCK_TIME = 30  # seconds

class VaultGUI:
    def __init__(self, master, vault_path):
        self.vault = VaultFile(vault_path)
        self.vault.load()  # load latest vault header
        self.user_manager = UserManager(self.vault)
        self.master = master
        master.title("Secure Password Manager")
        master.geometry("500x400")
        master.resizable(False, False)

        # Load vault
        self.vault = VaultFile(vault_path)
        self.vault.load()

        self.user_manager = UserManager(self.vault)

        # LOGIN FLOW
        self.current_mek = None
        self.login_user()

        # Records manager
        self.record_manager = RecordManager(self.vault)

        # Listbox
        self.listbox = tk.Listbox(master)
        self.listbox.pack(padx=10, pady=10, fill=tk.BOTH, expand=True)

        # Buttons
        btn_frame = tk.Frame(master)
        btn_frame.pack(pady=5)

        tk.Button(btn_frame, text="Add", command=self.add_record).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Edit", command=self.edit_record).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Delete", command=self.delete_record).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Reveal", command=self.reveal_record).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Copy", command=self.copy_record).pack(side=tk.LEFT, padx=5)

        # Auto-lock
        self.reset_timer()
        master.bind_all("<Any-KeyPress>", lambda e: self.reset_timer())
        master.bind_all("<Button>", lambda e: self.reset_timer())

        # Load existing records
        self.refresh_list()

    # --- LOGIN ---
    def login_user(self):
        while True:
            username = simpledialog.askstring("Login", "Username:", parent=self.master)
            if username is None:
                exit()
            password = simpledialog.askstring("Login", "Password:", parent=self.master, show="*")
            if password is None:
                exit()
            try:
                self.current_mek = self.user_manager.login(username, password)
                messagebox.showinfo("Login", f"Welcome {username}!")
                return
            except Exception as e:
                messagebox.showerror("Login Failed", str(e))

    # --- RECORD OPERATIONS ---
    def refresh_list(self):
        self.listbox.delete(0, tk.END)
        for rid in self.record_manager.list_records():
            rec = self.record_manager.get_record(rid, self.current_mek)
            self.listbox.insert(tk.END, f"{rid}: {rec['title']}")

    def add_record(self):
        title = simpledialog.askstring("Add Record", "Title:")
        username = simpledialog.askstring("Add Record", "Username:")
        password = simpledialog.askstring("Add Record", "Password:")
        if title and username and password:
            rid = max(self.record_manager.records + [0]) + 1
            payload = {"title": title, "username": username, "password": password}
            self.record_manager.add_record(rid, payload, self.current_mek)
            self.refresh_list()

    def edit_record(self):
        try:
            sel = self.listbox.get(self.listbox.curselection())
            rid = int(sel.split(":")[0])
        except:
            messagebox.showwarning("Edit", "Select a record first")
            return
        title = simpledialog.askstring("Edit Record", "Title:")
        username = simpledialog.askstring("Edit Record", "Username:")
        password = simpledialog.askstring("Edit Record", "Password:")
        if title and username and password:
            payload = {"title": title, "username": username, "password": password}
            self.record_manager.edit_record(rid, payload, self.current_mek)
            self.refresh_list()

    def delete_record(self):
        try:
            sel = self.listbox.get(self.listbox.curselection())
            rid = int(sel.split(":")[0])
            self.record_manager.delete_record(rid)
            self.refresh_list()
        except:
            messagebox.showwarning("Delete", "Select a record first")

    def reveal_record(self):
        try:
            sel = self.listbox.get(self.listbox.curselection())
            rid = int(sel.split(":")[0])
            rec = self.record_manager.get_record(rid, self.current_mek)
            messagebox.showinfo("Reveal", f"Username: {rec['username']}\nPassword: {rec['password']}")
        except:
            messagebox.showwarning("Reveal", "Select a record first")

    def copy_record(self):
        try:
            sel = self.listbox.get(self.listbox.curselection())
            rid = int(sel.split(":")[0])
            rec = self.record_manager.get_record(rid, self.current_mek)
            self.master.clipboard_clear()
            self.master.clipboard_append(rec["password"])
            self.master.after(5000, self.master.clipboard_clear)
            messagebox.showinfo("Copy", "Password copied to clipboard")
        except:
            messagebox.showwarning("Copy", "Select a record first")

    # --- AUTO-LOCK ---
    def lock(self):
        messagebox.showinfo("Locked", "Vault auto-locked")
        self.listbox.selection_clear(0, tk.END)
        self.login_user()  # require re-login

    def reset_timer(self):
        try:
            self.master.after_cancel(self.timer_id)
        except AttributeError:
            pass
        self.timer_id = self.master.after(AUTO_LOCK_TIME * 1000, self.lock)

# --- MAIN ---
if __name__ == "__main__":
    root = tk.Tk()
    app = VaultGUI(root, "test.vault")
    root.mainloop()