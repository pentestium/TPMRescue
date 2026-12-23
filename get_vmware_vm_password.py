"""Find VMware Workstation "Remember password" entries in Windows Credential
Manager for the current Windows user and print the saved VM password.

Run it on the PC that hosts the VM, signed in as the Windows user who
encrypted the VM. It only reads; it changes nothing and sends nothing anywhere.
Needs only standard Python 3 on Windows (no extra packages).

    python get_vmware_vm_password.py
    python get_vmware_vm_password.py "D:\\VMs\\Win11\\Win11.vmx"
"""

import ctypes
import re
import sys
from ctypes import wintypes


class CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


PCREDENTIAL = ctypes.POINTER(CREDENTIAL)


def read_all_credentials():
    """Return [(target_name, password_bytes), ...] for the current user."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.CredEnumerateW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.POINTER(PCREDENTIAL)),
    ]
    advapi32.CredEnumerateW.restype = wintypes.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None

    count = wintypes.DWORD()
    creds = ctypes.POINTER(PCREDENTIAL)()
    if not advapi32.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(creds)):
        return []
    try:
        entries = []
        for i in range(count.value):
            c = creds[i].contents
            blob = ctypes.string_at(c.CredentialBlob, c.CredentialBlobSize) if c.CredentialBlobSize else b""
            entries.append((c.TargetName or "", blob))
        return entries
    finally:
        advapi32.CredFree(creds)


def decode_password(blob):
    if not blob:
        return ""
    # Windows tools save passwords as UTF-16; VMware saves plain bytes.
    if len(blob) % 2 == 0 and b"\x00" in blob:
        return blob.decode("utf-16-le", errors="replace")
    return blob.decode("utf-8", errors="replace")


def guid_from_vmx(path):
    """Read encryptedVM.guid from a .vmx file, or return None."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r'\s*encryptedVM\.guid\s*=\s*"([^"]+)"', line)
            if m:
                return m.group(1)
    return None


def main():
    if sys.platform != "win32":
        print("This script only works on Windows.")
        return 1

    guid = None
    if len(sys.argv) > 1:
        vmx_path = sys.argv[1]
        try:
            guid = guid_from_vmx(vmx_path)
        except OSError as e:
            print(f"Cannot read {vmx_path}: {e}")
            return 1
        if guid:
            print(f"encryptedVM.guid from the .vmx file: {guid}")
        else:
            print("No encryptedVM.guid line in that .vmx file (is this VM encrypted?).")

    entries = read_all_credentials()
    guid_key = guid.strip("{}").lower() if guid else None
    found = [
        (target, blob)
        for target, blob in entries
        if "vmware" in target.lower() or (guid_key and guid_key in target.lower())
    ]

    if not found:
        print()
        print(f"No VMware entry in Credential Manager for this Windows user ({len(entries)} entries checked).")
        print("The password was not saved here with 'Remember password', or it was saved under a different Windows account.")
        return 2

    for target, blob in found:
        print()
        print(f"Entry:    {target}")
        print(f"Password: {decode_password(blob)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
