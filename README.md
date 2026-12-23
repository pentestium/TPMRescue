# TPMRescue

Recover a forgotten **VMware Workstation encrypted-VM password** from the
Windows Credential Manager on the PC that hosts the VM.

When you encrypt a VM in VMware Workstation (required for a virtual TPM / vTPM),
you can tick **"Remember the password on this machine"**. That stores the
password in Windows Credential Manager — but the UI never shows it back to you.
These scripts read that saved entry and print the password so you can recover
it if you've forgotten it.

> There is no backdoor in VMware encryption. If the password was **not** saved
> with "Remember password", it cannot be recovered and the VM cannot be opened.
> These tools only read what Windows already has stored.

## Requirements

- **Windows** (the scripts read the Windows Credential Manager via `advapi32`).
- You must run them on the **same PC that hosts the VM**, signed in as the
  **same Windows user** who encrypted it — saved credentials are per user.
- Python version: **Python 3.x** (standard library only, no `pip install`).
- PowerShell version: Windows PowerShell 5.1 or PowerShell 7+.

## Usage

Two equivalent scripts are provided — use whichever you prefer.

### Python

```powershell
python get_vmware_vm_password.py
```

If nothing is found, point it at the VM's `.vmx` file. VMware sometimes names
the credential after an ID stored in that file rather than `"VMware"`:

```powershell
python get_vmware_vm_password.py "D:\VMs\Win11\Win11.vmx"
```

### PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File .\get-vmware-vm-password.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File .\get-vmware-vm-password.ps1 -VmxPath "D:\VMs\Win11\Win11.vmx"
```

## How it works

1. Enumerates the current user's generic credentials with the Windows
   Credential Management API (`CredEnumerate`).
2. Keeps entries whose target name contains `vmware`, or (when a `.vmx` path is
   given) whose name contains the VM's `encryptedVM.guid` read from that file.
3. Decodes the stored blob — Windows tools store UTF‑16, VMware stores raw
   bytes — and prints the password to the console.

The scripts are **read-only**: they change nothing in Credential Manager and
send nothing over the network. The recovered password is printed only to your
own terminal.

## If no entry is found

The password was never saved on this machine (or under a different Windows
account). Things to try:

- Try the passwords you'd normally use — including **this PC's Windows login
  password**. Some users set the VM password to match it.
- If the VM **still opens** without prompting, copy your data out of the guest
  now, then rebuild the VM with a password you record somewhere safe.
- If the VM **prompts** for the password and none work, the VM and its data
  can't be recovered — restore from an unencrypted backup or an older copy.

Removing the TPM or editing the `.vmx` file does **not** bypass this: the VM
configuration and the virtual TPM are themselves encrypted with that password.

## Files

| File | Description |
| --- | --- |
| `get_vmware_vm_password.py` | Python version (standard library only) |
| `get-vmware-vm-password.ps1` | PowerShell version |

## Disclaimer

For recovering **your own** VM passwords on **your own** machine. This reads
credentials that Windows already stores for the logged-in user; it does not
crack, brute-force, or bypass VMware encryption.
