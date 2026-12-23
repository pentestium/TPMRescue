# Finds VMware Workstation "Remember password" entries in Windows Credential
# Manager for the current Windows user and prints the saved VM password.
#
# Run it on the PC that hosts the VM, signed in as the Windows user who
# encrypted the VM. It only reads; it changes nothing and sends nothing anywhere.
#
#   powershell -ExecutionPolicy Bypass -File .\get-vmware-vm-password.ps1
#   powershell -ExecutionPolicy Bypass -File .\get-vmware-vm-password.ps1 -VmxPath "D:\VMs\Win11\Win11.vmx"

param(
    # Optional: path to the VM's .vmx file. Its encryptedVM.guid is used to
    # find the entry even if the entry name does not contain "VMware".
    [string]$VmxPath
)

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class CredStore
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIAL
    {
        public uint Flags;
        public uint Type;
        public string TargetName;
        public string Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public string TargetAlias;
        public string UserName;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredEnumerate(string filter, int flags, out int count, out IntPtr creds);

    [DllImport("advapi32.dll")]
    private static extern void CredFree(IntPtr buffer);

    public class Entry
    {
        public string Target;
        public string User;
        public byte[] Blob;
    }

    public static List<Entry> All()
    {
        var result = new List<Entry>();
        int count;
        IntPtr list;
        if (!CredEnumerate(null, 0, out count, out list)) return result;
        try
        {
            for (int i = 0; i < count; i++)
            {
                IntPtr p = Marshal.ReadIntPtr(list, i * IntPtr.Size);
                var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
                var blob = new byte[c.CredentialBlobSize];
                if (c.CredentialBlobSize > 0) Marshal.Copy(c.CredentialBlob, blob, 0, blob.Length);
                result.Add(new Entry { Target = c.TargetName, User = c.UserName, Blob = blob });
            }
        }
        finally { CredFree(list); }
        return result;
    }
}
'@

function Convert-Blob([byte[]]$Blob) {
    if ($Blob.Length -eq 0) { return '' }
    # Windows tools save passwords as UTF-16; VMware saves plain bytes.
    $looksUtf16 = ($Blob.Length % 2 -eq 0) -and ($Blob -contains 0)
    if ($looksUtf16) { return [Text.Encoding]::Unicode.GetString($Blob) }
    return [Text.Encoding]::UTF8.GetString($Blob)
}

$guid = $null
if ($VmxPath) {
    if (-not (Test-Path -LiteralPath $VmxPath)) {
        Write-Host "File not found: $VmxPath" -ForegroundColor Red
        exit 1
    }
    $line = Get-Content -LiteralPath $VmxPath | Where-Object { $_ -match '^\s*encryptedVM\.guid\s*=' } | Select-Object -First 1
    if ($line -and $line -match '"([^"]+)"') {
        $guid = $Matches[1]
        Write-Host "encryptedVM.guid from the .vmx file: $guid"
    } else {
        Write-Host "No encryptedVM.guid line in that .vmx file (is this VM encrypted?)." -ForegroundColor Yellow
    }
}

$all = [CredStore]::All()
$found = @($all | Where-Object {
    ($_.Target -match 'vmware') -or
    ($guid -and $_.Target -like "*$($guid.Trim('{}'))*")
})

if ($found.Count -eq 0) {
    Write-Host ""
    Write-Host "No VMware entry in Credential Manager for this Windows user ($($all.Count) entries checked)." -ForegroundColor Yellow
    Write-Host "The password was not saved here with 'Remember password', or it was saved under a different Windows account."
    exit 2
}

foreach ($e in $found) {
    Write-Host ""
    Write-Host "Entry:    $($e.Target)"
    Write-Host "Password: $(Convert-Blob $e.Blob)" -ForegroundColor Green
}
