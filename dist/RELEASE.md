## Keep your Windows sign-in and use a separate SSH password

Download **SSHDesk.exe** for the single-file English app. Run it as an administrator on the Windows PC you want to reach. The build is unsigned. The portable ZIP also includes the guide, screenshots and third-party notices.

1. If needed, select **Install and start** for Windows OpenSSH.
2. Select **SSH admin** below the service status. Pick an unused lowercase username, a separate TCP port (default 2222), and a private IPv4 address on your subnet. Choose **This PC only** for a local test.
3. Set a unique 12–127 character SSH password, then select **Create and start**. Allow time for Windows to set up the new profile.
4. Keep the panel open. Use **Copy command** on the connecting device and verify the host fingerprint before signing in.

The app creates one dedicated local administrator per PC. Your existing Windows password, including a blank password, stays unchanged. The SSH password works on the dedicated port only. The new account is denied desktop, Remote Desktop, service and batch sign-in. Anyone signed in as this administrator can change system settings, including these restrictions.

**Disable access** stops dedicated connections and disables the account. You can then change the SSH password or delete the account. Starting and stopping dedicated access restart Windows OpenSSH and may interrupt other sessions. The standard OpenSSH service has its own port and policies.

The dedicated port supports local testing or same-subnet private IPv4 access with Windows Firewall enabled. Custom OpenSSH restrictions can prevent startup. Read the [setup and recovery guide](https://github.com/Abyilight/SSHDesk/blob/v1.4.0/README.md) for compatibility and security details.

[Windows integration test](https://github.com/Abyilight/SSHDesk/actions/runs/52566674768) verified local SSH password sign-in, administrator rights, interactive terminals, rejection of the retired password, configuration restoration and account deletion on a disposable Windows Server 2025 VM. This test used loopback. Two-device LAN access was not tested.

For an offline build, download **SSHDesk-source.zip** and follow BUILD.md. SHA256SUMS.txt covers the EXE and both named ZIP files.
