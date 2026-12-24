# SSH Desk 1.2 for Windows

**[Download SSHDesk.exe](https://github.com/Abyilight/SSHDesk/releases/download/v1.2.0/SSHDesk.exe)** · [Portable ZIP](https://github.com/Abyilight/SSHDesk/releases/download/v1.2.0/SSHDesk-English-Portable.zip) · [SHA-256](SHA256SUMS.txt) · [Offline source ZIP](https://github.com/Abyilight/SSHDesk/releases/download/v1.2.0/SSHDesk-source.zip) · [Build instructions](BUILD.md)

![SSH Desk with example credentials and connection settings](create.png)

Carry SSHDesk.exe on a USB drive or copy it into any local folder. The app reads the name, network addresses and OpenSSH configuration of the PC where you open it. Each PC keeps its own accounts, host keys, ports and firewall rules.

## Quick start

1. Copy SSHDesk.exe to the Windows PC that will receive SSH connections. If you have the ZIP, extract it first. Double-click the app and approve the Windows administrator prompt. This build is unsigned.
2. Check the computer name at the top. SSH Desk starts an installed, stopped service on launch and leaves a running service alone. A disabled service requires confirmation to switch it to Manual.
3. If Windows needs OpenSSH Server, choose an installation source and click **Install and start**. See the options below.
4. Choose **Existing account** to use a local Windows user, or **New account** to create a standard local user. Enter the username and TCP port. For a new account, enter the password twice.
5. Review the access options and click **Apply and start**. A port or sign-in rule change restarts SSH and can interrupt remote connections. Make these changes from the PC itself when possible.
6. Use **Change IP** to pick an address reachable from the other computer. Click **Copy** and paste the command into a terminal on that computer. Verify the server's host key fingerprint before you accept the first connection. Type the account password at the prompt. The terminal hides the characters.

Example command for a PC on a private network

    ssh -p 2222 devuser@192.168.1.27

Your command will reflect your own PC. Addresses 127.0.0.1 and ::1 work only on the same computer. While editing, the displayed command still represents the current settings.

**Closing the window leaves SSH running.** Click **Stop service** to stop accepting connections. Opening SSH Desk again starts the service. Existing Windows startup settings remain in effect.

## Supported environments

The app targets Windows 10 version 1809 or later, Windows 11 and Windows Server 2019 or later with Desktop Experience. Use a maintained Windows release. Standard desktop installations include the required .NET Framework 4.7.2 or newer. No separate .NET SDK, PowerShell 7, application installer or companion DLLs are needed.

You need administrator rights on each PC. The app uses Microsoft's Windows OpenSSH service (sshd). It is a single AnyCPU application. It includes separate x64, x86 and ARM64 installers for optional offline setup. Windows 7, Windows 8.1, Server Core and devices restricted to approved Store apps are outside this release's scope.

## If OpenSSH Server is missing

![Three OpenSSH installation sources](setup.png)

- **Windows Update** uses the optional-feature source configured on the PC. This is the recommended choice for production PCs. It uses DISM directly. Windows Update must be available if the package is missing from the local cache.
- **Bundled offline installer** installs the server from the embedded [Microsoft OpenSSH 10.4.0.0 Preview](https://github.com/PowerShell/Win32-OpenSSH/releases/tag/10.4.0.0p1-Preview) MSI without downloading any files. Use this preview on test PCs only. The installer starts the service and sets it to start at boot. Manage updates and removal through the separately installed OpenSSH package. The package can briefly open port 22 to the entire private network while installing. Only install on a trusted network. SSH Desk verifies the package hash before launching Windows Installer.
- **Local folder or mounted drive** uses a Windows Features on Demand source without querying Windows Update. Select a folder or mounted drive containing the OpenSSH Server package for the target Windows version and architecture. Obtain the correct media from Microsoft or your administrator. A standard Windows installation ISO may lack this package. Windows Server 2019 may require packages from matching Windows 10 and Windows Server media.


## If Install and start fails

- Choose **Copy error**. The message includes the Windows build, processor package and error information. Review the text before sharing it. Never share passwords or private keys.
- If the PC cannot reach Windows Update or displays 0x800F0954 or 0x800F081F, retry with matching feature media or choose **Bundled offline installer** on a test machine. Respect your organization's installation policies.
- If Windows Firewall is stopped, SSH Desk asks before starting it. Cancel leaves the installation pending. A disabled service may require help from the system administrator.
- For DISM errors, see %windir%\Logs\DISM\dism.log. For MSI errors, see MsiInstaller in the Application event log. If sshd is already installed, check the OpenSSH event log, configuration and port availability before retrying startup.
 If OpenSSH is already installed, SSH Desk can start it without downloading anything. If Windows requests a restart, restart the PC and open SSH Desk again. Organizational policies may prevent installation or remote access.

## Accounts and passwords

- **New account** creates a standard Windows local account that can also sign in to the computer. Use a unique password of 12 to 127 characters meeting the PC's password policy.
- **Existing account** uses the existing Windows password. A Windows Hello PIN will not work for SSH. **Change password** requires the current password and also changes Windows sign-in for this account.
- Enter the local username without a domain prefix or email suffix. SSH Desk accepts 1 to 20 letters, numbers, spaces, underscores, dots and hyphens. Start with a letter, number or underscore. Avoid trailing spaces and dots.
- The executable carries no usernames, passwords or private keys from the development PC. SSH Desk remembers the username in the current user's registry under HKCU\Software\SSHDesk\Devices, separately for each computer name. Passwords go to Windows and are never saved by SSH Desk or included in copied commands.
- **Allow only this account** restricts SSH access, including key-based sign-ins, to the selected user. When unchecked, the username is used for the connection command and existing access policies apply. Clearing the option removes the restriction created by SSH Desk. Existing custom restrictions remain in effect.

## Network access and recovery

- **Allow private LAN access** adds an inbound rule for the SSH program and port on private networks, restricted to the local subnet. Clearing it removes only the rule named SSH Desk - Private LAN (TCP). Other firewall rules may still allow access. During a fresh install the app attempts to disable the default inbound SSH rule if that installation created it, then adds the private LAN rule. It preserves pre-existing rules.
- A running service means sshd is listening locally. The network, firewall, listener addresses and Windows policy determine whether another device can connect. If Windows Firewall is stopped, review the PC's network protection before enabling remote access. SSH Desk does not configure a router or forward internet traffic.
- SSH Desk detects the Windows system directories and common Program Files installations from the local service registration. It preserves ListenAddress entries. Custom service arguments, external Include files, multiple ports and existing authentication restrictions can limit automatic edits. The app does not manage domain accounts.
- Before changing sshd_config, SSH Desk checks the candidate with sshd -t and saves the old file beside it in %ProgramData%\ssh as sshd_config.sshdesk-*.bak. It attempts to restore the service and configuration if a change fails. For manual recovery, stop SSH locally, preserve the current file, restore the appropriate backup as sshd_config with its original permissions, then start the service again.
- Removing SSHDesk.exe leaves Windows accounts, OpenSSH, configuration and firewall changes on that computer. Restoring an sshd_config backup does not reverse password changes.

## Microsoft documentation

- [OpenSSH installation and prerequisites](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)
- [Features on Demand and offline installation](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/cant-install-openssh-features)
- [Windows OpenSSH Server configuration](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)
- [.NET Framework support by Windows version](https://learn.microsoft.com/en-us/dotnet/framework/get-started/system-requirements)


