# SSH Desk 1.5.3 for Windows

**[Download SSHDesk.exe](https://github.com/Abyilight/SSHDesk/releases/download/v1.5.3/SSHDesk.exe)** · [Portable ZIP](https://github.com/Abyilight/SSHDesk/releases/download/v1.5.3/SSHDesk-English-Portable.zip) · [SHA-256](SHA256SUMS.txt) · [Offline source ZIP](https://github.com/Abyilight/SSHDesk/releases/download/v1.5.3/SSHDesk-source.zip) · [Build instructions](BUILD.md)

Run **SSHDesk.exe** on the PC accepting SSH connections, and approve the Windows administrator prompt. This build is unsigned. There is no separate SSH administrator window. The screenshots use simulated accounts and addresses.

**Fixed in 1.5.3:** **Create and start** and **Enable and start** now recover automatically when Windows OpenSSH or the selected network becomes ready. The form explains what is blocking the button. **Refresh** and **Start service** keep the draft open on the same PC.

![Windows accounts and two running dedicated administrators in one window](home.png)

## Manage accounts

Select an **SSH accounts** row to show its controls below the list. Changing the selection does not stop listeners or apply changes. **Refresh** rereads the computer's accounts, SSH configuration and addresses.

- **Windows admin / Standard**: eligible local Windows accounts share the Windows OpenSSH listener. **Block SSH** prevents new SSH sign-ins for the chosen name, including key sign-ins. **Allow SSH** removes that SSH Desk block. Neither action disables the Windows account, changes its password, or changes its group membership. These are name-based OpenSSH rules: review them if you rename or replace a Windows account. **+ Windows user** creates a standard Windows account.
- **SSH admin**: an independent SSH password, host fingerprint, private address and port per dedicated local administrator. Use **+ SSH admin** to add another. Select a disabled row to enable it, change the password, choose a new binding or delete the managed account. Disable a running account before editing. Adding a dedicated administrator never promotes or replaces an existing Windows user.
- **SSH access** and **Online** are separate. Enabled means the listener is up with no detected SSH Desk block; it does not prove credentials, network reachability or effective administrator rights. Policy means a custom rule requires review. Review means a dedicated profile needs attention. A dash indicates incomplete connection information. Disabled, locked and password-expired Windows users are omitted unless they are recognized SSH Desk standard users. Those users are shown as Disabled for removal only. Domain accounts are not managed.
- A change to shared SSH settings, individual Windows blocks, or enabling/disabling a dedicated account can restart Windows OpenSSH and interrupt connections. Use the local desktop when applying such changes. The shared port, single-account rule and service stop action are protected while dedicated access uses them. Existing custom policies are not replaced.

![Managing the selected Windows administrator](accounts.png)

## Delete an account

**Delete account is permanent.** It removes the local Windows sign-in identity, not just SSH access. It does not erase Windows profile files. Recreating the same name gives the new account a different Windows SID. Back up any files you need first. Use **Block SSH** or **Disable access** instead if you only want to stop access.

- **Standard:** Sign out the user and disconnect their sessions. Select the row in **SSH accounts**, choose **Delete account** next to **Block SSH** or **Allow SSH**, and confirm the computer and username. If it is the only name allowed by **Allow only this account**, change that rule and apply it first. A managed block for the deleted name is removed after deletion; reloading that rule can restart Windows OpenSSH and interrupt other sessions.
- **SSH admin:** Select the row, choose **Disable access** (or **Disable and clean up** if necessary), then **Delete account**. This also removes its SSH credentials. Other dedicated account records are retained.
- **Identity checks:** Ordinary pre-existing Windows accounts, built-in users and standard users promoted to administrators have no delete action. New standard accounts have a random marker and a protected local record under `%ProgramFiles%\SSH Desk` tied to the name and SID. If the name, marker or record changes, SSH Desk cannot verify ownership. Use Windows account management to review those users.
- **Earlier releases:** A standard user created by a previous version is recognized by its exact Windows description only. Confirm it is the correct account by typing its name exactly when prompted. The program rechecks the SID, role and marker before deletion.

![Delete a standard account created with SSH Desk](delete-user.png)

![Delete a disabled dedicated administrator](delete-admin.png)

## Manage connections

Select **Connections** to view open SSH connections across accounts, source IP and source port, destination port and the local start time. The list refreshes about every four seconds. Choose **Disconnect** and confirm to end one connection, including any channels inside it. This does not prevent a new login. Use the account controls to prevent new logins.

![Individual sessions, including two from the same device](connections.png)

Dedicated workers report authenticated connections directly. Their local OpenSSH hop is filtered out. For native SSH, the app correlates established SSH sockets with successful logins in the Windows OpenSSH/Operational event log, considering up to 4,096 recent informational records. Unmatched sockets (including incomplete logins, missing logs or ambiguous matches) are unverified and read-only; the tab count includes these sockets. A verified IPv4 connection is rechecked before close. IPv6 termination needs an identifiable, independent sshd-session process for just that connection. Otherwise disconnect from the client.

## Add a dedicated administrator

1. Start Windows OpenSSH, then choose **+ SSH admin**. Use an unused, non-reserved local username (for example, **Ops.Team** or **QA Ops**) and a free TCP port different from the native and other active ports. The first suggestion is normally 2222.
2. Select a private IPv4 address for a client on the same subnet, or **This PC only** for local access. Enter and confirm a nonblank SSH password. A long, unique passphrase is strongly recommended for administrator access.
3. Leave **Keep running after exit and start with Windows** off for temporary access. For unattended access read the startup section below and opt in for this account only.
4. Choose **Create and start**. Review the computer, account, privileges and network scope. After local sign-in and administrator checks succeed, use **Copy** in the main banner. Compare the host fingerprint on the other device before accepting it and entering the dedicated SSH password. A typical example: `ssh -p 2222 Ops.Team@192.168.1.27`. For names with spaces the copied command uses `-l`, for example `ssh -p 2222 -l "QA Ops" 192.168.1.27`.
5. Minimize to the tray to keep temporary access running. Double-click the tray icon to return. **Done** only leaves the editor. **Disable access** closes that listener, disables the dedicated identity and removes the managed SSH block, temporary key and firewall rule. Exiting the program asks before disabling temporary accounts.

![Inline dedicated account form](add-admin.png)

### If Create and start is unavailable

Read the message beside the button or hover over it. While the blocked form is visible, SSH Desk rechecks the service, policy and network about every four seconds. You can also select **Refresh**. The check does not start a service, create an account or submit the form.

- **Checking listener:** Windows reports that OpenSSH is running, but its listening port is not ready. Leave the form open. If the service is stopped or missing, choose **Start service** or **Install and start** above.
- **Listen on:** Choose a verified private address or **This PC only**. If the selected address disappears, SSH Desk waits for that address, subnet and adapter instead of switching networks.
- **Sign-in restrictions:** Review the indicated rule or configuration error. If only one account is allowed, select its Windows account row to review **Allow only this account**. SSH Desk will not remove restrictions automatically.

![Automatic listener check beside Create and start](waiting-for-ssh.png)

### Choose where the administrator can sign in

- **Private network, firewall on:** select the private IPv4 address under **Listen on**. SSH Desk requests a temporary inbound rule for the worker, address and port on the Private profile. The listener itself also checks the client's source address.
- **Private network, firewall already off:** the yellow notice shows the allowed client subnet. For example, selecting `192.168.1.27/24` permits clients in `192.168.1.0/24` on the dedicated port. If you trust the network, review the notice and choose **Create and start**. SSH Desk does not add a firewall rule in this mode. The dedicated listener rejects other source addresses before SSH authentication. This does not protect the separate Windows OpenSSH port or other applications. Keeping Windows Firewall enabled is recommended.
- **This PC only:** listens on `127.0.0.1`. Other computers cannot use this address. Use this option if the LAN is public, domain-managed, blocks all inbound connections, or its status cannot be verified. An unavailable firewall service is not treated as an off profile.
- After changing networks or firewall mode, choose **Refresh** and review the address again. The app rechecks the adapter, subnet and firewall mode before creating the account and while running. A change detected during use stops that dedicated listener. Clean up the previous activation if prompted and confirm the new settings before restarting.

![Private LAN with Windows Firewall already off](private-lan.png)

**Passwords and recovery:** Disable the account before changing the SSH password; the current SSH password is required. If it is lost, delete and recreate the dedicated account (the Windows SID changes). Deletion does not remove Windows profile files. After an unexpected shutdown use **Refresh**, select the affected row and choose **Disable and clean up** if shown. Check any reported service, firewall, account or configuration errors before trying again.

### Optional startup service

- **Off by default.** Enabling this option explicitly installs a separate automatic Windows service named `SSHDesk-<profile ID>` for this account. It runs independently after the UI closes. The service starts the existing Windows OpenSSH service when needed, and requires the saved network address and subnet, the expected account and the intact SSH rule. It does not switch to a different address. If startup fails, check the network, refresh the account, clean up and enable it again.
- The service uses a protected copy of the host under `%ProgramFiles%\SSH Desk`. Its LocalSystem controller manages Windows state; a restricted child handles network traffic. The controller publishes admin-only connection metadata locally. No password is passed on the command line. Selecting **Disable access** removes this account's service. To change the startup choice, disable access first, then re-enable with the new choice.
- Disable all dedicated accounts and delete those you no longer need before removing SSH Desk. Deleting the portable executable alone does **not** remove opt-in services, local accounts or OpenSSH configuration.
- **Upgrading from 1.5.0–1.5.2:** close the old app before running 1.5.3. Exiting stops temporary access and may interrupt connections. Account records and passwords are retained. You can still manage previously installed startup services, including 1.5.2 subnet-only services. A startup service requires the firewall mode you confirmed; it will not silently switch to subnet-only mode if the firewall goes off.
- **Upgrading from 1.4:** disable active access and close the old app first. The previous machine-protected account record is recognized on the same machine without automatic activation. New records are separate per account. Saving an updated record uses the 1.5 format; do not alternate releases against the same records.

### What the restrictions cover

- Only create this account on PCs you administer. An authenticated SSH session has local administrator privileges. An administrator can change machine settings, including login restrictions. This feature controls initial sign-in and cannot contain a malicious administrator.
- Windows receives a separate random account password that the app discards. The SSH password cannot be reused as a Windows, SMB or WinRM password. The new account has explicit denials for desktop, Remote Desktop, batch and service logon. Windows network logon remains available for OpenSSH. No global blank-password policy, other passwords or existing group memberships are changed.
- The dedicated listener binds to one address. LAN mode requests a temporary rule only when the private firewall profile is on. With either firewall setting, the listener restricts source addresses to the selected subnet, with a maximum range of /16. No public address, router change or internet forwarding is configured. The separate native OpenSSH service keeps its own access and firewall rules.
- The listener accepts password authentication for the dedicated name only. It uses a salted Argon2id verifier, limits sign-in attempts and passes SSH session channels to Windows OpenSSH on IPv4 loopback. The local connection pins the native Ed25519 host key and uses a temporary key instead of the shared administrators key file. TCP, agent and X11 forwarding requests are rejected. Before listening, SSH Desk checks the Windows SID and effective administrator role in a local SSH session.
- Use the stock Windows SSH configuration. Custom authentication, access rules, includes, a single-user restriction, or an unavailable IPv4 loopback listener can prevent activation. SSH Desk will not replace these policies to force access. Check Windows OpenSSH logs if its sign-in or PowerShell session check fails.
- The first use writes a restricted SSH component and a machine-protected account record under `%ProgramFiles%\SSH Desk`. Each record holds the SID, username, binding, startup choice, verifier and endpoint host key. The network worker runs with reduced privileges. No password is saved in plaintext. The account is visible in Windows.


## Standard Windows OpenSSH

1. Copy SSHDesk.exe to the Windows PC that will receive SSH connections. If you have the ZIP, extract it first. Double-click the app and approve the Windows administrator prompt. This build is unsigned.
2. Check the computer name at the top. SSH Desk starts an installed, stopped service on launch and leaves a running service alone. A disabled service requires confirmation to switch it to Manual.
3. If Windows needs OpenSSH Server, choose an installation source and click **Install and start**. See the options below.
4. Choose **Existing account** for a local Windows user, **Administrator** for a verified local administrator or **New account** for a standard user. Select or enter the username and set the TCP port. Enter a password twice for a new account.
5. Review the access options and click **Apply and start**. A port or sign-in rule change restarts SSH and can interrupt remote connections. Make these changes from the PC itself when possible.
6. For native SSH, use **Change IP** to pick an address reachable from the other computer. Click **Copy** and paste the command into a terminal on that computer. Verify the server's host key fingerprint before you accept the first connection. Type the account password at the prompt. The terminal hides the characters.

Example command for a PC on a private network

    ssh -p 2222 devuser@192.168.1.27

Your command will reflect your own PC. Addresses 127.0.0.1 and ::1 work only on the same computer. Apply any pending changes before copying the command.

**The standard Windows SSH service stays on after you close the window.** Click **Stop service** to stop accepting connections. Opening SSH Desk again starts the service. Existing Windows startup settings remain in effect.

## Sign in as an existing administrator



1. On the PC receiving SSH connections, select **Administrator**. The list shows supported local accounts that Windows reports as direct members of the built-in Administrators group. SSH Desk skips disabled, locked and password-expired accounts. Select **Refresh** after changing Windows accounts.
2. Choose the account and port. **Allow only this account** is optional and blocks other SSH users, including those using keys. Check the firewall and sign-in rules before applying. Anyone who signs in with administrator rights can make system-wide changes.
3. Click **Apply and start** and confirm the account and computer. SSH Desk checks the account's Windows security identifier and membership again before and after applying settings. It leaves UAC and group memberships unchanged. Changing the selection alone does not grant access through existing SSH restrictions.
4. Click **Copy** and use the SSH command in a terminal on the other computer. Verify the server fingerprint. Sign in with the selected account's Windows password or an authorized SSH key. A Windows Hello PIN cannot be used.
5. Click **Copy check** and paste the check into the remote Windows Command Prompt or PowerShell session. You can also type the command below directly in the session.

    powershell.exe -NoLogo -NoProfile -Command "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"

**True** indicates that the session has an active administrator role. **False** indicates a restricted session. Run **whoami** inside the session to verify the identity. If the account is correct, review the PC's sign-in and access policies with its administrator. SSH Desk cannot override those policies. A failed check command leaves session privileges unknown.

The green service indicator confirms a listening SSH service. Only a successful remote sign-in and an in-session check confirm administrator access. See Microsoft's [WindowsPrincipal.IsInRole documentation](https://learn.microsoft.com/en-us/dotnet/api/system.security.principal.windowsprincipal.isinrole?view=netframework-4.8.1) for how Windows evaluates the current token.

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

- **New account** creates a standard Windows local account that can also sign in to the computer. Windows checks its own password policy. SSH Desk never changes that policy.
- **Existing account** uses the existing Windows password. A Windows Hello PIN will not work for SSH. **Change password** requires the current password and also changes Windows sign-in for this account.
- **New passwords:** Enter the same password twice. The app accepts up to 127 characters, requires at least one non-space character and excludes control characters. Short passwords are accepted by SSH Desk but are easier to guess. Use a long, unique passphrase. Dedicated SSH passwords are independent of your Windows sign-in.
- Enter the local username without a domain prefix or email suffix. SSH Desk accepts 1 to 20 letters, numbers, spaces, underscores, dots and hyphens. Start with a letter, number or underscore. Avoid trailing spaces and dots. Uppercase, lowercase and mixed case are supported, including for dedicated SSH admins. Names differing only in case do not create different users. SSH Desk keeps the entered spelling in the account display and formats [Windows OpenSSH rules](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration) in lowercase.
- The executable carries no usernames, passwords or private keys from the development PC. SSH Desk remembers the username in the current user's registry under HKCU\Software\SSHDesk\Devices, separately for each computer name. For standard accounts, passwords go to Windows. Copied commands never include a password.
- **Allow only this account** restricts SSH access, including key-based sign-ins, to the selected user. When unchecked, the username is used for the connection command and existing access policies apply. Clearing the option removes the restriction created by SSH Desk. Existing custom restrictions remain in effect.

## Network access and recovery

- **Allow private LAN access** adds an inbound rule for the SSH program and port on private networks, restricted to the local subnet. Clearing it removes only the rule named SSH Desk - Private LAN (TCP). Other firewall rules may still allow access. During a fresh install the app attempts to disable the default inbound SSH rule if that installation created it, then adds the private LAN rule. It preserves pre-existing rules.
- A running service means sshd is listening locally. The network, firewall, listener addresses and Windows policy determine whether another device can connect. If Windows Firewall is stopped, review the PC's network protection before enabling remote access. SSH Desk does not configure a router or forward internet traffic.
- SSH Desk detects the Windows system directories and common Program Files installations from the local service registration. It preserves ListenAddress entries. Custom service arguments, external Include files, multiple ports and existing authentication restrictions can limit automatic edits. The app does not manage domain accounts.
- Before changing sshd_config, SSH Desk checks the candidate with sshd -t and saves the old file beside it in %ProgramData%\ssh as sshd_config.sshdesk-*.bak. It attempts to restore the service and configuration if a change fails. For manual recovery, stop SSH locally, preserve the current file, restore the appropriate backup as sshd_config with its original permissions, then start the service again.
- Removing SSHDesk.exe leaves Windows accounts, OpenSSH, configuration and firewall changes on that computer. Restoring an sshd_config backup does not reverse password changes.

## Microsoft documentation

- [Connection profiles by interface](https://learn.microsoft.com/en-us/powershell/module/netconnection/get-netconnectionprofile) and [Windows network categories](https://learn.microsoft.com/en-us/windows/win32/api/netlistmgr/ne-netlistmgr-nlm_network_category)
- [Active firewall profiles](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nf-netfw-inetfwpolicy2-get_currentprofiletypes) and [local firewall status versus group policy](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nf-netfw-inetfwpolicy2-get_firewallenabled)

- [OpenSSH installation and prerequisites](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)
- [Features on Demand and offline installation](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/cant-install-openssh-features)
- [Windows OpenSSH Server configuration](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)
- [.NET Framework support by Windows version](https://learn.microsoft.com/en-us/dotnet/framework/get-started/system-requirements)


