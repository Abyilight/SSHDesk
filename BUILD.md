# Build and test

Build on Windows with Go 1.27.5 or later on PATH and the desktop .NET Framework compiler. End users do not need Go. Extract the source ZIP into a writable local folder. From a PowerShell session that allows local scripts, run the following command in the SSHDesk folder.

    .\build.ps1 -Test

The build uses the desktop .NET Framework C# compiler included with Windows. When the packages folder is absent, the script downloads the three official OpenSSH 10.4.0.0 Preview MSI files from PowerShell/Win32-OpenSSH into the build directory. It verifies each SHA-256 digest against Installer.cs. The full offline source ZIP already includes those files. The script builds the icon and embeds the main window, inline account editor and confirmation XAML, the icon, three compressed SSH workers, three offline packages and the elevation manifest into bin\SSHDesk.exe. Only that executable is needed to run SSH Desk.

The Go module uses the SSH and Argon2id implementations from golang.org/x/crypto. The source archive includes vendored Go modules for offline builds. The repository uses the versions in endpoint/go.mod and endpoint/go.sum. The build compiles the worker separately for Windows amd64, 386 and arm64 with CGO disabled. Go tests use a simulated SSH peer on loopback and never launch a shell.

The separate bin\Tests.exe exercises the UI offscreen with simulated services, tests configuration edits and rollback, and reads local service status if available. It never installs or starts sshd, creates Windows users, or changes firewall policy. For an optional integration check, place a disposable OpenSSH test host key at verify\verify_host beside the bin folder. With a supported sshd installation available the test runner calls sshd -t on synthetic configurations. Never use a production host key.

Administrator tests cover account filtering, selection, cancellation, role revocation, name reuse with a different SID, preservation of custom sign-in rules and generation of commands for names with spaces. The local integration check reads the number of eligible administrators. Manager tests cover legacy records, multiple independent account blocks, changes in either order, protected deny rules, shared-port conflicts, stale connection events, service snapshot identity, tray-independent editor lifetime, and single-connection cleanup. Windows TCP checks use isolated IPv4/IPv6 loopback sockets. The optional elevated socket-close check acts only on a socket created by the test process. The local tests use simulated accounts and do not sign in to the Windows service. They also verify the protected record, SSH configuration rules, worker credential enrollment, password changes and dedicated UI states. Real account lifecycle testing belongs on an isolated disposable Windows machine.

The standard user tests exercise the exact older description, receipt / SID binding, protected identities, stale selections, disabled accounts, active session checks, cancellation, typed confirmation, and cleanup of just the selected deny rule. Authentication tests exercise one-character enrollment and password changes, mixed case, international characters, quoted names and a short-password SSH session against the synthetic peer. Tests never invoke the Windows account deletion API.

The release targets .NET Framework 4.7.2 or later and uses AnyCPU without Prefer32Bit. The Windows service and firewall rules live on the destination PC. The program directory can be read-only. Machine-specific values in the tests are synthetic and are not compiled into SSHDesk.exe.

The start-form regression tests use the same poll as the four-second UI timer. They simulate a late listener, failing status reads, an explicit service start, policy changes and a network adapter disappearing and returning. They check that the form recovers without submitting, moving the selected address to a different adapter, or clearing credentials on refresh. Cancelling the form or switching computers still clears the password fields.


## Release verification

Use the full source archive (with packages and vendored modules). The Windows desktop test runner renders the account, connection, onboarding and setup views to the chosen output directory. The Go tests include a fake local SSH peer, an immediate command-exit case and a two-client disconnect isolation check. From the endpoint directory run `go test -mod=vendor -count=100 -run "TestPrivateSubnetFilter|TestPasswordEndpoint|TestDisconnectOnlyChosenClient"` for a stress run.

Private LAN tests cover per-interface network categories, multiple adapters, disabled versus unavailable firewall profiles, blocked inbound connections, mode and subnet changes, confirmation and cancellation, local-only mode and startup registration compatibility. The read-only system check reports eligible LAN options using the .NET Framework System.Management provider. The Go subnet test supplies synthetic peer addresses over loopback sockets, checks for a closed connection before the SSH banner outside the subnet and runs a session against the fake backend for an allowed client.

Real Windows enrollment and service registration are deliberately not part of the desktop tests. For an end-to-end check use a disposable desktop Windows VM with a snapshot:

1. Start with stock OpenSSH. Create two **This PC only** administrators on different ports. Confirm separate fingerprints, commands and simultaneous sign-ins, then check the individual connections list.
2. Disconnect one of two connections for a single account. Check the second connection still works. Block and unblock a disposable Windows user and verify only SSH login permission changes.
3. Minimize and restore the UI. Disable one dedicated account and check the other's listener and matched key rule. Review restart warnings separately from the single-connection test.
4. Explicitly opt in for one dedicated account, exit, then reboot the VM. Check its service, account SID and restrictions, private binding and health, and that no temporary account is restored. Stop the opted-in account and verify the matching service, firewall rule, temporary key and configuration block are removed.
5. In the VM, create a mixed-case test administrator and a standard user. Check the command for a name with spaces. Verify password changes for both types; Windows may reject a password under its own policy. Confirm that a signed-in standard user cannot be deleted, cancel deletion, then sign out and delete the test account. Verify its SID is gone and the other account still works.
6. In isolated private-network fixtures with the private firewall profile respectively on and already off, verify the subnet notice and confirmation. Check a same-subnet client, an out-of-subnet client, and local-only selection. Verify the profile stays unchanged and a scoped rule is added only in the on fixture. Check that a startup service stops rather than silently switching modes.
7. Delete only the test profiles and revert the VM. Never perform these lifecycle checks on a production SSH host.
