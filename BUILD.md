# Build and test

Build on Windows with Go 1.27.5 or later on PATH and the desktop .NET Framework compiler. End users do not need Go. Extract the source ZIP into a writable local folder. From a PowerShell session that allows local scripts, run the following command in the SSHDesk folder.

    .\build.ps1 -Test

The build uses the desktop .NET Framework C# compiler included with Windows. When the packages folder is absent, the script downloads the three official OpenSSH 10.4.0.0 Preview MSI files from PowerShell/Win32-OpenSSH into the build directory. It verifies each SHA-256 digest against Installer.cs. The full offline source ZIP already includes those files. The script builds the icon and embeds three XAML views, the icon, three compressed SSH workers, three offline packages and the elevation manifest into bin\SSHDesk.exe. Only that executable is needed to run SSH Desk.

The Go module uses the SSH and Argon2id implementations from golang.org/x/crypto. The source archive includes vendored Go modules for offline builds. The repository uses the versions in endpoint/go.mod and endpoint/go.sum. The build compiles the worker separately for Windows amd64, 386 and arm64 with CGO disabled. Go tests use a simulated SSH peer on loopback and never launch a shell.

The separate bin\Tests.exe exercises the UI offscreen with simulated services, tests configuration edits and rollback, and reads local service status if available. It never installs or starts sshd, creates Windows users, or changes firewall policy. For an optional integration check, place a disposable OpenSSH test host key at verify\verify_host beside the bin folder. With a supported sshd installation available the test runner calls sshd -t on synthetic configurations. Never use a production host key.

Administrator tests cover account filtering, selection, cancellation, role revocation, name reuse with a different SID, preservation of custom sign-in rules and generation of commands for names with spaces. The local integration check reads the number of eligible administrators. The local tests use simulated accounts and do not sign in to the Windows service. They also verify the protected record, SSH configuration rules, worker credential enrollment, password changes and dedicated UI states. Real account lifecycle testing belongs on an isolated disposable Windows machine.

The release targets .NET Framework 4.7.2 or later and uses AnyCPU without Prefer32Bit. The Windows service and firewall rules live on the destination PC. The program directory can be read-only. Machine-specific values in the tests are synthetic and are not compiled into SSHDesk.exe.

