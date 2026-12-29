Download **SSHDesk.exe** and run it on the Windows PC that will receive SSH connections. Approve the administrator prompt. The portable ZIP includes the guide and third-party notices. This build is unsigned.

### Administrator sign-in

1. Choose **Administrator** and select an existing local administrator. Check the port and access rules, then click **Apply and start**. SSH Desk verifies the account identity and group membership before and after applying the settings.
2. Click **Copy** and run the SSH command on the other computer. Verify the host key fingerprint and sign in with the Windows account password or an authorized key.
3. Use **Copy check** and run the copied command inside the SSH session. A result of `True` confirms active administrator rights in that session.

SSH Desk leaves UAC and Windows group memberships unchanged. New accounts are standard users.

### Installation

Use Windows Update or matching Windows Features on Demand media for production PCs. The bundled Microsoft OpenSSH 10.4 Preview installer is for test PCs only.

The build passed 265 local checks. A remote administrator sign-in has not been tested.
