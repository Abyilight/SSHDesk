using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Windows;

namespace SSHDesk
{
    internal sealed partial class Desk
    {
        private bool AllowDiscard() { return !HasDraft() || Ask("Your edits have not been applied to this PC.","Discard changes?","Discard"); }

        private void Help()
        {
            Prompt("Connect from another computer",
                "1. Choose a reachable IP on this PC and click Copy.\n" +
                "2. Paste the command into a terminal on the other computer. Verify the host key fingerprint the first time you connect.\n" +
                "3. Type the Windows account password. The terminal will hide the characters.\n\n" +
                "Windows accounts\nSSH Desk remembers the username for this PC only. A new account is a standard local Windows user. Windows password policy applies. Changing its password affects Windows sign-in.\n\n" +
                "Administrator\nUse an existing local administrator with its Windows password or SSH key. Copy check verifies session rights.\n\n" +
                "SSH admin\nSelect + SSH admin for an independent password and port. Choose a row to manage it here. Minimize to the tray to keep temporary access running. Disable it to edit or delete it. If Windows Firewall is already off on a private network, SSH Desk restricts the dedicated port to the selected subnet without adding a firewall rule.\n\n" +
                "Delete account\nSelect a user created with SSH Desk. Sign out standard users first. Delete account removes the local Windows identity, not its profile files. Use Block SSH instead to keep the account.\n\n" +
                "Connections\nReview active connections by account, source and time. Disconnect only ends the selected connection. Block SSH prevents new sign-ins without disabling Windows. Unverified sockets are read-only.\n\n" +
                "Access\nThe single-account option restricts all SSH sign-ins, including key-based access. The private LAN rule only applies on private networks to this subnet. Other firewall rules remain in effect.\n\n" +
                "Service and backups\nOpening SSH Desk starts sshd. Click Stop service to turn it off. When editing sshd_config, SSH Desk saves the original as a .bak file in %ProgramData%\\ssh.",
                "Close",false,true).ShowDialog();
        }

        internal async Task Reload(bool onOpen)
        {
            string restore=SelectedKey();
            SetBusy(true,"Checking SSH");
            await polling;
            Exception failure=null;
            try
            {
                var s=await Task.Run(()=>ReadSnapshot());
                if (onOpen && s.Installed && !s.Disabled && !s.Running)
                {
                    current=s;
                    SetBusy(true,"Starting SSH");
                    await Task.Run(()=>server.Start(false,false));
                    s=await Task.Run(()=>ReadSnapshot());
                }
                Populate(s,preserveStart:!onOpen);
                RestoreSelection(restore);
                if (onOpen && (!s.Installed || (s.Disabled && !s.Running))) await Power();
            }
            catch (Exception ex) { failure=ex; }
            if (failure!=null) await Failed(failure,false);
        }

        private async Task Failed(Exception error, bool keepEdits)
        {
            string message=error.Message;
            if (error.InnerException!=null && !message.Contains(error.InnerException.Message))
                message += "\n" + error.InnerException.Message;
            try
            {
                Status after = await Task.Run(()=>ReadSnapshot());
                if (keepEdits && current!=null && current.Config.Text==after.Config.Text &&
                    current.LanPort==after.LanPort && current.Running==after.Running &&
                    current.LivePort==after.LivePort && current.Installed==after.Installed)
                    SetBusy(false,"");
                else Populate(after,preserveStart:true);
            }
            catch (Exception)
            {
                current=null;
                dirty=false;
                Show("Reset",false);
                SetBusy(false,"");
                Text("Footer").Text="Resolve the issue, then click Refresh.";
            }
            Announce(message,2);
        }

        internal async Task Power()
        {
            Status s=current;
            if (s==null || busy) return;
            if (s.Running && entries.Exists(entry=>entry.Live))
            {
                Announce("Disable active SSH administrators before stopping the shared OpenSSH service.",0);
                return;
            }
            string source=null;
            if (!s.Installed)
            {
                if (!s.SupportsFeature)
                {
                    Announce("Automatic installation is available on Windows 10 version 1809 or later, Windows 11 and Windows Server 2019 or later.",0);
                    return;
                }
                var setup=SetupPrompt();
                if (confirmation!=null)
                {
                    if (!confirmation("Install OpenSSH Server?")) return;
                }
                else
                {
                    if (setup.ShowDialog()!=true) return;
                    source=setup.Tag as string;
                    if (Tools.FirewallStopped())
                    {
                        if (!Ask("Windows Defender Firewall is stopped. OpenSSH setup may fail or expose remote access without it. Start the firewall service and continue setup? This may affect network connections.",
                            "Start Windows Firewall?", "Start firewall")) return;
                        SetBusy(true,"Starting firewall");
                        Exception issue=null;
                        try { await Task.Run(()=>Tools.StartFirewall()); }
                        catch (Exception e) { issue=e; }
                        if (issue!=null)
                        {
                            await Failed(new InvalidOperationException("Windows Firewall could not start. Check the MpsSvc and Base Filtering Engine services.",issue),false);
                            return;
                        }
                    }
                }
            }
            if (!s.Running && s.Disabled && !Ask("Windows has disabled sshd. This changes its startup type to Manual and starts the service now.","Enable SSH?","Enable and start")) return;
            if (s.Running && !Ask("Stopping SSH prevents new sign-ins and may interrupt active connections.","Stop SSH on this PC?","Stop service")) return;
            bool starting=!s.Running;
            ClearSecrets();
            SetBusy(true,s.Running ? "Stopping SSH" : s.Installed ? "Starting SSH" : "Installing OpenSSH");
            await polling;
            if (!s.Installed) Text("Command").Text="Windows is installing OpenSSH. This can take a few minutes.";
            Exception failure=null;
            try
            {
                if (starting) await Task.Run(()=>server.Start(!s.Installed,s.Disabled,source));
                else await Task.Run(()=>server.Stop());
                Populate(await Task.Run(()=>ReadSnapshot()),preserveStart:starting);
            }
            catch (Exception ex) { failure=ex; }
            if (failure!=null) await Failed(failure,false);
        }

        private string ConfirmText(Change c)
        {
            var lines=new List<string>();
            var before=c.Before;
            if (c.Admin!=null || (!c.Create && before.AdminFor(c.User)!=null))
            {
                lines.Add("Use "+c.User+", an existing local administrator on "+before.Computer+", for SSH. Anyone signing in as this account may control this PC.");
                if (before.Config.AccessRules || before.Config.Locked!="" || before.Config.PasswordRestricted)
                    lines.Add("Existing SSH policies still apply. Check that they allow this account and its sign-in method.");
            }
            if (c.Create) lines.Add("Create a standard Windows account named "+c.User+" on this PC.");
            if (c.ChangePassword) lines.Add("Change the Windows sign-in password for "+c.User+".");
            if (before.Config.Port != c.Port) lines.Add("SSH will listen on TCP port "+c.Port+".");
            if (c.SingleUser && before.Config.Only != c.User.ToLowerInvariant())
                lines.Add("Only "+c.User+" will be allowed to sign in over SSH.");
            if (!c.SingleUser && before.Config.Only != "") lines.Add("Remove the single-account restriction added by SSH Desk.");
            if (before.RuleError=="" && c.LanPort!=before.LanPort)
                lines.Add(c.Lan ? "Allow private subnet connections on TCP port "+c.Port+"." : "Remove the SSH Desk firewall rule.");
            if (before.Running && (before.Config.Text!=c.Edited ||
                (before.LivePort!=c.Port && before.Config.Locked=="")))
                lines.Add("SSH will restart. Active connections may be interrupted.");
            if (lines.Count==0) return "";
            return string.Join("\n\n",lines);
        }

        internal async Task Apply()
        {
            if (busy || current==null) return;
            using (var c=new Change())
            {
                try
                {
                    c.Before=current;
                    c.Admin=SelectedAdmin;
                    if (admin.IsChecked==true && c.Admin==null)
                        throw new InvalidOperationException("Choose an enabled local administrator first.");
                    c.User=c.Admin!=null ? c.Admin.Name : user.Text.Trim();
                    c.Port=Input.Port(port.Text);
                    c.Create=create.IsChecked==true;
                    c.ChangePassword=existing.IsChecked==true && editingPassword;
                    c.SingleUser=single.IsChecked==true;
                    c.Lan=lan.IsChecked==true;
                    if (c.ChangePassword) c.Old=old.SecurePassword;
                    if (c.ChangePassword || c.Create)
                    {
                        c.Next=secret.SecurePassword;
                        c.Confirmation=confirm.SecurePassword;
                    }
                    c.Check();
                    if (current.Config.IsBlocked(c.User))
                        throw new InvalidOperationException("This user is blocked for SSH. Choose Allow SSH first.");
                }
                catch (Exception ex) { Announce(ex.Message,2); return; }
                string ask=ConfirmText(c);
                if (ask!="" && !Ask(ask,c.Admin==null ? "Apply these changes?" : "Use this administrator?","Apply and start")) return;
                ClearSecrets();
                SetBusy(true,"Applying changes");
                await polling;
                string warning="";
                Exception failure=null;
                try { warning=await Task.Run(()=>server.Apply(c)); }
                catch (Exception ex) { failure=ex; }
                if (failure!=null) { await Failed(failure,c.Admin==null); return; }
                try
                {
                    var updated=await Task.Run(()=>ReadSnapshot());
                    Populate(updated,c.Admin);
                    if (c.Admin!=null && (SelectedAdmin==null || SelectedAdmin.Sid!=c.Admin.Sid))
                        Announce("Cannot confirm the selected administrator. Refresh and check the account before connecting. "+warning,0);
                    else if (warning!="") Announce(warning,0);
                    else if (updated.Problem=="" && updated.Running && !updated.Config.AccessRules && updated.Config.Locked==""
                        && !updated.Config.PasswordRestricted && updated.RuleError=="")
                        Announce(c.Admin!=null ? "SSH is running. Connect as "+c.Admin.Name+" and check session rights after sign-in." :
                            c.Create ? "Account created. Copy the command above to connect." :
                            c.ChangePassword ? "Windows password updated. SSH is running." : "Settings applied. SSH is running.",1);
                    else if (updated.Running)
                        Text("NoticeText").Text="Changes applied. "+Text("NoticeText").Text;
                }
                catch (Exception ex)
                {
                    failure=new InvalidOperationException("Changes were applied, but the status could not be updated. Click Refresh.\n"+ex.Message);
                }
                if (failure!=null) await Failed(failure,false);
            }
        }
    }
}
