using System;
using System.Linq;
using System.Net;
using System.Windows;
using System.Windows.Media;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

namespace SSHDesk
{
    internal sealed partial class Desk
    {
        private void Announce(string message, int type)
        {
            var box = Find<Border>("Notice");
            Show("Notice",!string.IsNullOrWhiteSpace(message));
            box.Background = Brush(type==1 ? "#E7F8F2" : type==2 ? "#FFF0F0" : "#FFF6DF");
            box.BorderBrush = Brush(type==1 ? "#B7EBD9" : type==2 ? "#F7CACA" : "#F3DFAC");
            Text("NoticeText").Foreground = Brush(type==1 ? "#0F7154" : type==2 ? "#A42C39" : "#825411");
            Text("NoticeText").Text=message;
            Button("CopyError").Content="Copy error";
            Show("CopyError",type==2);
        }

        private void SetBusy(bool value, string title)
        {
            busy = value;
            bool canEdit = !value && current!=null && current.Installed && !current.Disabled && current.ConfigError=="";
            Find<StackPanel>("Editor").IsEnabled = canEdit;
            Button("Apply").IsEnabled = canEdit;
            Button("Reset").IsEnabled = !value;
            Button("Refresh").IsEnabled = !value;
            Find<Border>("DirectoryCard").IsEnabled=!value && current!=null;
            Find<ContentControl>("DedicatedHost").IsEnabled=!value && current!=null;
            Button("Dedicated").IsEnabled = !value && current!=null;
            Button("AddWindows").IsEnabled = canEdit;
            Button("Power").IsEnabled = !value && current!=null;
            if (value)
            {
                Show("Notice",false);
                Text("Headline").Text=title;
                Text("Badge").Text="SSH";
                Text("Command").Text="Please wait…";
                Text("Footer").Text="Keep this window open until the operation finishes.";
                Find<System.Windows.Shapes.Ellipse>("Dot").Fill=Brush("#8CCAFA");
                Find<System.Windows.Shapes.Ellipse>("Halo").Fill=Brush("#468ACBFA");
                Button("Address").IsEnabled=Button("Copy").IsEnabled=false;
            }
            else if (current==null) PaintStatus();
            else Edited();
        }

        internal void Populate(Status s, LocalAdmin appliedAdmin=null, bool preserveStart=false)
        {
            var previous=appliedAdmin ?? (admin.IsChecked==true ? confirmedAdmin : null);
            var selection=SelectedAdmin;
            bool samePc=current!=null && s.Computer==current.Computer;
            var draft=chosen==null ? null : chosen.Profile;
            current = s;
            MergeAccounts(s);
            // Keep the password boxes in place. Never restore a draft onto a
            // different computer or a replaced, removed or now-active account.
            bool keepStart=preserveStart && s.Computer==editorComputer && EditingStart && (chosen==null ||
                (entries.Contains(chosen) && chosen.Profile.Sid==draft.Sid && chosen.Profile.Name==draft.Name));
            if (!keepStart) ResetDedicatedView();
            Text("Computer").Text=s.Computer;
            Text("Computer").ToolTip="This computer  ·  "+s.Computer;
            filling = true;
            if (keepStart) SetListenChoices(bindings.SelectedItem as BindAddress ?? missingBinding);
            ClearSecrets();
            editingPassword = false;
            newName="";
            typingNew=false;
            var preferred=s.AdminFor(s.User);
            bool keepAdmin=samePc && previous!=null && preferred!=null && preferred.Sid==previous.Sid && previous.Matches(s.User);
            var selectedNow=selection==null ? null : s.AdminFor(selection.Name);
            bool invalidated=samePc && !keepAdmin && (previous!=null ||
                (selection!=null && (selectedNow==null || selection.Sid!=selectedNow.Sid)));
            confirmedAdmin=keepAdmin ? preferred : null;
            adminList.ItemsSource=s.Admins;
            adminList.SelectedItem=invalidated ? null : preferred ?? (s.Admins.Length==1 ? s.Admins[0] : null);
            if (keepAdmin || invalidated || (preferred!=null && s.Users.Any(u=>u.Sid==preferred.Sid))) admin.IsChecked=true;
            else existing.IsChecked=true;
            user.Text=existingName=s.User;
            port.Text=s.Config.Port.ToString();
            port.IsEnabled=s.Config.Locked=="" && !s.Config.Dedicated;
            single.IsChecked=s.Config.Only!="";
            single.IsEnabled=!s.Config.Dedicated && !s.Config.AccessRules && s.Config.Locked=="";
            lan.IsChecked=s.LanPort>0;
            lan.IsEnabled=s.RuleError=="" && s.Config.Locked=="";
            Text("SingleDetail").Text = s.Config.Dedicated ? "Disable SSH admins to change this rule or port." : s.Config.AccessRules || s.Config.Locked!="" ? "Existing access rules in sshd_config apply." :
                "Blocks all other SSH accounts on this PC.";
            Text("LanDetail").Text = s.RuleError!="" ? "Check the Windows Firewall service." :
                "Adds a rule for this private subnet only.";
            lan.ToolTip = s.RuleError != "" ? s.RuleError : "Manages only the SSH Desk firewall rule. Other firewall rules may still allow connections.";
            filling=false;
            UpdateMode();
            SetBusy(false,"");
            PaintDirectory();
            if (keepStart) {RenderDedicated();return;}
            string issue = new[]{ s.Problem, !s.Installed ? "Choose Install and start. If Windows Update fails, select Bundled offline installer or local feature media." : "",
                s.Disabled ? "sshd is disabled. Starting it requires switching the service to Manual." : "",
                s.ConfigError, s.Config.Locked, s.RuleError, s.Config.PasswordRestricted ? "SSH policy restricts password sign-in on this PC. Review the authentication settings." : "",
                s.Config.AccessRules ? "This PC has SSH access rules. Check that they allow the selected account." : ""
                }.FirstOrDefault(x=>!string.IsNullOrEmpty(x));
            Announce(issue,0);
        }

        private void PaintStatus()
        {
            bool online = current!=null && current.Running;
            bool live = online && current.LivePort>0;
            bool missing = current!=null && !current.Installed;
            Text("Headline").Text = current==null ? "SSH status unavailable" : missing ? "Set up OpenSSH" :
                online ? (live ? "SSH is running" : "Checking listener") : current.Disabled ? "SSH is disabled" : "SSH is stopped";
            Text("Badge").Text = current==null || missing || (online && !live) ? "sshd" : "TCP " + current.Port;
            Find<System.Windows.Shapes.Ellipse>("Dot").Fill=Brush(live ? "#56E4B1" : "#FFBE70");
            Find<System.Windows.Shapes.Ellipse>("Halo").Fill=Brush(live ? "#3356E4B1" : "#33FFBE70");
            Text("PowerLabel").Text = online ? "Stop service" : missing ? "Install and start" : "Start service";
            Find<System.Windows.Shapes.Path>("PowerIcon").Data=Geometry.Parse(online ? "M0,0 H10 V10 H0 Z" : "M0,0 L10,6 0,12 Z");
            if (current==null || !current.Addresses.Contains(selectedIP))
                selectedIP = current==null ? null : current.Addresses.FirstOrDefault();
            if (showDedicated && current!=null)
            {
                command=DedicatedCommand();
                Text("Command").Text=command!="" ? command : "Start this SSH admin to get the command";
                Text("Command").ToolTip=command==""?null:command;
                Text("CopyLabel").Text="Copy";
                Button("Address").IsEnabled=false;
                Button("Copy").IsEnabled=command!="";
                return;
            }
            var selected=NativeChoice();
            bool pendingUser=current!=null && (create.IsChecked==true ||
                (existing.IsChecked==true && selected==null && !string.Equals(user.Text.Trim(),current.User,StringComparison.OrdinalIgnoreCase)));
            bool unavailable=selected!=null && selected.Unavailable;
            command = current==null || pendingUser || unavailable ? "" : current.Command(selectedIP,selected!=null?selected.Name:current.User);
            bool waiting=admin.IsChecked==true && (SelectedAdmin==null || confirmedAdmin==null ||
                SelectedAdmin.Sid!=confirmedAdmin.Sid || dirty);
            if (waiting) command="";
            Text("Command").Text = waiting ? (SelectedAdmin==null ? "Choose a local administrator" : "Apply to update the SSH command") :
                unavailable ? "This Windows account is unavailable" :
                pendingUser ? "Apply to update the SSH command" :
                current!=null && current.Config.IsExcluded(selected==null?current.User:selected.Name) ? "SSH access is blocked for this user" :
                command!="" ? command : !live ? "Start SSH to see the connection command" :
                "Choose a local account and an IP address";
            Text("Command").ToolTip = command=="" ? null : command;
            Button("Address").IsEnabled=live && current.Addresses.Length>1;
            Button("Copy").IsEnabled=command!="";
            Text("CopyLabel").Text="Copy";
        }

        private void ChooseAddress()
        {
            var menu=new ContextMenu { Placement=PlacementMode.Bottom, PlacementTarget=Button("Address") };
            foreach (string address in current.Addresses)
            {
                var item=new MenuItem { Header=address+(IPAddress.IsLoopback(IPAddress.Parse(address)) ? "   This PC only":""),
                    IsChecked=selectedIP==address, Padding=new Thickness(9,6,16,6) };
                item.Click += (o,e) => { selectedIP=address; PaintStatus(); };
                menu.Items.Add(item);
            }
            menu.IsOpen=true;
        }
        private void Copy()
        {
            if (string.IsNullOrEmpty(command)) return;
            try
            {
                Clipboard.SetText(command);
                Button("CopyCheck").Content="Copy check";
                Text("CopyLabel").Text="Copied";
                copyTimer.Stop();
                copyTimer.Start();
            }
            catch (Exception) { Announce("The clipboard is busy. Try copying again.",0); }
        }
    }
}
