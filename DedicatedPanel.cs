using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Threading.Tasks;

namespace SSHDesk
{
    internal sealed partial class Desk
    {
        private StackPanel dedicatedView;
        private ManagedAccount chosen;
        private string editorComputer;
        private bool showDedicated,changing;
        private TextBox dedicatedName,listen;
        private PasswordBox previous,next,again;
        private ComboBox bindings;
        private BindAddress missingBinding;
        private CheckBox autoStart;
        private bool EditingStart
        {
            get {return showDedicated && !changing && (chosen==null || (!chosen.Live && !chosen.Profile.NeedsCleanup));}
        }
        internal T D<T>(string key) where T:class {return (T)dedicatedView.FindName(key);}
        private void Visible(string key,bool visible) {D<UIElement>(key).Visibility=visible?Visibility.Visible:Visibility.Collapsed;}

        private void BindDedicated()
        {
            using (var stream=typeof(Desk).Assembly.GetManifestResourceStream("Dedicated.xaml"))
                dedicatedView=(StackPanel)XamlReader.Load(stream);
            Find<ContentControl>("DedicatedHost").Content=dedicatedView;
            dedicatedName=D<TextBox>("Login");
            listen=D<TextBox>("Listen");
            previous=D<PasswordBox>("PreviousSecret");
            next=D<PasswordBox>("Next");
            again=D<PasswordBox>("Again");
            bindings=D<ComboBox>("Bind");
            autoStart=D<CheckBox>("AutoStart");
            bindings.SelectionChanged+=(o,e)=>{if (showDedicated && !busy && !filling) RenderDedicated();};
            ToolTipService.SetShowOnDisabled(D<Button>("Submit"),true);
            D<Button>("Change").Click+=(o,e)=>{ClearDedicated();changing=true;RenderDedicated();previous.Focus();};
            D<Button>("Submit").Click+=async(o,e)=>await SubmitDedicated();
            D<Button>("Delete").Click+=async(o,e)=>await DeleteDedicated();
            D<Button>("Back").Click+=(o,e)=>{
                if (changing) {changing=false;ClearDedicated();RenderDedicated();}
                else Populate(current);
            };
        }

        private void ClearDedicated() {previous.Clear();next.Clear();again.Clear();}

        private bool DedicatedDraft()
        {
            if (changing || (chosen!=null && chosen.Live)) return changing;
            if (chosen==null)
            {
                using (var a=next.SecurePassword)
                using (var b=again.SecurePassword) return dedicatedName.Text.Length>0 || a.Length!=0 || b.Length!=0 || autoStart.IsChecked==true;
            }
            return
                listen.Text!=chosen.Profile.Port.ToString() || autoStart.IsChecked!=chosen.Profile.Boot ||
                (chosen.Profile.Bind!="" && bindings.SelectedItem!=null && ((BindAddress)bindings.SelectedItem).Cidr!=chosen.Profile.Bind);
        }

        private string DedicatedCommand()
        {
            if (chosen==null || !chosen.Live || !chosen.Access.Active) return "";
            var p=chosen.Profile;
            return Input.Command(p.Name,p.Port,p.Bind.Split('/')[0]);
        }

        private void ResetDedicatedView()
        {
            ClearDedicated();
            chosen=null;
            editorComputer=null;
            missingBinding=null;
            showDedicated=changing=false;
            ShowTable(Find<RadioButton>("SessionsTab").IsChecked==true);
        }

        private void SetListenChoices(BindAddress wanted)
        {
            // A rescan creates new objects. Keep the same adapter and subnet, even
            // across a brief outage; never move a draft to a different network.
            BindAddress selected;
            if (wanted!=null)
                selected=current.Bindings.FirstOrDefault(a=>a.Cidr==wanted.Cidr && a.InterfaceIndex==wanted.InterfaceIndex);
            else if (chosen!=null && chosen.Profile.Bind!="")
                selected=current.Bindings.FirstOrDefault(a=>a.Cidr==chosen.Profile.Bind);
            else selected=current.Bindings.FirstOrDefault(a=>a.CanUse) ?? current.Bindings.FirstOrDefault();
            missingBinding=selected==null ? wanted : null;
            bindings.ItemsSource=current.Bindings;
            bindings.SelectedItem=selected;
        }

        internal void ChooseDedicated(ManagedAccount item,BindAddress restore=null)
        {
            ClearSecrets();
            ClearDedicated();
            chosen=item;
            editorComputer=current.Computer;
            showDedicated=true;
            changing=dirty=false;
            Show("Notice",false);
            int suggested=2222;
            while (suggested<65535 && (current.Port==suggested || entries.Any(e=>e.Profile.Port==suggested))) ++suggested;
            dedicatedName.Text=item==null?"":item.Profile.Name;
            listen.Text=(item==null?suggested:item.Profile.Port).ToString();
            autoStart.IsChecked=item!=null && item.Profile.Boot;
            SetListenChoices(restore);
            ShowTable(Find<RadioButton>("SessionsTab").IsChecked==true);
            SyncSelection();
            PaintStatus();
            RenderDedicated();
            if (item==null) dedicatedName.Focus();
        }

        private bool WaitingToStart()
        {
            return !busy && !exiting && EditingStart && (current==null || !D<Button>("Submit").IsEnabled) && !bindings.IsDropDownOpen &&
                Window.WindowState!=WindowState.Minimized && Find<RadioButton>("SessionsTab").IsChecked!=true;
        }

        // The session list alone cannot tell when sshd or the selected NIC is ready.
        // Use the same serialized poll, but only rescan for a blocked start form.
        private async Task RetryStartCheck()
        {
            if (!WaitingToStart()) return;
            var before=current;
            var editor=chosen;
            Status fresh=null;
            string error=null;
            try {fresh=await Task.Run(()=>ReadSnapshot());}
            catch (Exception ex) {error="Could not check OpenSSH. Retrying automatically. "+ex.Message;}
            // The user may have closed the form or resolved the issue during the read.
            if (before!=current || editor!=chosen || !WaitingToStart()) return;
            if (error!=null)
            {
                if (current==null) Announce(error,2);
                else RenderDedicated(error);
                return;
            }
            if (fresh.Computer!=editorComputer) return;
            if (current==null) Show("Notice",false);
            Populate(fresh,preserveStart:true);
        }

        private string StartIssue(BindAddress address)
        {
            if (!current.Installed) return "Choose Install and start above to set up Windows OpenSSH.";
            if (current.Disabled && !current.Running) return "Windows OpenSSH is disabled. Choose Start service above to review.";
            if (!current.Running) return "Windows OpenSSH is stopped. Choose Start service above.";
            if (current.Disabled) return "The sshd service is disabled. Review its startup type in Windows Services.";
            if (current.LivePort==0) return "Waiting for Windows OpenSSH to listen on TCP "+current.Config.Port+". Retrying automatically.";
            if (current.ConfigError!="") return current.ConfigError;
            if (current.Problem!="") return current.Problem;
            if (current.AdminError!="") return current.AdminError;
            var config=current.Config;
            if (config.Locked!="") return config.Locked;
            if (config.Only!="") return "Only "+config.Only+" can sign in. Select that row and review “Allow only this account”.";
            if (config.AccessRules) return "Review the Allow or Deny rules in sshd_config. SSH Desk will not override them.";
            if (config.PasswordRestricted) return "SSH password sign-in is restricted. Review authentication in sshd_config.";
            if (address==null) return "Choose an available address under Listen on.";
            if (!address.CanUse) return "Choose a Private address or This PC only under Listen on.";
            if (address.RequiresRule && current.RuleError!="") return current.RuleError;
            return "";
        }

        private void RenderDedicated(string checkError=null)
        {
            bool adding=chosen==null;
            bool live=!adding && chosen.Live;
            bool recover=!adding && !live && chosen.Profile.NeedsCleanup;
            dedicatedName.IsEnabled=adding;
            D<TextBlock>("Heading").Text=changing?"Change SSH password":adding?"New SSH administrator":chosen.Profile.Name+"   /   SSH admin";
            D<TextBlock>("State").Text=recover?"Review access":live?chosen.Profile.Boot?"Starts with Windows":"SSH enabled":adding?"New account":"Disabled";
            D<Border>("Pill").Background=Brush(live?"#D1F4E7":"#E0E8F6");
            D<TextBlock>("State").Foreground=Brush(live?"#115944":"#385783");
            var address=bindings.SelectedItem as BindAddress;
            string notice="";
            if (!changing && !recover && !live)
            {
                notice=address==null ? (missingBinding==null ? "Select an available listen address." :
                    "The selected address is no longer available. Waiting for it to return, or choose a different address.") : address.Notice;
                if (address!=null && address.Loopback && !current.Bindings.Any(b=>!b.Loopback && b.CanUse))
                    notice="No verified private LAN is available. Only this PC can connect.";
            }
            else if (live && chosen.Profile.SubnetOnly)
                notice="Windows Firewall was off at startup. SSH Desk restricts this port to "+
                    (address==null?"the selected subnet":address.Subnet)+".";
            D<TextBlock>("NetworkMessage").Text=notice;
            Visible("NetworkNotice",notice!="");
            Visible("Inputs",!live && !changing && !recover);
            Visible("Credentials",adding || changing);
            Visible("Previous",changing);
            Visible("Activity",live);
            Visible("AutoStart",!live && !changing && !recover);
            Visible("Delete",!adding && !changing);
            D<Button>("Delete").IsEnabled=!live && !recover;
            D<Button>("Delete").ToolTip=live || recover?"Disable access before deleting this account.":"Remove this dedicated Windows administrator and its SSH credentials.";
            ToolTipService.SetShowOnDisabled(D<Button>("Delete"),true);
            Visible("Change",!adding && !changing && !live && !recover);
            D<Button>("Back").Content=changing || adding?"Cancel":"Done";
            var submit=D<Button>("Submit");
            string issue=EditingStart ? checkError ?? StartIssue(address) : "";
            submit.IsEnabled=issue=="";
            submit.ToolTip=issue=="" ? null : issue;
            submit.Content=recover?"Disable and clean up":live?"Disable access":changing?"Save password":adding?"Create and start":"Enable and start";
            submit.Background=Brush(live||recover?"#AC3044":"#265FE3");
            var hint=D<TextBlock>("Hint");
            hint.Foreground=Brush(issue==""?"#435A7C":"#805106");
            hint.Text=recover?"An earlier session needs cleanup. Disable this account before starting it again.":
                changing?"This only changes the SSH password. Access stays disabled.":
                live?chosen.Profile.Boot?"Starts with Windows. Disable to edit or delete.":"Minimize to keep running. Disable to edit or delete.":
                issue!=""?issue:
                "Starting restarts Windows OpenSSH and may interrupt other sessions.";
            if (live)
            {
                D<TextBlock>("Fingerprint").Text=chosen.Access.Fingerprint;
                D<TextBlock>("Log").Text=chosen.Access.Last;
            }
        }

        private async Task FinishDedicated(ManagedAccount item,string message,Exception failure)
        {
            var requested=bindings.SelectedItem as BindAddress;
            Status fresh=null;
            try {fresh=await Task.Run(()=>ReadSnapshot());}
            catch (Exception ex) {failure=new InvalidOperationException((failure==null?message:failure.Message)+" Refresh failed: "+ex.Message);}
            if (fresh!=null) Populate(fresh);
            else {SetBusy(false,"");PaintDirectory();}
            if (item!=null)
            {
                var entry=entries.FirstOrDefault(x=>x.Profile.Id==item.Profile.Id);
                if (entry!=null) ChooseDedicated(entry);
                else if (failure!=null && item.Profile.Sid==null)
                {
                    ChooseDedicated(null,requested);
                    dedicatedName.Text=item.Profile.Name;
                    listen.Text=item.Profile.Port.ToString();
                }
            }
            if (failure==null) Announce(message,1);
            await PollNow();
            if (failure!=null) Announce(failure.Message,2);
        }

        internal async Task DeleteDedicated()
        {
            var item=chosen;
            if (busy || item==null || item.Live || changing || item.Profile.NeedsCleanup) return;
            if (!ConfirmRemoval(item.Profile.Name,"Permanently remove the dedicated local administrator "+item.Profile.Name+
                " and its SSH credentials from this PC. Windows may retain its profile files. No other account will be deleted.")) return;
            SetBusy(true,"Deleting account");
            await polling;
            Exception failure=null;
            try {await Task.Run(()=>item.Access.Delete(item.Profile)); entries.Remove(item);}
            catch (Exception ex) {failure=ex;}
            await FinishDedicated(failure==null?null:item,"Dedicated account deleted.",failure);
        }

        internal async Task SubmitDedicated()
        {
            if (busy || !showDedicated || current==null) return;
            var item=chosen;
            bool create=item==null;
            if (!create && (item.Live || item.Profile.NeedsCleanup))
            {
                if (!Ask("Disable "+item.Profile.Name+" and stop its connections? "+
                    (item.Profile.Boot?"This removes its Windows startup service. ":"")+
                    "Windows OpenSSH will restart and may interrupt other connections.","Disable SSH admin?","Disable access")) return;
                SetBusy(true,"Disabling access");
                await polling;
                Exception error=null;
                try {await Task.Run(()=>item.Access.Stop(item.Profile)); item.Profile.NeedsCleanup=false;}
                catch (Exception ex) {error=ex;item.Profile.NeedsCleanup=true;}
                item.Live=false;
                await FinishDedicated(item,item.Profile.Name+" disabled. Its dedicated port is closed.",error);
                return;
            }
            var address=bindings.SelectedItem as BindAddress;
            if (!changing)
            {
                string issue=StartIssue(address);
                if (issue!="") {Announce(issue,0);return;}
            }
            string message="";
            Exception failure=null;
            using (var oldPassword=previous.SecurePassword)
            using (var password=next.SecurePassword)
            using (var confirmation=again.SecurePassword)
            {
                try
                {
                    if (changing)
                    {
                        Input.Password(password,confirmation);
                        if (oldPassword.Length==0) throw new ArgumentException("Enter the current SSH password.");
                        if (Input.Same(password,oldPassword)) throw new ArgumentException("Choose a different SSH password.");
                        ClearDedicated();
                        SetBusy(true,"Saving password");
                        await polling;
                        await Task.Run(()=>item.Access.ChangePassword(item.Profile,oldPassword,password));
                        message="SSH password updated. The account is still disabled.";
                    }
                    else
                    {
                        string name=create?dedicatedName.Text.Trim():item.Profile.Name;
                        if (!DedicatedProfile.ValidName(name)) throw new ArgumentException(DedicatedProfile.NameHint);
                        int n=Input.Port(listen.Text);
                        if (current.Port==n || entries.Any(e=>e!=item && e.Live && e.Profile.Port==n))
                            throw new ArgumentException("Choose a free port different from every active SSH port.");
                        if (create && (entries.Any(e=>string.Equals(e.Profile.Name,name,StringComparison.OrdinalIgnoreCase)) || current.Users.Any(u=>u.Matches(name))))
                            throw new ArgumentException("This account already exists. Choose its row to manage it.");
                        if (create) Input.Password(password,confirmation);
                        bool boot=autoStart.IsChecked==true;
                        string scope=address.Scope;
                        string prompt=(create?"Create a new member of the local Administrators group":"Enable the dedicated administrator")+" named "+name+" on "+current.Computer+". Anyone with this SSH password can control this PC.\n\n"+
                            "Block desktop, Remote Desktop, batch and service logons. Restart Windows OpenSSH (other sessions may be interrupted). Verify administrator rights over loopback. Listen on "+address.Address+" port "+n+". "+scope+"\n\n"+
                            (boot?"Install an automatic Windows service for this account. It stays online after exit and starts OpenSSH at boot. It requires the same address and firewall mode at startup. Disable access to remove it.":"Minimize to keep this account running. Exiting SSH Desk disables it.");
                        if (!Ask(prompt,create?"Create an SSH administrator?":"Enable SSH administrator?",create?"Create and start":"Enable and start")) {ClearDedicated();return;}
                        ClearDedicated();
                        SetBusy(true,"Verifying access");
                        await polling;
                        var profile=create?new DedicatedProfile{Name=name}:item.Profile.Copy();
                        profile.Port=n;
                        profile.Bind=address.Cidr;
                        profile.Boot=boot;
                        profile.SubnetOnly=address.SubnetOnly;
                        if (create) item=new ManagedAccount{Access=MakeAccess(),Profile=profile};
                        await Task.Run(()=>item.Access.Start(profile,address,create?password:null));
                        item.Profile=profile;
                        item.Live=true;
                        if (create) entries.Add(item);
                        message="SSH access verified for "+name+". Check the fingerprint before connecting.";
                    }
                }
                catch (Exception ex) {failure=ex;}
            }
            if (!busy) {Announce(failure.Message,2);return;}
            await FinishDedicated(item,message,failure);
        }
    }
}
