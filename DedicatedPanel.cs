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
        private bool showDedicated,changing;
        private TextBox dedicatedName,listen;
        private PasswordBox previous,next,again;
        private ComboBox bindings;
        private CheckBox autoStart;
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
            bindings.SelectionChanged+=(o,e)=>{if (showDedicated && !busy) RenderDedicated();};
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
            showDedicated=changing=false;
            ShowTable(Find<RadioButton>("SessionsTab").IsChecked==true);
        }

        internal void ChooseDedicated(ManagedAccount item)
        {
            ClearSecrets();
            ClearDedicated();
            chosen=item;
            showDedicated=true;
            changing=dirty=false;
            Show("Notice",false);
            int suggested=2222;
            while (suggested<65535 && (current.Port==suggested || entries.Any(e=>e.Profile.Port==suggested))) ++suggested;
            dedicatedName.Text=item==null?"":item.Profile.Name;
            listen.Text=(item==null?suggested:item.Profile.Port).ToString();
            autoStart.IsChecked=item!=null && item.Profile.Boot;
            bindings.ItemsSource=current.Bindings;
            if (item!=null && item.Profile.Bind!="")
                bindings.SelectedItem=current.Bindings.FirstOrDefault(a=>a.Cidr==item.Profile.Bind);
            else bindings.SelectedIndex=current.Bindings.Length==0?-1:0;
            ShowTable(Find<RadioButton>("SessionsTab").IsChecked==true);
            SyncSelection();
            PaintStatus();
            RenderDedicated();
            if (item==null) dedicatedName.Focus();
        }

        private void RenderDedicated()
        {
            bool adding=chosen==null;
            bool live=!adding && chosen.Live;
            bool recover=!adding && !live && chosen.Profile.NeedsCleanup;
            bool blocked=!current.Running || current.LivePort==0 || current.ConfigError!="" || current.Config.Only!="" ||
                current.Config.AccessRules || current.Config.Locked!="" || current.Config.PasswordRestricted;
            dedicatedName.IsEnabled=adding;
            D<TextBlock>("Heading").Text=changing?"Change SSH password":adding?"New SSH administrator":chosen.Profile.Name+"   /   SSH admin";
            D<TextBlock>("State").Text=recover?"Review access":live?chosen.Profile.Boot?"Starts with Windows":"SSH enabled":adding?"New account":"Disabled";
            D<Border>("Pill").Background=Brush(live?"#D1F4E7":"#E0E8F6");
            D<TextBlock>("State").Foreground=Brush(live?"#115944":"#385783");
            var address=bindings.SelectedItem as BindAddress;
            string notice="";
            if (!changing && !recover && !live)
            {
                notice=address==null?"Select an available listen address.":address.Notice;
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
            submit.IsEnabled=live || recover || changing || (!blocked && address!=null && address.CanUse);
            submit.Content=recover?"Disable and clean up":live?"Disable access":changing?"Save password":adding?"Create and start":"Enable and start";
            submit.Background=Brush(live||recover?"#AC3044":"#265FE3");
            D<TextBlock>("Hint").Text=recover?"An earlier session needs cleanup. Disable this account before starting it again.":
                changing?"This only changes the SSH password. Access stays disabled.":
                live?chosen.Profile.Boot?"Starts with Windows. Disable to edit or delete.":"Minimize to keep running. Disable to edit or delete.":
                blocked?"Start OpenSSH and resolve any sign-in restrictions first.":
                "Starting restarts Windows OpenSSH and may interrupt other sessions.";
            if (live)
            {
                D<TextBlock>("Fingerprint").Text=chosen.Access.Fingerprint;
                D<TextBlock>("Log").Text=chosen.Access.Last;
            }
        }

        private async Task FinishDedicated(ManagedAccount item,string message,Exception failure)
        {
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
                    ChooseDedicated(null);
                    dedicatedName.Text=item.Profile.Name;
                    listen.Text=item.Profile.Port.ToString();
                    bindings.SelectedItem=current.Bindings.FirstOrDefault(a=>a.Cidr==item.Profile.Bind);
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
            if (busy || !showDedicated) return;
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
                        if (current.LivePort==0 || !current.Running) throw new InvalidOperationException("Start Windows OpenSSH first.");
                        if (current.Port==n || entries.Any(e=>e!=item && e.Live && e.Profile.Port==n))
                            throw new ArgumentException("Choose a free port different from every active SSH port.");
                        if (create && (entries.Any(e=>string.Equals(e.Profile.Name,name,StringComparison.OrdinalIgnoreCase)) || current.Users.Any(u=>u.Matches(name))))
                            throw new ArgumentException("This account already exists. Choose its row to manage it.");
                        if (address==null) throw new ArgumentException("Select an address available on this PC.");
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
