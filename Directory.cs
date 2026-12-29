using System;
using System.Linq;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace SSHDesk
{
    // Editor lifetime and listener lifetime are deliberately independent.
    internal sealed class ManagedAccount
    {
        public DedicatedProfile Profile;
        public IDedicated Access;
        public bool Live;
    }

    internal sealed class AccountRow
    {
        public LocalUser Local;
        public ManagedAccount Managed;
        public string Name {get{return Local!=null?Local.Name:Managed.Profile.Name;}}
        public string Key {get{return Local!=null?Local.Sid:Managed.Profile.Id;}}
        private bool Admin {get{return Local==null || Local.Admin;}}
        public string Role {get{return Local==null?"SSH admin":Admin?"Windows admin":"Standard";}}
        public int Port {get;set;}
        public string State {get;set;}
        public string Count {get;set;}
        public string Tint {get{return State=="Enabled"?"#E4F6F0":State=="Review"?"#FFF0DB":"#EFF2F7";}}
        public string Ink {get{return State=="Enabled"?"#106C52":State=="Review"?"#944802":"#526781";}}
        public string Dot {get{return Count=="0" || Count=="—"?"#B3C2D6":"#15B286";}}
        public string IconColor {get{return Admin?"#3269E1":"#637B9E";}}
        public string Icon {get{return Admin?"M8,1 L15,4 V9 C15,13 11,16 8,18 C5,16 1,13 1,9 V4 Z M5,9 L7,11 11,7":
            "M12,5 A4,4 0 1 1 4,5 A4,4 0 1 1 12,5 M1,17 C1,10 15,10 15,17";}}
        public bool SameRow(AccountRow other)
        {
            return Local==other.Local && Managed==other.Managed && State==other.State && Port==other.Port && Count==other.Count;
        }
        public override string ToString() {return Name+", "+Role+", "+State;}
    }

    internal sealed partial class Desk
    {
        private readonly List<ManagedAccount> entries=new List<ManagedAccount>();
        private readonly DispatcherTimer monitor=new DispatcherTimer{Interval=TimeSpan.FromSeconds(4)};
        private Task polling=Task.FromResult(0);
        private ListBox accounts,sessions;
        private bool syncing,exiting;
        private string sessionError="";
        private SshSession[] online=new SshSession[0];
        internal Func<IDedicated> MakeAccess=()=>new DedicatedAccess();

        private Status ReadSnapshot()
        {
            var snapshot=server.Inspect();
            if (!(server is WindowsServer)) return snapshot;
            var issues=new List<string>();
            try
            {
                snapshot.Profiles=DedicatedFiles.ReadAll(issues).ToArray();
                foreach (var p in snapshot.Profiles)
                {
                    try
                    {
                        p.NeedsCleanup=DedicatedAccess.Residual(p,snapshot.Config.Text);
                        if (p.Boot)
                        {
                            p.NeedsCleanup=true;
                            var link=new StartupLink();
                            link.Refresh(p);
                            p.Startup=link;
                            p.NeedsCleanup=false;
                        }
                    }
                    catch (Exception e) {p.NeedsCleanup=true;issues.Add(p.Name+": "+e.Message);}
                }
            }
            catch (Exception ex) {issues.Add(ex.Message);}
            try {snapshot.Bindings=BindAddress.Options();}
            catch (Exception ex) {issues.Add(ex.Message);}
            snapshot.ProfileError=string.Join("\n",issues);
            return snapshot;
        }

        private void MergeAccounts(Status status)
        {
            entries.RemoveAll(e=>!e.Live && !status.Profiles.Any(p=>p.Id==e.Profile.Id));
            foreach (var p in status.Profiles)
            {
                var item=entries.FirstOrDefault(e=>e.Profile.Id==p.Id);
                if (item==null)
                {
                    item=new ManagedAccount{Profile=p,Access=MakeAccess()};
                    entries.Add(item);
                }
                if (!item.Live)
                {
                    item.Profile=p;
                    if (p.Startup!=null && p.Startup.Active)
                    {
                        item.Access=new DedicatedAccess(p);
                        item.Live=true;
                    }
                }
            }
        }

        private void BindDirectory()
        {
            accounts=Find<ListBox>("AccountList");
            sessions=Find<ListBox>("SessionList");
            monitor.Tick+=async(o,e)=>await PollNow();
            Find<RadioButton>("AccountsTab").Checked+=(o,e)=>ShowTable(false);
            Find<RadioButton>("SessionsTab").Checked+=async(o,e)=>{ShowTable(true);await PollNow();};
            Button("Dedicated").Click+=(o,e)=>{
                if (busy || !AllowDiscard()) return;
                Find<RadioButton>("AccountsTab").IsChecked=true;
                ChooseDedicated(null);
            };
            Button("AddWindows").Click+=(o,e)=>{
                if (busy || !AllowDiscard()) return;
                Find<RadioButton>("AccountsTab").IsChecked=true;
                Populate(current);
                create.IsChecked=true;
                user.Focus();
            };
            Button("ToggleAccess").Click+=async(o,e)=>await ToggleAccess();
            Button("DeleteStandard").Click+=async(o,e)=>await DeleteStandard();
            accounts.PreviewMouseLeftButtonDown+=(o,e)=>{
                var element=e.OriginalSource as DependencyObject;
                var container=element==null ? null : ItemsControl.ContainerFromElement(accounts,element) as ListBoxItem;
                var row=container==null?null:container.DataContext as AccountRow;
                if (row!=null && container.IsSelected && !busy && row.Local!=null && row.Local.Admin && existing.IsChecked==true)
                {
                    e.Handled=true;
                    if (AllowDiscard()) Choose(row);
                }
            };
            accounts.SelectionChanged+=(o,e)=>{
                if (syncing || busy || filling) return;
                var row=accounts.SelectedItem as AccountRow;
                if (row==null) return;
                if (!AllowDiscard()) {SyncSelection();return;}
                Choose(row);
            };
            sessions.AddHandler(System.Windows.Controls.Button.ClickEvent,new RoutedEventHandler(async(o,e)=>{
                var button=e.OriginalSource as Button;
                var connection=button==null?null:button.Tag as SshSession;
                if (connection!=null) await Disconnect(connection);
            }));
        }

        private void ShowTable(bool connections)
        {
            Show("AccountTable",!connections);
            Show("SessionTable",connections);
            Show("NativeEditor",!connections && !showDedicated);
            Show("NativeFooter",!connections && !showDedicated);
            Show("DedicatedHost",!connections && showDedicated);
        }

        private bool HasDraft()
        {
            if (showDedicated) return DedicatedDraft();
            if (!dirty || current==null) return false;
            return editingPassword || create.IsChecked==true || port.Text!=current.Config.Port.ToString() ||
                single.IsChecked!=(current.Config.Only!="") || lan.IsChecked!=(current.LanPort>0) ||
                (existing.IsChecked==true && !current.Users.Any(u=>u.Matches(user.Text.Trim())));
        }

        private LocalUser NativeChoice()
        {
            if (current==null || create.IsChecked==true || showDedicated) return null;
            if (admin.IsChecked==true) return SelectedAdmin==null ? null : current.Users.FirstOrDefault(u=>u.Sid==SelectedAdmin.Sid);
            return current.Users.FirstOrDefault(u=>u.Matches(user.Text.Trim()));
        }

        private string SelectedKey()
        {
            if (showDedicated) return chosen==null ? null : chosen.Profile.Id;
            var local=NativeChoice();
            return local==null?null:local.Sid;
        }

        private void RestoreSelection(string key)
        {
            if (key==null || key==SelectedKey()) return;
            var row=accounts.Items.Cast<AccountRow>().FirstOrDefault(r=>r.Key==key);
            if (row!=null) Choose(row);
        }

        private void SyncSelection()
        {
            string key=SelectedKey();
            var row=accounts.Items.Cast<AccountRow>().FirstOrDefault(r=>r.Key==key);
            syncing=true;
            accounts.SelectedItem=row;
            if (row!=null && accounts.IsVisible) accounts.ScrollIntoView(row);
            syncing=false;
        }

        private void Choose(AccountRow row)
        {
            if (row.Managed!=null) {ChooseDedicated(row.Managed); return;}
            ResetDedicatedView();
            filling=true;
            ClearSecrets();
            typingNew=editingPassword=false;
            newName="";
            user.Text=existingName=row.Name;
            port.Text=current.Config.Port.ToString();
            single.IsChecked=current.Config.Only!="";
            lan.IsChecked=current.LanPort>0;
            if (row.Local.Admin)
            {
                admin.IsChecked=true;
                adminList.SelectedItem=current.AdminFor(row.Name);
            }
            else existing.IsChecked=true;
            filling=false;
            UpdateMode();
            Edited();
            ShowTable(Find<RadioButton>("SessionsTab").IsChecked==true);
            Show("Notice",false);
        }

        private void SetAccessButton()
        {
            var choice=NativeChoice();
            bool visible=choice!=null && !editingPassword;
            Show("DeleteStandard",visible && choice.CanDelete);
            Show("ToggleAccess",visible && !choice.Unavailable);
            if (!visible) return;
            if (choice.Unavailable)
            {
                Show("ChangeSecret",false);
                Text("AccountHint").Text="Unavailable in Windows. You can still delete this account.";
                return;
            }
            if (choice.CanDelete) Text("AccountHint").Text=choice.Creation=="" ?
                "Marked as created by an earlier SSH Desk version." : "Created by SSH Desk. Uses a Windows password.";
            var config=current.Config;
            bool blocked=config.IsBlocked(choice.Name);
            var action=Button("ToggleAccess");
            action.Content=blocked?"Allow SSH":"Block SSH";
            action.Foreground=Brush(blocked?"#1B57C7":"#AC3044");
            action.IsEnabled=current.Running && current.LivePort>0 && !config.AccessRules &&
                config.Only=="" && config.Locked=="" && current.Problem=="";
            action.ToolTip=action.IsEnabled?"Only affects new SSH logins, not Windows sign-in.":
                "Start SSH and resolve any existing SSH access rules first.";
            ToolTipService.SetShowOnDisabled(action,true);
            if (config.IsExcluded(choice.Name))
                Text("AccountHint").Text=blocked?"SSH is blocked. Windows sign-in is unchanged.":"Only "+config.Only+" is allowed. Review the single-account rule.";
        }

        internal async Task DeleteStandard()
        {
            var selected=NativeChoice();
            var before=current;
            if (busy || selected==null || !selected.CanDelete || editingPassword || !AllowDiscard()) return;
            string after;
            try
            {
                after=before.PlanRemoval(selected,before);
                Accounts.CheckIdle(selected,null,false,online);
            }
            catch (Exception ex) {Announce(ex.Message,0);return;}

            bool legacy=selected.Creation=="";
            string message="Permanently delete the local Windows account "+selected.Name+" on "+before.Computer+
                "? This removes Windows and SSH sign-in, not just SSH access. Windows profile files are not deleted. This cannot be undone."+
                (legacy?"\n\nThis older account is identified by its Windows description only. Confirm that SSH Desk created it.":"")+
                (after!=before.Config.Text?"\n\nRemove its SSH Desk block."+(before.Running?" Windows OpenSSH will restart and may interrupt other connections.":""):"");
            if (!ConfirmRemoval(selected.Name,message,legacy)) return;

            SetBusy(true,"Deleting account");
            await polling;
            string warning="";
            Exception failure=null;
            try {warning=await Task.Run(()=>server.DeleteStandard(selected,before));}
            catch (Exception ex) {failure=ex;}
            if (failure!=null) {await Failed(failure,false);return;}
            string result="Deleted the Windows account "+selected.Name+".";
            try
            {
                var fresh=await Task.Run(()=>ReadSnapshot());
                Populate(fresh);
                await PollNow();
                if (fresh.AdminError!="" || fresh.Users.Any(u=>u.Sid==selected.Sid))
                    Announce("Windows reported deletion, but the account list could not be verified. Click Refresh. "+warning,0);
                else Announce((result+" "+warning).Trim(),warning==""?1:0);
            }
            catch (Exception ex) {failure=new InvalidOperationException(result+" "+warning+" Refresh failed: "+ex.Message);}
            if (failure!=null) await Failed(failure,false);
        }

        internal async Task ToggleAccess()
        {
            var account=NativeChoice();
            if (busy || account==null || !Button("ToggleAccess").IsEnabled || !AllowDiscard()) return;
            bool block=!current.Config.IsBlocked(account.Name);
            string verb=block?"Block":"Allow";
            if (!Ask(verb+" new SSH sign-ins for "+account.Name+" on "+current.Computer+
                "? Windows sign-in and group membership will not change.\n\nWindows OpenSSH will restart. Other connections may be interrupted."+
                (block?" Make sure you can still sign in locally.":" Existing Windows authentication policies still apply."),
                verb+" SSH access?",verb+" SSH")) return;
            using (var change=new Change {Before=current,AccessUser=account,User=account.Name,Block=block,
                Port=current.Config.Port,Lan=current.LanPort>0})
            {
                SetBusy(true,"Updating access");
                await polling;
                try
                {
                    change.Check();
                    await Task.Run(()=>server.Apply(change));
                    Populate(await Task.Run(()=>ReadSnapshot()));
                    RestoreSelection(account.Sid);
                    if (current.Config.IsBlocked(account.Name)!=block) throw new InvalidOperationException("Could not verify the new SSH access rule.");
                    Announce(account.Name+(block?" is blocked from new SSH sign-ins.":" is no longer blocked by SSH Desk."),1);
                }
                catch (Exception ex) {SetBusy(false,"");Announce(ex.Message,2);}
            }
        }

        private string CountFor(string userName,bool managed)
        {
            int count=online.Count(s=>s.Dedicated==managed && string.Equals(s.User,userName,StringComparison.OrdinalIgnoreCase));
            if (!managed && (sessionError!="" || (count==0 && online.Any(s=>!s.Verified)))) return "—";
            return count.ToString();
        }

        private void PaintDirectory()
        {
            if (current==null) return;
            var rows=new List<AccountRow>();
            foreach (var local in current.Users)
            {
                string state=local.Unavailable?"Disabled":current.Config.IsExcluded(local.Name)?"Blocked":
                    !current.Running || current.LivePort==0 ? "Offline" :
                    current.Config.AccessRules || current.Config.Locked!="" || current.Config.PasswordRestricted || current.ConfigError!=""?"Policy":"Enabled";
                rows.Add(new AccountRow{Local=local,State=state,Port=current.Port,Count=CountFor(local.Name,false)});
            }
            foreach (var entry in entries)
                rows.Add(new AccountRow{Managed=entry,Port=entry.Profile.Port,Count=CountFor(entry.Profile.Name,true),
                    State=entry.Live?"Enabled":entry.Profile.NeedsCleanup?"Review":"Disabled"});

            if (rows.Count!=accounts.Items.Count || rows.Where((r,i)=>!r.SameRow((AccountRow)accounts.Items[i])).Any())
            {
                syncing=true;
                accounts.ItemsSource=rows;
                syncing=false;
                SyncSelection();
            }
            if (!sessions.Items.Cast<SshSession>().SequenceEqual(online)) sessions.ItemsSource=online;
            Text("ConnectionCount").Text=online.Length.ToString();
            Text("SessionHint").Text=online.Any(s=>!s.Verified) ?
                "Unverified sockets have no matching Windows SSH sign-in record. They are not counted as signed-in users." :
                "Disconnect ends one connection. It does not block future sign-ins.";
            Show("EmptyAccounts",rows.Count==0);
            Show("EmptySessions",online.Length==0);
            Text("EmptySessions").Text=sessionError==""?"No open SSH connections":"No confirmed connections";
            Text("ListIssue").Text=string.Join("\n",new[]{current.AdminError,current.ProfileError,sessionError}.Where(x=>!string.IsNullOrEmpty(x)));
            Show("ListIssue",Text("ListIssue").Text!="");
        }

        internal Task PollNow()
        {
            if (busy || exiting || !polling.IsCompleted) return polling;
            // A failed manual refresh invalidates current and disables the whole
            // editor. It must not also stop retries for the open start form.
            polling=current==null ? RetryStartCheck() : UpdateSessions();
            return polling;
        }

        private async Task UpdateSessions()
        {
            var active=entries.Where(x=>x.Live).ToArray();
            var issues=new List<string>();
            var failed=new List<ManagedAccount>();
            var connections=new List<SshSession>();
            string error="";
            try
            {
                await Task.Run(()=>{
                    foreach (var entry in active)
                    {
                        try
                        {
                            entry.Access.Check(entry.Profile);
                            connections.AddRange(entry.Access.Sessions);
                        }
                        catch (Exception ex)
                        {
                            issues.Add(entry.Profile.Name+": "+ex.Message);
                            failed.Add(entry);
                            if (entry.Profile.Boot) {entry.Profile.NeedsCleanup=true;continue;}
                            try {entry.Access.Stop(entry.Profile);}
                            catch (Exception cleanup) {entry.Profile.NeedsCleanup=true;issues.Add(cleanup.Message);}
                        }
                    }
                    if (server is WindowsServer && current.Installed)
                    {
                        try {connections.AddRange(Listeners.NativeSessions(connections));}
                        catch (Exception ex) {error="Windows connections unavailable. "+ex.Message;}
                    }
                });
                sessionError=error;
                var next=connections.OrderByDescending(s=>s.Started).ToArray();
                if (online.Length!=next.Length || online.Where((s,i)=>!s.Same(next[i])).Any()) online=next;
                foreach (var entry in failed) entry.Live=false;
                if (failed.Count!=0)
                {
                    foreach (var item in failed)
                    {
                        var saved=current.Profiles.FirstOrDefault(p=>p.Id==item.Profile.Id);
                        if (saved!=null) {saved.NeedsCleanup=item.Profile.NeedsCleanup;saved.Startup=null;}
                    }
                    if (chosen!=null && failed.Contains(chosen)) RenderDedicated();
                    if (!busy) PaintStatus();
                    Announce(string.Join("\n",issues)+" Check access and click Refresh.",2);
                }
                if (showDedicated && chosen!=null && chosen.Live) D<TextBlock>("Log").Text=chosen.Access.Last;
                PaintDirectory();
                if (failed.Count==0) await RetryStartCheck();
            }
            catch (Exception e) {Announce("Could not refresh connections. "+e.Message,2);}
        }

        internal async Task Disconnect(SshSession session)
        {
            if (busy || !session.CanEnd || !Ask("Disconnect "+session.User+" from "+session.Source+
                " on port "+session.Port+"? All channels in this connection will close. Unsaved work may be lost.",
                "End this connection?","Disconnect")) return;
            SetBusy(true,"Disconnecting");
            await polling;
            string error=null;
            try
            {
                if (!online.Any(session.Same)) throw new InvalidOperationException("This connection already ended.");
                var item=entries.FirstOrDefault(e=>e.Profile.Id==session.ProfileId);
                if (session.Dedicated)
                {
                    if (item==null || !item.Live) throw new InvalidOperationException("The dedicated account is no longer active.");
                    await Task.Run(()=>item.Access.Disconnect(session));
                }
                else if (server is WindowsServer) await Task.Run(()=>Listeners.Disconnect(session));
                else throw new InvalidOperationException("Not a Windows service.");
            }
            catch (Exception ex) {error=ex.Message;}
            SetBusy(false,"");
            await PollNow();
            Announce(error??(online.Any(session.Same)?"Disconnect requested.":"Connection ended."),error==null?1:2);
        }
    }
}
