using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;

namespace SSHDesk
{
    internal static class DedicatedConfig
    {
        private const string Marker="# SSHDesk.Dedicated";
        private static string Block(string id,string name,string nl)
        {
            return string.Join(nl,new[]{Marker+" "+id,
                "Match User "+Input.RuleUser(name),
                "    AuthenticationMethods publickey",
                "    PasswordAuthentication no",
                "    AuthorizedKeysFile __PROGRAMDATA__/ssh/sshdesk-"+id+".pub",
                "    DisableForwarding yes",
                Marker+" end",""});
        }
        // Only canonical, disjoint SSH Desk sections may be skipped. Preserve all
        // offsets so other edits still address the exact bytes in the original text.
        private static readonly Regex Header=new Regex(
            @"(?m)^# SSHDesk\.Dedicated (?<id>[a-f0-9]{32})(?<nl>\r?\n)Match User (?:""(?<name>[^""\r\n]{1,20})""|(?<name>[^"" \r\n]{1,20}))\k<nl>");

        private static string Transform(string text,DedicatedProfile target,bool mask)
        {
            if (!text.Contains(Marker)) return text;
            var ids=new HashSet<string>();
            var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var result=new StringBuilder();
            int offset=0;
            foreach (Match header in Header.Matches(text))
            {
                string id=header.Groups["id"].Value, name=header.Groups["name"].Value;
                if (!DedicatedProfile.ValidName(name)) throw Changed();
                string block=Block(id,name,header.Groups["nl"].Value);
                if (header.Index<offset || text.IndexOf(Marker,offset,StringComparison.Ordinal)!=header.Index ||
                    string.CompareOrdinal(text,header.Index,block,0,block.Length)!=0 || !ids.Add(id) ||
                    !names.Add(name) ||
                    (target!=null && (id==target.Id)!=(name==target.Name.ToLowerInvariant()))) throw Changed();
                result.Append(text,offset,header.Index-offset);
                if (mask) result.Append(Regex.Replace(block,@"[^\r\n]"," "));
                else if (target!=null && id!=target.Id) result.Append(block);
                offset=header.Index+block.Length;
            }
            if (text.IndexOf(Marker,offset,StringComparison.Ordinal)>=0) throw Changed();
            return result.Append(text,offset,text.Length-offset).ToString();
        }

        private static InvalidDataException Changed()
        {
            return new InvalidDataException("A dedicated SSH block has changed. Review sshd_config before continuing.");
        }

        public static string Mask(string text) { return Transform(text,null,true); }
        public static string Remove(string text,DedicatedProfile p) { return Transform(text,p,false); }

        internal static string BasePolicy(string text)
        {
            return new SshConfig(Transform(text,null,false)).WithoutBlocks();
        }

        internal static void ValidateActive(string text,DedicatedProfile p)
        {
            string clean=Remove(text,p);
            if (text==clean) throw Changed();
            var fallback=Regex.Match(Mask(text),@"(?im)^[ \t]*match[ \t=]");
            if (fallback.Success && fallback.Index<text.IndexOf(Marker+" "+p.Id,StringComparison.Ordinal)) throw Changed();
            Enable(clean,p);
        }

        public static string Enable(string text,DedicatedProfile p)
        {
            p.Validate(false);
            text=Remove(text,p);
            var old=new SshConfig(text);
            if (old.Locked!="" || old.PasswordRestricted || old.AccessRules || old.Only!="")
                throw new InvalidOperationException("Existing SSH access rules prevent automatic setup. SSH Desk will not override them.");
            if (old.IsBlocked(p.Name)) throw new InvalidOperationException("This account is blocked by a Windows SSH rule.");
            int insert=text.Length;
            bool group=false;
            foreach (Match row in Regex.Matches(Mask(text),@"[^\n]*(?:\n|\z)"))
            {
                var line=row.Value.Split('#')[0].Trim();
                if (line=="") continue;
                var fields=Regex.Split(line.ToLowerInvariant(),@"\s*=\s*|\s+",RegexOptions.CultureInvariant);
                if (fields.Length<2) throw new InvalidDataException("Unrecognized setting in sshd_config.");
                string key=fields[0];
                if (key=="match")
                {
                    if (group || fields.Length!=3 || fields[1]!="group" || fields[2]!="administrators")
                        throw new InvalidOperationException("Custom SSH Match rules need manual review. No SSH rule was replaced.");
                    group=true;
                    insert=row.Index;
                }
                else if (group && !(key=="authorizedkeysfile" && fields.Length==2 &&
                    fields[1].Trim('"').Replace('\\','/')=="__programdata__/ssh/administrators_authorized_keys"))
                    throw new InvalidOperationException("Custom administrator SSH policy detected. No changes were made.");
                else if (key=="authorizedkeyscommand" || key=="trustedusercakeys" || key=="authenticationmethods" ||
                    key=="forcecommand" || key=="authorizedprincipalsfile" || key=="authorizedprincipalscommand" ||
                    key=="authorizedkeysfile" && !group && fields[1]!=".ssh/authorized_keys" ||
                    key=="pubkeyauthentication" && fields[1]!="yes")
                    throw new InvalidOperationException("Custom SSH authentication detected. Review "+key+" before using a dedicated administrator.");
            }
            var nl=text.Contains("\r\n")?"\r\n":"\n";
            if (insert!=0 && text[insert-1]!='\n') {text+=nl;insert+=nl.Length;}
            return text.Insert(insert,Block(p.Id,p.Name,nl));
        }
    }

    internal sealed class DedicatedFirewall
    {
        private static dynamic Find(dynamic policy,DedicatedProfile profile,string exe)
        {
            dynamic rule;
            try {rule=policy.Rules.Item(profile.RuleName);}
            catch (Exception e)
            {
                if (e.HResult==unchecked((int)0x80070002)||e.HResult==unchecked((int)0x80070490)) return null;
                throw;
            }
            if (rule!=null && ((string)rule.Description!="SSH Desk / "+profile.Id ||
                (!string.Equals((string)rule.ApplicationName,exe,StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals((string)rule.ApplicationName,DedicatedFiles.WorkerPath("1.5.2"),StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals((string)rule.ApplicationName,DedicatedFiles.WorkerPath("1.5.1"),StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals((string)rule.ApplicationName,DedicatedFiles.WorkerPath("1.5.0"),StringComparison.OrdinalIgnoreCase) &&
                    !(profile.Legacy && string.Equals((string)rule.ApplicationName,DedicatedFiles.WorkerPath("1.4.0"),StringComparison.OrdinalIgnoreCase)))))
                throw new InvalidOperationException("An unrelated firewall rule uses this account's name. Review Windows Firewall.");
            return rule;
        }

        internal static LanMode Classify(int profiles,bool enabled,bool blockAll)
        {
            if ((profiles&2)==0) return LanMode.Unknown;
            if (!enabled) return LanMode.SubnetOnly;
            return blockAll ? LanMode.InboundBlocked : LanMode.Rule;
        }

        private static LanMode ReadMode(dynamic policy)
        {
            bool enabled=(bool)policy.FirewallEnabled[2];
            return Classify((int)policy.CurrentProfileTypes,enabled,enabled && (bool)policy.BlockAllInboundTraffic[2]);
        }

        internal static LanMode PrivateMode()
        {
            try
            {
                using (var service=new System.ServiceProcess.ServiceController("MpsSvc"))
                    if (service.Status!=System.ServiceProcess.ServiceControllerStatus.Running) return LanMode.FirewallUnavailable;
                return ReadMode(Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2",true)));
            }
            catch (Exception) {return LanMode.FirewallUnavailable;}
        }

        public static void Set(DedicatedProfile p,string exe,BindAddress address)
        {
            if (address!=null)
            {
                if (!address.CanUse) throw new InvalidOperationException(address.Notice);
                if (!address.RequiresRule) return;
            }
            dynamic policy=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2",true));
            if (address!=null && ReadMode(policy)!=LanMode.Rule)
                throw new InvalidOperationException("Windows Firewall status changed. Click Refresh and confirm the address again.");
            dynamic existing=Find(policy,p,exe);
            if (existing!=null) policy.Rules.Remove(p.RuleName);
            if (address==null) return;
            dynamic r=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule",true));
            r.Name=p.RuleName;
            r.Description="SSH Desk / "+p.Id;
            r.ApplicationName=exe;
            r.Protocol=6;
            r.LocalAddresses=address.Address;
            r.LocalPorts=p.Port.ToString();
            r.RemoteAddresses="LocalSubnet";
            r.Direction=1;
            r.Profiles=2;
            r.Action=1;
            r.Enabled=true;
            policy.Rules.Add(r);
            dynamic check=Find(policy,p,exe);
            if (check==null || !(bool)check.Enabled || (int)check.Profiles!=2 || (int)check.Protocol!=6 ||
                (int)check.Direction!=1 || (int)check.Action!=1 || (string)check.LocalPorts!=p.Port.ToString() ||
                !string.Equals((string)check.RemoteAddresses,"LocalSubnet",StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Windows could not confirm the private subnet firewall rule.");
        }
    }

    internal interface IDedicated
    {
        SshSession[] Sessions {get;}
        void Disconnect(SshSession session);
        bool Active {get;}
        string Fingerprint {get;}
        string Last {get;}
        void Start(DedicatedProfile p,BindAddress address,SecureString password);
        void Check(DedicatedProfile p);
        void Stop(DedicatedProfile p);
        void Delete(DedicatedProfile p);
        void ChangePassword(DedicatedProfile p,SecureString old,SecureString next);
    }

    internal sealed class DedicatedAccess : IDedicated
    {
        private readonly bool hosted;
        private StartupLink startup;
        private DedicatedProfile linked;
        internal DedicatedAccess(bool hosted=false) {this.hosted=hosted;}
        internal DedicatedAccess(DedicatedProfile p) {linked=p;startup=p.Startup;}
        private DedicatedWorker worker;
        private ConfigFile file;
        private string before,after;
        private string executable, expectedKey;
        private int nativePort;
        private BindAddress activeAddress;
        public bool Active {get{return startup!=null?startup.Active:worker!=null && worker.Running;}}
        public string Fingerprint {get{return startup!=null?startup.Fingerprint:worker==null?"":worker.Fingerprint;}}
        public string Last {get{return startup!=null?startup.Last:worker==null?"":worker.Last;}}
        public SshSession[] Sessions {get{return startup!=null?startup.Sessions:worker==null ? new SshSession[0] : worker.Sessions;}}
        public void Disconnect(SshSession session)
        {
            if (!Active) throw new InvalidOperationException("The dedicated connection has closed.");
            if (startup!=null) startup.Disconnect(linked,session);
            else worker.Disconnect(session);
        }

        internal static bool Residual(DedicatedProfile p,string text)
        {
            return (Accounts.InspectDedicated(p)&2)==0 || File.Exists(p.KeyPath) ||
                text.Contains("# SSHDesk.Dedicated "+p.Id);
        }

        private static void Restart(int port)
        {
            var server=new WindowsServer();
            server.Stop();
            server.Start(false,false);
            var now=server.Inspect();
            if (now.LivePort!=port) throw new InvalidOperationException("Windows SSH did not restart on its original port.");
        }

        private void Configure(string sshd,DedicatedProfile p,string original,int port)
        {
            before=original;
            string incoming=DedicatedConfig.Enable(original,p);
            file=new ConfigFile(Tools.ConfigPath);
            file.Replace(original,incoming,path=>Tools.Validate(sshd,path));
            after=incoming;
            Restart(port);
        }

        private void RestoreConfig(DedicatedProfile p)
        {
            if (!File.Exists(Tools.ConfigPath)) return;
            var cfg=new ConfigFile(Tools.ConfigPath);
            string text=cfg.Read();
            string clean=DedicatedConfig.Remove(text,p);
            if (text==clean) {file=null; before=after=null; return;}
            string sshd=Tools.ServerPath();
            if (sshd==null) throw new InvalidOperationException("OpenSSH is missing. Check the dedicated block in sshd_config.");
            var current=new WindowsServer().Inspect();
            if (file!=null && after==text && file.Backup!=null && DedicatedConfig.Remove(before,p)==before) file.Restore();
            else cfg.Replace(text,clean,path=>Tools.Validate(sshd,path));
            if (current.Running || after!=null) Restart(current.Config.Port);
            file=null;
            before=after=null;
        }

        public void Check(DedicatedProfile p)
        {
            if (startup!=null) {startup.Refresh(p);return;}
            if (!Active) throw new InvalidOperationException("The SSH password listener exited.");
            activeAddress.Recheck();
            DedicatedFiles.AssertSame(p);
            Accounts.VerifyDedicated(p,true);
            string actual=new ConfigFile(Tools.ConfigPath).Read();
            if (DedicatedConfig.BasePolicy(actual)!=DedicatedConfig.BasePolicy(after) ||
                new SshConfig(actual).IsExcluded(p.Name) || !File.Exists(p.KeyPath) || File.ReadAllText(p.KeyPath)!=expectedKey)
                throw new InvalidOperationException("The dedicated SSH settings changed externally.");
            // The block must still precede the administrators fallback.
            DedicatedConfig.ValidateActive(actual,p);
            // A sibling may have just caused the native service to restart.
            for (int attempt=0;attempt<40;attempt++)
            {
                if (Listeners.Read().Any(x=>x.Port==nativePort)) return;
                System.Threading.Thread.Sleep(300);
            }
            throw new InvalidOperationException("Windows OpenSSH stopped.");
        }

        // Read-only: no account, protected file or service changes before this succeeds.
        internal static Status Preflight(DedicatedProfile p,BindAddress address)
        {
            if (address==null || address.SubnetOnly!=p.SubnetOnly || address.Cidr!=p.Bind)
                throw new InvalidOperationException("Select a current address and confirm the network settings.");
            // Re-check the exact adapter, subnet and confirmed protection mode
            // before enrollment, account creation or any shared SSH change.
            address.Recheck();
            if (!DedicatedProfile.ValidName(p.Name)) throw new InvalidOperationException(DedicatedProfile.NameHint);
            var status=new WindowsServer().Inspect();
            if (!status.Running||status.LivePort==0||status.Disabled||status.ConfigError!=""||status.Problem!=""||status.AdminError!="")
                throw new InvalidOperationException("Start Windows OpenSSH and resolve any service or account errors first.");
            if (status.LivePort==p.Port || IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x=>x.Port==p.Port))
                throw new InvalidOperationException("The SSH admin port must be free and different from the Windows OpenSSH port.");
            if (address.RequiresRule && status.RuleError!="") throw new InvalidOperationException(status.RuleError);
            return status;
        }

        public void Start(DedicatedProfile p,BindAddress address,SecureString password)
        {
            bool create=p.Sid==null;
            if (hosted && (create || !p.Boot || password!=null)) throw new InvalidOperationException("Only existing startup profiles can be hosted.");
            if (worker!=null || startup!=null) throw new InvalidOperationException("Stop dedicated access before starting it again.");
            var status=Preflight(p,address);
            nativePort=status.LivePort;
            if (!create) {DedicatedFiles.AssertSame(p);Accounts.VerifyDedicated(p,false);}
            var sshd=Tools.ServerPath();
            var directory=Path.GetDirectoryName(Tools.ConfigPath);
            DedicatedFiles.Trusted(directory,true,false);
            string hostPath=Path.Combine(directory,"ssh_host_ed25519_key.pub");
            if (!File.Exists(hostPath)) throw new FileNotFoundException("Windows OpenSSH needs an Ed25519 host key.");
            DedicatedFiles.Trusted(hostPath,false,false);
            string nativeKey=File.ReadAllText(hostPath).Trim();
            if (!nativeKey.StartsWith("ssh-ed25519 ",StringComparison.Ordinal) || nativeKey.Length>1024)
                throw new InvalidDataException("Check the Windows OpenSSH public host key.");
            executable=DedicatedFiles.ExtractWorker();
            if (create) p.Verifier=DedicatedWorker.Enroll(executable,password);
            p.Validate(!create);
            DedicatedConfig.Enable(status.Config.Text,p);
            bool recorded=false, bootSaved=false, ruleAttempted=false;
            if (hosted) DedicatedConfig.ValidateActive(status.Config.Text,p);
            try
            {
                if (create)
                {
                    Accounts.CreateDisabled(p);
                    DedicatedFiles.Save(p,true);
                    recorded=true;
                    Accounts.GrantDedicated(p);
                }
                if (p.Boot && !hosted)
                {
                    Configure(sshd,p,status.Config.Text,status.LivePort);
                    if (!create) {DedicatedFiles.Save(p,false);bootSaved=true;}
                    startup=new StartupLink();
                    linked=p;
                    startup.Install(p);
                    return;
                }
                worker=new DedicatedWorker(executable);
                string authorized=expectedKey=worker.Prepare(p,address,status.LivePort,nativeKey);
                DedicatedFiles.DeleteKey(p);
                DedicatedFiles.WriteNew(p.KeyPath,Encoding.ASCII.GetBytes(authorized));
                if (hosted) after=status.Config.Text;
                else Configure(sshd,p,status.Config.Text,status.LivePort);
                address.Recheck();
                if (address.RequiresRule)
                {
                    ruleAttempted=true;
                    DedicatedFirewall.Set(p,executable,address);
                }
                activeAddress=address;
                Accounts.SetDedicated(p,true);
                worker.Activate();
                Check(p);
                if (!create && !hosted) DedicatedFiles.Save(p,false);
            }
            catch (Exception error)
            {
                var issues=new List<string>();
                if (startup!=null)
                {
                    if (startup.Created) Attempt(()=>StartupLink.Remove(p),issues);
                    startup=null;
                }
                if (bootSaved && issues.Count==0) {p.Boot=false;Attempt(()=>DedicatedFiles.Save(p,false),issues);}
                if (worker!=null) Attempt(()=>CloseWorker(),issues);
                if (p.Sid!=null)
                {
                    Attempt(()=>Accounts.SetDedicated(p,false),issues);
                    Attempt(()=>DedicatedFiles.DeleteKey(p),issues);
                    if (ruleAttempted) Attempt(()=>DedicatedFirewall.Set(p,executable,null),issues);
                    if (!hosted && after!=null) Attempt(()=>RestoreConfig(p),issues);
                    if (create && issues.Count==0) Attempt(()=> {
                        Accounts.RemoveDedicated(p);
                        if (recorded) DedicatedFiles.Forget(p);
                    },issues);
                }
                if (issues.Count>0) throw new InvalidOperationException(error.Message+"\nCheck "+p.Name+" in Windows. Cleanup needs attention. "+string.Join(" ",issues));
                throw;
            }
        }

        internal static void Attempt(Action action,List<string> errors)
        {
            try {action();} catch (Exception ex){errors.Add(ex.Message);}
        }
        private void CloseWorker()
        {
            DedicatedWorker active=worker;
            worker=null;
            if (active!=null) active.Dispose();
        }

        public void Stop(DedicatedProfile p)
        {
            var issues=new List<string>();
            Attempt(CloseWorker,issues);
            DedicatedFiles.AssertSame(p);
            if (!hosted && p.Boot)
            {
                Attempt(()=>StartupLink.Remove(p),issues);
                startup=null;
                linked=null;
                if (issues.Count==0)
                {
                    var disabled=p.Copy();
                    disabled.Boot=false;
                    Attempt(()=>DedicatedFiles.Save(disabled,false),issues);
                    if (issues.Count==0) p.Boot=false;
                }
            }
            Attempt(()=>Accounts.SetDedicated(p,false),issues);
            Attempt(()=>DedicatedFiles.DeleteKey(p),issues);
            if (!p.SubnetOnly && p.Bind!="127.0.0.1/32")
                Attempt(()=>DedicatedFirewall.Set(p,executable??DedicatedFiles.WorkerPath(),null),issues);
            if (!hosted) Attempt(()=>RestoreConfig(p),issues);
            if (issues.Count!=0) throw new InvalidOperationException("Cleanup incomplete. Check the account, startup service, firewall and OpenSSH config. "+string.Join(" ",issues));
        }

        public void Delete(DedicatedProfile p)
        {
            Stop(p);
            Accounts.RemoveDedicated(p);
            DedicatedFiles.Forget(p);
        }

        public void ChangePassword(DedicatedProfile p,SecureString old,SecureString next)
        {
            if (Active) throw new InvalidOperationException("Disable SSH admin access first.");
            DedicatedFiles.AssertSame(p);
            Accounts.VerifyDedicated(p,false);
            var hash=DedicatedWorker.Enroll(DedicatedFiles.ExtractWorker(),next,p.Verifier,old);
            Accounts.VerifyDedicated(p,false);
            var updated=p.Copy();
            updated.Verifier=hash;
            DedicatedFiles.Save(updated,false);
            p.Verifier=hash;
        }
    }
}
