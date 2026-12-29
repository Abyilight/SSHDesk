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
        private static string Block(DedicatedProfile p,string nl)
        {
            return string.Join(nl,new[]{Marker+" "+p.Id,
                "Match User "+p.Name,
                "    AuthenticationMethods publickey",
                "    PasswordAuthentication no",
                "    AuthorizedKeysFile __PROGRAMDATA__/ssh/"+p.KeyName,
                "    DisableForwarding yes",
                Marker+" end",""});
        }
        public static string Remove(string text,DedicatedProfile p)
        {
            foreach (var nl in new[]{"\r\n","\n"})
            {
                var block=Block(p,nl);
                int i=text.IndexOf(block,StringComparison.Ordinal);
                if (i<0 || (i>0 && text[i-1]!='\n')) continue;
                text=text.Remove(i,block.Length);
                break;
            }
            if (text.Contains(Marker)) throw new InvalidDataException("A dedicated SSH block has changed. Review sshd_config before continuing.");
            return text;
        }

        public static string Enable(string text,DedicatedProfile p)
        {
            p.Validate(false);
            text=Remove(text,p);
            var old=new SshConfig(text);
            if (old.Locked!="" || old.PasswordRestricted || old.AccessRules || old.Only!="")
                throw new InvalidOperationException("Existing SSH access rules prevent automatic setup. SSH Desk will not override them.");
            int insert=text.Length;
            bool group=false;
            foreach (Match row in Regex.Matches(text,@"[^\n]*(?:\n|\z)"))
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
            return text.Insert(insert,Block(p,nl));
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
                !string.Equals((string)rule.ApplicationName,exe,StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("An unrelated firewall rule uses this account's name. Review Windows Firewall.");
            return rule;
        }

        public static void Set(DedicatedProfile p,string exe,BindAddress address)
        {
            dynamic policy=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2",true));
            dynamic existing=Find(policy,p,exe);
            if (existing!=null) policy.Rules.Remove(p.RuleName);
            if (address==null||address.Loopback) return;
            if (!(bool)policy.FirewallEnabled[2] || ((int)policy.CurrentProfileTypes&2)==0)
                throw new InvalidOperationException("A private network with Windows Firewall enabled is required for LAN access. Choose This PC only to test locally.");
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
        DedicatedProfile Read();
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
        private DedicatedWorker worker;
        private ConfigFile file;
        private string before,after;
        private string executable;
        public bool Active {get{return worker!=null && worker.Running;}}
        public string Fingerprint {get{return worker==null?"":worker.Fingerprint;}}
        public string Last {get{return worker==null?"":worker.Last;}}
        public DedicatedProfile Read()
        {
            var p=DedicatedFiles.Read();
            if (p!=null) p.NeedsCleanup=(Accounts.InspectDedicated(p)&2)==0 || File.Exists(p.KeyPath) ||
                (File.Exists(Tools.ConfigPath) && new ConfigFile(Tools.ConfigPath).Read().Contains("# SSHDesk.Dedicated "+p.Id));
            return p;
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
            if (text==clean) return;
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
            if (!Active) throw new InvalidOperationException("The SSH password listener exited.");
            DedicatedFiles.AssertSame(p);
            Accounts.VerifyDedicated(p,true);
            if (!File.Exists(p.KeyPath) || new ConfigFile(Tools.ConfigPath).Read()!=after)
                throw new InvalidOperationException("The dedicated SSH settings changed externally.");
            if (!Listeners.Read().Any()) throw new InvalidOperationException("Windows OpenSSH stopped.");
        }

        public void Start(DedicatedProfile p,BindAddress address,SecureString password)
        {
            bool create=p.Sid==null;
            if (worker!=null) throw new InvalidOperationException("Stop dedicated access before starting it again.");
            if (address==null||!BindAddress.Options().Any(a=>a.Cidr==address.Cidr)) throw new InvalidOperationException("Select an IPv4 address currently available on this PC.");
            if (!DedicatedProfile.ValidName(p.Name)) throw new InvalidOperationException("Choose a new lowercase local username.");
            var status=new WindowsServer().Inspect();
            if (!status.Running||status.LivePort==0||status.Disabled||status.ConfigError!=""||status.Problem!=""||status.AdminError!="")
                throw new InvalidOperationException("Start Windows OpenSSH and resolve any service or account errors first.");
            if (status.LivePort==p.Port || IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x=>x.Port==p.Port))
                throw new InvalidOperationException("The SSH admin port must be free and different from the Windows OpenSSH port.");
            if (!address.Loopback && status.RuleError!="") throw new InvalidOperationException(status.RuleError);
            if (create && DedicatedFiles.Read()!=null) throw new InvalidOperationException("A dedicated account already exists. Reopen the panel.");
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
            bool recorded=false;
            try
            {
                if (create)
                {
                    Accounts.CreateDisabled(p);
                    DedicatedFiles.Save(p,true);
                    recorded=true;
                    Accounts.GrantDedicated(p);
                }
                worker=new DedicatedWorker(executable);
                string authorized=worker.Prepare(p,address,status.LivePort,nativeKey);
                DedicatedFiles.DeleteKey(p);
                DedicatedFiles.WriteNew(p.KeyPath,Encoding.ASCII.GetBytes(authorized));
                Configure(sshd,p,status.Config.Text,status.LivePort);
                if (!address.Loopback) DedicatedFirewall.Set(p,executable,address);
                Accounts.SetDedicated(p,true);
                worker.Activate();
                Check(p);
                if (!create) DedicatedFiles.Save(p,false);
            }
            catch (Exception error)
            {
                var issues=new List<string>();
                if (worker!=null) Attempt(()=>CloseWorker(),issues);
                if (p.Sid!=null)
                {
                    Attempt(()=>Accounts.SetDedicated(p,false),issues);
                    Attempt(()=>DedicatedFiles.DeleteKey(p),issues);
                    if (!address.Loopback) Attempt(()=>DedicatedFirewall.Set(p,executable,null),issues);
                    if (after!=null) Attempt(()=>RestoreConfig(p),issues);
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
            Attempt(()=>Accounts.SetDedicated(p,false),issues);
            Attempt(()=>DedicatedFiles.DeleteKey(p),issues);
            Attempt(()=>DedicatedFirewall.Set(p,executable??DedicatedFiles.ExtractWorker(),null),issues);
            Attempt(()=>RestoreConfig(p),issues);
            if (issues.Count!=0) throw new InvalidOperationException("Sign-in stopped. Check the disabled account, firewall and OpenSSH config. "+string.Join(" ",issues));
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
            p.Verifier=hash;
            DedicatedFiles.Save(p,false);
        }
    }
}
