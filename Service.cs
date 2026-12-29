using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Threading;

namespace SSHDesk
{
    internal interface IServer
    {
        Status Inspect();
        void Start(bool install, bool enable, string source=null);
        void Stop();
        string Apply(Change change);
        string DeleteStandard(LocalUser selected,Status expected);
    }

    // The same ordering and rollback run in both production and the isolated tests.
    internal sealed class Transaction
    {
        public Action WriteConfig, RestoreConfig;
        public Action EnsureListening, RestoreService;
        public Action UpdateFirewall, RestoreFirewall;
        public Func<string> CommitUser;

        public string Run()
        {
            bool wrote = false, service = false, firewall = false;
            try
            {
                if (WriteConfig != null) { WriteConfig(); wrote = true; }
                service = true;
                EnsureListening();
                if (UpdateFirewall != null)
                {
                    firewall = true;
                    UpdateFirewall();
                }
                return CommitUser();
            }
            catch (Exception e)
            {
                var errors = new List<string>();
                // Restore the file before restarting sshd with its previous settings.
                if (firewall) Attempt(RestoreFirewall,errors);
                if (wrote) Attempt(RestoreConfig,errors);
                if (service) Attempt(RestoreService,errors);
                if (errors.Count == 0) throw;
                throw new InvalidOperationException(e.Message + "\nSome changes could not be reversed. Check the service and its settings.\n" +
                    string.Join("\n", errors), e);
            }
        }

        private static void Attempt(Action operation,List<string> errors)
        {
            try { operation(); }
            catch (Exception e) { errors.Add(e.Message); }
        }
    }

    internal sealed class WindowsServer : IServer
    {
        private static void WaitStable(ServiceController service)
        {
            service.Refresh();
            if (service.Status == ServiceControllerStatus.StartPending)
                service.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));
            if (service.Status == ServiceControllerStatus.StopPending)
                service.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(30));
            service.Refresh();
        }

        private static void BringUp()
        {
            using (var sc = new ServiceController("sshd"))
            {
                WaitStable(sc);
                if (sc.Status == ServiceControllerStatus.Running) return;
                if (sc.Status != ServiceControllerStatus.Stopped)
                    throw new InvalidOperationException("Check the status of sshd in Windows Services.");
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));
            }
        }
        private static void BringDown()
        {
            using (var sc = new ServiceController("sshd"))
            {
                WaitStable(sc);
                if (sc.Status == ServiceControllerStatus.Stopped) return;
                if (sc.DependentServices.Any(x => x.Status != ServiceControllerStatus.Stopped))
                    throw new InvalidOperationException("Another running service depends on sshd. Stop that service first.");
                sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
            }
        }
        private static void Verify(int port)
        {
            for (int k=0; k<32; k++)
            {
                if (Listeners.Read().Any(ep => port == 0 || ep.Port == port)) return;
                Thread.Sleep(250);
            }
            throw new InvalidOperationException(port == 0 ?
                "No SSH listener found. Check sshd_config and the OpenSSH event log." :
                "sshd could not listen on TCP " + port + ". Check the IP address and port.");
        }

        public Status Inspect()
        {
            string exe = Tools.ServerPath();
            var s = new Status { Installed = exe != null, User = Accounts.Preferred(),
                SupportsFeature = Environment.OSVersion.Version >= new Version(10,0,17763) };
            if (!s.Installed) return s;
            try
            {
                s.Users=Accounts.Users();
                s.Admins=s.Users.Where(u=>u.Admin).Select(u=>new LocalAdmin(u.Name,u.Sid)).ToArray();
            }
            catch (Exception e) { s.AdminError="Could not list local accounts. "+e.Message; }
            using (var service = new ServiceController("sshd"))
            {
                WaitStable(service);
                s.Running = service.Status == ServiceControllerStatus.Running;
                s.Disabled = service.StartType == ServiceStartMode.Disabled;
            }
            if (File.Exists(Tools.ConfigPath))
            {
                try
                {
                    s.Config = new SshConfig(new ConfigFile(Tools.ConfigPath).Read());
                    if (s.Config.Only != "")
                    {
                        var account=s.Users.FirstOrDefault(u=>u.Matches(s.Config.Only));
                        s.User=account==null?s.Config.Only:account.Name;
                    }
                }
                catch (Exception e) { s.ConfigError = "Could not read sshd_config.\n" + e.Message; }
            }
            else s.ConfigError = "Start OpenSSH Server to let Windows create its configuration file.";
            try
            {
                using (var firewall = new ServiceController("MpsSvc"))
                {
                    if (firewall.Status != ServiceControllerStatus.Running)
                        s.RuleError = "Windows Firewall is not running. Check network protection on this PC before allowing remote access.";
                    else s.LanPort = Firewall.Read(exe);
                }
            }
            catch (Exception e) { s.RuleError = "Could not manage the SSH Desk firewall rule.\n" + e.Message; }
            if (s.Running)
            {
                try
                {
                    List<IPEndPoint> live = Listeners.Read();
                    if (live.Count == 0) s.Problem = "The service is running but has no listening addresses yet. Click Refresh.";
                    else
                    {
                        s.LivePort = live.Any(x => x.Port == s.Config.Port) ? s.Config.Port : live[0].Port;
                        s.Addresses = Listeners.Targets(live.Where(x => x.Port == s.LivePort));
                        if (s.LivePort != s.Config.Port && s.Config.Locked == "")
                            s.Problem = "The active port differs from sshd_config. Review the configuration before applying changes.";
                    }
                }
                catch (Exception e) { s.Problem = "Could not read the listening addresses.\n" + e.Message; }
            }
            return s;
        }

        public void Start(bool install, bool enable, string source=null)
        {
            var exe = Tools.ServerPath();
            bool installedNow = false;
            if (exe == null && install)
            {
                Tools.Install(source);
                exe = Tools.ServerPath();
                if (exe==null) throw new InvalidOperationException("Setup finished but Windows did not register sshd. Restart this PC and try again. If it is still missing, choose another installation source.");
                installedNow = true;
            }
            if (exe == null) throw new InvalidOperationException("OpenSSH Server is not installed.");
            using (var service = new ServiceController("sshd"))
            {
                if (service.StartType == ServiceStartMode.Disabled)
                {
                    if (!enable && !installedNow) throw new InvalidOperationException("sshd is disabled. Set its startup type to Manual before starting it.");
                    Tools.EnableManual();
                }
            }
            try { BringUp(); }
            catch (Exception e)
            {
                var win=e.GetBaseException() as System.ComponentModel.Win32Exception;
                string code=win==null ? "" : " (Windows error "+win.NativeErrorCode+")";
                throw new InvalidOperationException("OpenSSH is installed. The service could not start"+code+". Check sshd_config, port availability and the OpenSSH event log. "+e.GetBaseException().Message,e);
            }
            Verify(0);
            if (installedNow)
            {
                Status s = Inspect();
                if (s.ConfigError == "" && s.LivePort > 0 && s.Config.Locked == "" && s.RuleError == "" && s.LanPort == 0)
                {
                    try { Firewall.Set(exe,s.LivePort); }
                    catch (Exception e) { throw new InvalidOperationException("SSH is running. The private LAN firewall rule could not be created. Review Windows Firewall and retry Apply and start.",e); }
                }
            }
        }
        public void Stop()
        {
            if (Tools.ServerPath() != null) BringDown();
        }

        public string DeleteStandard(LocalUser selected,Status expected)
        {
            var current=Inspect();
            string after=current.PlanRemoval(selected,expected);
            // Never unblock an existing login just to remove its account. Remove
            // the exact managed deny entry only after Windows confirms deletion.
            string warning=Accounts.RemoveStandard(selected);
            if (after==current.Config.Text) return warning;
            try
            {
                var file=new ConfigFile(Tools.ConfigPath);
                string exe=Tools.ServerPath();
                if (exe==null) throw new InvalidOperationException("OpenSSH is no longer installed.");
                var cleanup=new Transaction {
                    WriteConfig=()=>file.Replace(current.Config.Text,after,path=>Tools.Validate(exe,path)),
                    RestoreConfig=file.Restore,
                    EnsureListening=()=>{if (current.Running) {BringDown();BringUp();Verify(current.LivePort);}},
                    RestoreService=()=>{if (current.Running) {BringDown();BringUp();Verify(current.LivePort);}},
                    CommitUser=()=>""
                };
                cleanup.Run();
            }
            catch (Exception ex)
            {
                return (warning+"\nThe SSH block could not be cleared. Check sshd_config and the service before reusing this name. "+ex.Message).Trim();
            }
            return warning;
        }

        public string Apply(Change change)
        {
            change.Check();
            Status current = Inspect();
            Status expected = change.Before;
            if (!current.Installed || current.Disabled || current.ConfigError != "" ||
                expected.Config.Text != current.Config.Text || expected.LanPort != current.LanPort ||
                expected.RuleError != current.RuleError || expected.LivePort != current.LivePort ||
                expected.Running != current.Running)
                throw new InvalidOperationException("The service or its settings changed. Click Refresh and try again.");
            Accounts.Validate(change);
            bool rewrite = current.Config.Text != change.Edited;
            bool reload = rewrite || (current.Running && current.LivePort != change.Port && current.Config.Locked == "");
            bool updateRule = current.RuleError == "" && current.LanPort != change.LanPort;
            string server = Tools.ServerPath();
            if (server == null) throw new InvalidOperationException("Could not locate sshd.");
            int verify = current.Config.Locked != "" ? 0 : change.Port;
            if (verify != 0 && current.LivePort != verify &&
                IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x => x.Port == verify))
                throw new InvalidOperationException("TCP " + verify + " is already in use. Choose another port.");
            var file = new ConfigFile(Tools.ConfigPath);
            var transaction = new Transaction();
            if (rewrite)
            {
                transaction.WriteConfig = () => file.Replace(current.Config.Text, change.Edited, path => Tools.Validate(server,path));
                transaction.RestoreConfig = file.Restore;
            }
            transaction.EnsureListening = () => {
                if (reload && current.Running) BringDown();
                BringUp();
                Verify(verify);
            };
            transaction.RestoreService = () => {
                if (!current.Running) BringDown();
                else if (reload) { BringDown(); BringUp(); Verify(current.LivePort); }
            };
            if (updateRule)
            {
                transaction.UpdateFirewall = () => {
                    Firewall.Set(server,change.LanPort);
                    if (Firewall.Read(server) != change.LanPort) throw new InvalidOperationException("Windows Firewall did not apply the rule.");
                };
                transaction.RestoreFirewall = () => Firewall.Set(server,current.LanPort);
            }
            transaction.CommitUser = () => Accounts.Commit(change);
            string result = transaction.Run();
            if (change.AccessUser!=null) return result;
            return (result + "\n" + Accounts.Remember(change.User)).Trim();
        }
    }
}
