using Microsoft.Win32;
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;

namespace SSHDesk
{
    internal static partial class Tools
    {
        internal const string Bundled = "bundled-msi";
        private const string RuleKey = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
        private const string NativeRule = "OpenSSH-Server-In-TCP";
        private const string PackageRule = "OpenSSH SSH Server Preview (sshd)";

        [StructLayout(LayoutKind.Explicit,Size=64)]
        private struct SystemInfo { [FieldOffset(0)] public ushort Processor; }
        [DllImport("kernel32.dll")]
        private static extern void GetNativeSystemInfo(out SystemInfo info);

        internal static string Architecture(int cpu)
        {
            switch (cpu)
            {
                case 0: return "Win32";
                case 9: return "Win64";
                case 12: return "ARM64";
                default: throw new PlatformNotSupportedException("Use Windows Update on this processor.");
            }
        }

        internal static string NativePackage()
        {
            SystemInfo info;
            GetNativeSystemInfo(out info);
            return Architecture(info.Processor);
        }

        internal static string ExpectedHash(string arch)
        {
            switch (arch)
            {
                case "Win64": return "788d8643464a01eb63640a2fd746f9ed23d106b5a901a35f88dc8cd40e446ac9";
                case "Win32": return "cc16bb7be31ce517887864dfecfe12fed8355959e28f9c2075c39f6311b53a51";
                case "ARM64": return "75fa139d8975eedb706d9180f454e2148af09d417692825f383fe00610b00e21";
                default: throw new ArgumentException("Unsupported installer.");
            }
        }

        internal static void VerifyPackage(Stream package,string arch)
        {
            using (var sha=SHA256.Create())
            {
                string digest=BitConverter.ToString(sha.ComputeHash(package)).Replace("-","");
                if (!digest.Equals(ExpectedHash(arch),StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("The embedded installer is damaged. Download SSH Desk again.");
            }
        }

        internal static void ExtractPackage(string file,string arch)
        {
            using (var resource=Assembly.GetExecutingAssembly().GetManifestResourceStream(arch+".msi"))
            {
                if (resource==null) throw new InvalidDataException("Missing OpenSSH package. Download SSH Desk again.");
                using (var output=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    resource.CopyTo(output);
            }
            using (var input=File.OpenRead(file)) VerifyPackage(input,arch);
        }

        internal static string DismArgs(string source)
        {
            string args="/Online /English /NoRestart /Add-Capability /CapabilityName:OpenSSH.Server~~~~0.0.1.0";
            if (source==null) return args;
            string path=ValidateSource(source);
            if (path.IndexOf('"')>=0) throw new ArgumentException("Select a valid folder.");
            if (path.EndsWith("\\")) path+=".";
            return args+" /LimitAccess /Source:\""+path+"\"";
        }

        internal static string InstallError(int code,string source)
        {
            bool msi=source==Bundled;
            string stage=msi ? "Bundled installer (MSI "+code+")" :
                (source==null ? "Windows Update" : "Windows feature media")+" (DISM 0x"+code.ToString("X8")+")";
            string reason;
            switch (unchecked((uint)code))
            {
                case 3010: case 1641: case 0x80070BC2:
                    return stage+" requires a restart. Restart this PC and reopen SSH Desk.";
                case 0x800F0954: case 0x800F0906: case 0x8024402C: case 0x8024401C:
                    reason="Windows could not download the feature from its update source."; break;
                case 0x800F081F: case 0x800F080C:
                    reason="The OpenSSH feature was unavailable. Check the Windows release and media."; break;
                case 0x80070422: case 1058:
                    reason="A required service is disabled. Check Windows Update and Windows Modules Installer."; break;
                case 0x800706D9: case 1753:
                    reason="Check the Windows Defender Firewall service and Base Filtering Engine."; break;
                case 5: case 0x80070005: case 1625: case 0x800704EC:
                    return stage+" was blocked. Check administrator rights and installation policy with your administrator.";
                case 1602: return stage+" was cancelled.";
                case 1618: return stage+" is waiting for another installation. Finish it and try again.";
                case 1638: return stage+" found another OpenSSH version. Repair that installation in Windows Settings.";
                case 1603: reason="Check Windows Defender Firewall and MsiInstaller in the Application event log."; break;
                default: reason=msi ? "Check MsiInstaller in the Application event log." : @"Check %windir%\Logs\DISM\dism.log."; break;
            }
            return stage+" failed. "+reason+(msi ? " Try Windows Update." :
                " Try Bundled offline installer or matching Features on Demand media.");
        }

        private static int ExecuteInstaller(string name,string args)
        {
            var info=new ProcessStartInfo(ExecutablePath(Path.Combine(SystemRoot,name)),args)
                { UseShellExecute=false, CreateNoWindow=true, WorkingDirectory=SystemRoot };
            try
            {
                using (var p=Process.Start(info)) { p.WaitForExit(); return p.ExitCode; }
            }
            catch (Win32Exception e)
            {
                throw new InvalidOperationException("Could not launch "+name+" (Windows error "+e.NativeErrorCode+").",e);
            }
        }

        private static int InstallPackage()
        {
            string arch=NativePackage();
            var security=new DirectorySecurity();
            security.SetAccessRuleProtection(true,false);
            foreach (var id in new[]{WellKnownSidType.BuiltinAdministratorsSid,WellKnownSidType.LocalSystemSid})
                security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(id,null),FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            string folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "SSHDesk-Setup-"+Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder,security);
            string file=Path.Combine(folder,"OpenSSH-"+arch+"-v10.4.0.0.msi");
            try
            {
                ExtractPackage(file,arch);
                return ExecuteInstaller("msiexec.exe","/i \""+file+"\" ADDLOCAL=Server /passive /norestart");
            }
            finally
            {
                try { File.Delete(file); Directory.Delete(folder,false); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        internal static bool FirewallStopped()
        {
            try
            {
                using (var svc=new ServiceController("MpsSvc")) return svc.Status==ServiceControllerStatus.Stopped;
            }
            catch (Exception) { return false; }
        }

        internal static void StartFirewall()
        {
            using (var svc=new ServiceController("MpsSvc"))
            {
                if (svc.Status==ServiceControllerStatus.Stopped) svc.Start();
                svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(25));
            }
        }

        private static object NewPackageRule()
        {
            dynamic policy=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2",true));
            try { return policy.Rules.Item(PackageRule); }
            catch (Exception e)
            {
                if (e.HResult==unchecked((int)0x80070002) || e.HResult==unchecked((int)0x80070490)) return null;
                throw;
            }
        }

        private static bool DefaultExists(bool msi)
        {
            return msi ? NewPackageRule()!=null : Registry.GetValue(RuleKey,NativeRule,null)!=null;
        }

        private static void RestrictNewRule(bool msi)
        {
            if (msi)
            {
                dynamic rule=NewPackageRule();
                if (rule!=null)
                {
                    if (!string.Equals((string)rule.ApplicationName,ServerPath(),StringComparison.OrdinalIgnoreCase) ||
                        (int)rule.Direction!=1 || (int)rule.Protocol!=6 || (string)rule.LocalPorts!="22")
                        throw new InvalidOperationException("Check the OpenSSH preview rule in Windows Firewall.");
                    rule.Enabled=false;
                }
            }
            else if (DefaultExists(false))
            {
                Run(Path.Combine(SystemRoot,@"WindowsPowerShell\v1.0\powershell.exe"),
                    "-NoLogo -NoProfile -NonInteractive -Command \"Disable-NetFirewallRule -PolicyStore PersistentStore -Name OpenSSH-Server-In-TCP -ErrorAction Stop\"",
                    30000,"Check the OpenSSH-Server-In-TCP firewall rule.");
            }
        }

        public static void Install(string source)
        {
            bool msi=source==Bundled;
            bool? exists=null;
            try { exists=DefaultExists(msi); }
            catch (Exception) { /* Report the firewall separately after Windows setup. */ }
            int code=msi ? InstallPackage() : ExecuteInstaller("dism.exe",DismArgs(source));
            string warning="";
            try
            {
                if (exists==false) RestrictNewRule(msi);
                if (exists==null) warning="The original firewall rules could not be checked.";
            }
            catch (Exception e) { warning=e.Message; }
            if (warning!="") warning="\nReview inbound SSH rules in Windows Firewall. "+warning;
            if (code!=0) throw new InvalidOperationException(InstallError(code,source)+warning);
            if (warning!="") throw new InvalidOperationException("OpenSSH was installed. The installer may have started sshd."+warning);
        }
    }
}
