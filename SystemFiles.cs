using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace SSHDesk
{
    internal static partial class Tools
    {
        public static readonly string ConfigPath = Path.Combine(Environment.GetFolderPath(
            Environment.SpecialFolder.CommonApplicationData), "ssh", "sshd_config");

        private static readonly string WindowsRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        private static readonly string SystemRoot = Path.Combine(WindowsRoot, "System32");

        // Service and firewall records need the real system path. A WOW64 process
        // can use Sysnative to reach that same executable without redirection.
        internal static string ExecutablePath(string path)
        {
            if (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess &&
                path.StartsWith(SystemRoot + "\\",StringComparison.OrdinalIgnoreCase))
                return Path.Combine(WindowsRoot,"Sysnative",path.Substring(SystemRoot.Length + 1));
            return path;
        }

        internal static string ResolveServer(string raw, string windows, IEnumerable<string> programDirs)
        {
            if (raw == null) return null;
            string exe = raw.Trim();
            if (exe.StartsWith("\"") && exe.EndsWith("\"") && exe.Length>1)
                exe=exe.Substring(1,exe.Length-2);
            if (exe.StartsWith(@"\??\") || exe.StartsWith(@"\\?\")) exe=exe.Substring(4);
            foreach (var prefix in new[]{@"\SystemRoot\",@"%SystemRoot%\",@"%windir%\"})
                if (exe.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))
                    exe=Path.Combine(windows,exe.Substring(prefix.Length));
            string system = Path.Combine(windows,"System32","OpenSSH","sshd.exe");
            if (string.Equals(exe,system,StringComparison.OrdinalIgnoreCase)) return system;
            foreach (string folder in programDirs.Where(s=>!string.IsNullOrWhiteSpace(s)))
            {
                foreach (var product in new[] { "OpenSSH","OpenSSH-Win64","OpenSSH-Win32","OpenSSH-ARM64" })
                {
                    string path=Path.Combine(folder,product,"sshd.exe");
                    if (string.Equals(exe,path,StringComparison.OrdinalIgnoreCase)) return path;
                }
            }
            throw new InvalidOperationException("The registered SSH service uses a custom executable path or startup arguments. Check OpenSSH Server in Windows Services. SSH Desk has left the service unchanged.");
        }

        // Only invoke the inbox or Program Files build registered as the Windows service.
        public static string ServerPath()
        {
            const string key = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\sshd";
            string raw = Registry.GetValue(key, "ImagePath", null) as string;
            if (raw == null) return null;
            string[] folders = {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion","ProgramW6432Dir",null) as string
            };
            string exe = ResolveServer(Environment.ExpandEnvironmentVariables(raw),WindowsRoot,folders);
            if (!File.Exists(ExecutablePath(exe)))
                throw new FileNotFoundException("Windows registered sshd but its executable is missing. Repair OpenSSH Server in Optional Features.");
            return exe;
        }

        private static void Run(string exe, string arguments, int timeout, string error)
        {
            exe=ExecutablePath(exe);
            var info = new ProcessStartInfo(exe,arguments)
            {
                WorkingDirectory = Path.GetDirectoryName(exe),
                CreateNoWindow = true, UseShellExecute = false,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
            };
            info.EnvironmentVariables["PSModulePath"] = Path.Combine(SystemRoot,@"WindowsPowerShell\v1.0\Modules");
            using (Process p = Process.Start(info))
            {
                var stdout = p.StandardOutput.ReadToEndAsync();
                var stderr = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(timeout))
                {
                    p.Kill();
                    throw new TimeoutException(error + "\nValidation timed out.");
                }
                if (p.ExitCode == 0) return;
                string reason = (stderr.Result + " " + stdout.Result).Trim();
                if (reason.Length > 650) reason = reason.Substring(0,650) + "…";
                throw new InvalidOperationException(error + "\n" + reason);
            }
        }

        public static void Validate(string server, string temp)
        {
            Run(server, "-t -f \"" + temp + "\"", 20000, "OpenSSH rejected the proposed settings. The original file is intact.");
        }

        internal static string ValidateSource(string source)
        {
            if (string.IsNullOrWhiteSpace(source)) throw new ArgumentException("Choose the folder containing the Windows Features on Demand files.");
            string value = source.Trim();
            if (value.Length<3 || !char.IsLetter(value[0]) || value[1]!=':' || value[2]!='\\')
                throw new ArgumentException("Choose a folder or mounted drive on this PC.");
            string full=Path.GetFullPath(value);
            if (!Directory.Exists(full)) throw new DirectoryNotFoundException("That folder is unavailable. Check the drive and try again.");
            return full;
        }

        public static void EnableManual()
        {
            Run(Path.Combine(SystemRoot,"sc.exe"), "config sshd start= demand", 15000,
                "Could not set sshd startup to Manual. Check Windows service policy.");
        }
    }

    internal sealed class ConfigFile
    {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false,true);
        private readonly string path;
        private string saved;
        private string written;
        public ConfigFile(string file) { path = file; }
        public string Backup { get { return saved; } }

        public string Read()
        {
            if ((File.GetAttributes(Path.GetDirectoryName(path)) & FileAttributes.ReparsePoint) != 0 ||
                (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The configuration path contains a symbolic link. SSH Desk has stopped writing.");
            if (new FileInfo(path).Length > 1024 * 1024) throw new IOException("sshd_config is too large to edit safely.");
            byte[] data = File.ReadAllBytes(path);
            int start = data.Length >= 3 && data[0] == 0xef && data[1] == 0xbb && data[2] == 0xbf ? 3 : 0;
            string text = Utf8.GetString(data,start,data.Length-start);
            if (text.IndexOf('\0') >= 0) throw new IOException("Save sshd_config as UTF-8 before editing.");
            return text;
        }

        public void Replace(string before, string after, Action<string> validate)
        {
            if (before == after) return;
            string id = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss",CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N");
            string temp = path + ".sshdesk-" + id + ".tmp";
            string backup = path + ".sshdesk-" + id + ".bak";
            if (Read() != before) throw new IOException("Another program changed the configuration. Click Refresh and try again.");
            bool created = false;
            try
            {
                // The candidate must not inherit extra write permissions from the parent.
                FileSecurity security = File.GetAccessControl(path, AccessControlSections.Access);
                security.SetAccessRuleProtection(true,true);
                if (string.Equals(path,Tools.ConfigPath,StringComparison.OrdinalIgnoreCase))
                    security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null));
                using (var stream = new FileStream(temp,FileMode.CreateNew,FileSystemRights.Write,
                    FileShare.None,4096,FileOptions.WriteThrough,security))
                {
                    created = true;
                    byte[] data = Utf8.GetBytes(after);
                    stream.Write(data,0,data.Length);
                    stream.Flush(true);
                }
                validate(temp);
                if (Read() != before || new ConfigFile(temp).Read() != after)
                    throw new IOException("The file changed during validation. Click Refresh and try again.");
                File.Replace(temp,path,backup);
                saved = backup;
                written = after;
            }
            finally
            {
                if (created && File.Exists(temp)) File.Delete(temp);
            }
        }

        public void Restore()
        {
            if (saved == null) return;
            if (Read() != written) throw new IOException("The file changed again. Automatic recovery stopped. The backup is at " + saved);
            File.Replace(saved,path,null);
            saved = null;
        }
    }
}

